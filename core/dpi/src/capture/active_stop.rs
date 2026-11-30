//! Завершение конкретного активного канала и его worker. Вызывать в фоновом
//! потоке: вызовы драйвера и join могут зависнуть; владелец должен оставаться busy.
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

pub trait ActiveChannel {
    fn shutdown_recv(&self) -> io::Result<()>;
    fn close_checked(&self) -> io::Result<()>;
}

pub type Worker = JoinHandle<Result<(), String>>;
pub enum Outcome {
    /// Shutdown не подтверждён. Worker возвращён владельцу и может ещё работать.
    ShutdownFailed { worker: Worker, error: String },
    /// Worker завершился, однако закрытие handle не подтверждено.
    CloseFailed { error: String },
    /// Handle закрыт, но в worker могла возникнуть ошибка обработки/отправки.
    Closed { worker_error: Option<String> },
}

/// `unwind` при shutdown сохраняет worker у вызывающего, а при close выдаёт
/// неподтверждённое закрытие; повтор с неизвестным результатом не выполняется
/// этой функцией. Вызывающий обязан отдельно обеспечивать единственного
/// владельца и не повторять операции с неопределённым результатом.
/// Panic=abort, зависание и потерю процесса это не обрабатывает.
pub fn stop_owned(channel: &impl ActiveChannel, flag: &AtomicBool, worker: Worker) -> Outcome {
    flag.store(true, Ordering::Release);
    match catch_unwind(AssertUnwindSafe(|| channel.shutdown_recv())) {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            return Outcome::ShutdownFailed {
                worker,
                error: format!("Не удалось остановить приём WinDivert: {error}"),
            };
        }
        Err(_) => {
            return Outcome::ShutdownFailed {
                worker,
                error: "Не удалось остановить приём WinDivert: panic".into(),
            };
        }
    }
    let worker_error = match worker.join() {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(format!("Ошибка потока DPI: {error}")),
        Err(_) => Some("Ошибка потока DPI (panic)".to_string()),
    };
    let close_error = match catch_unwind(AssertUnwindSafe(|| channel.close_checked())) {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(error.to_string()),
        Err(_) => Some("panic".into()),
    };
    match close_error {
        Some(error) => {
            let suffix = worker_error
                .map(|text| format!("; {text}"))
                .unwrap_or_default();
            Outcome::CloseFailed {
                error: format!("Не удалось подтвердить закрытие WinDivert: {error}{suffix}"),
            }
        }
        None => Outcome::Closed { worker_error },
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl ActiveChannel for super::windivert::DivertChannel {
    fn shutdown_recv(&self) -> io::Result<()> {
        self.shutdown()
    }
    fn close_checked(&self) -> io::Result<()> {
        super::windivert::DivertChannel::close_checked(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    struct Fake {
        shutdown_fail: bool,
        close_fail: bool,
        calls: AtomicUsize,
    }
    impl ActiveChannel for Fake {
        fn shutdown_recv(&self) -> io::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.shutdown_fail {
                Err(io::Error::other("shutdown failure"))
            } else {
                Ok(())
            }
        }
        fn close_checked(&self) -> io::Result<()> {
            self.calls.fetch_add(10, Ordering::SeqCst);
            if self.close_fail {
                Err(io::Error::other("close failure"))
            } else {
                Ok(())
            }
        }
    }
    fn fake(shutdown_fail: bool, close_fail: bool) -> Fake {
        Fake {
            shutdown_fail,
            close_fail,
            calls: AtomicUsize::new(0),
        }
    }
    #[test]
    fn signals_then_joins_and_closes() {
        let flag = Arc::new(AtomicBool::new(false));
        let f = flag.clone();
        let worker = std::thread::spawn(move || {
            while !f.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            Ok(())
        });
        let channel = fake(false, false);
        assert!(matches!(
            stop_owned(&channel, &flag, worker),
            Outcome::Closed { worker_error: None }
        ));
        assert_eq!(channel.calls.load(Ordering::SeqCst), 11);
    }
    #[test]
    fn close_waits_for_worker_exit() {
        struct Delayed {
            shutdown_tx: std::sync::mpsc::Sender<()>,
            closed: AtomicUsize,
        }
        impl ActiveChannel for Delayed {
            fn shutdown_recv(&self) -> io::Result<()> {
                self.shutdown_tx.send(()).unwrap();
                Ok(())
            }
            fn close_checked(&self) -> io::Result<()> {
                self.closed.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }
        let (shutdown_tx, shutdown_rx) = std::sync::mpsc::channel();
        let (finish_tx, finish_rx) = std::sync::mpsc::channel();
        let channel = Arc::new(Delayed {
            shutdown_tx,
            closed: AtomicUsize::new(0),
        });
        let c = channel.clone();
        let worker = std::thread::spawn(move || {
            finish_rx.recv().unwrap();
            Ok(())
        });
        let stopper = std::thread::spawn(move || stop_owned(&*c, &AtomicBool::new(false), worker));
        shutdown_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        assert_eq!(channel.closed.load(Ordering::SeqCst), 0);
        finish_tx.send(()).unwrap();
        assert!(matches!(stopper.join().unwrap(), Outcome::Closed { .. }));
        assert_eq!(channel.closed.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn shutdown_failure_returns_worker_without_closing() {
        let flag = AtomicBool::new(false);
        let channel = fake(true, false);
        let worker = std::thread::spawn(|| Ok(()));
        match stop_owned(&channel, &flag, worker) {
            Outcome::ShutdownFailed { worker, error } => {
                assert!(error.contains("shutdown failure"));
                worker.join().unwrap().unwrap();
            }
            _ => panic!("shutdown failure hidden"),
        }
        assert!(flag.load(Ordering::Acquire));
        assert_eq!(channel.calls.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn worker_errors_do_not_hide_close_errors() {
        let flag = AtomicBool::new(false);
        let channel = fake(false, true);
        let worker = std::thread::spawn(|| Err("send failure".into()));
        match stop_owned(&channel, &flag, worker) {
            Outcome::CloseFailed { error } => {
                assert!(error.contains("close failure"));
                assert!(error.contains("send failure"));
            }
            _ => panic!("failure hidden"),
        }
    }
    #[test]
    fn worker_panic_is_reported_even_after_close() {
        let flag = AtomicBool::new(false);
        let channel = fake(false, false);
        let worker = std::thread::spawn(|| -> Result<(), String> { panic!("worker panic") });
        match stop_owned(&channel, &flag, worker) {
            Outcome::Closed {
                worker_error: Some(error),
            } => assert!(error.contains("panic")),
            _ => panic!("worker panic hidden"),
        }
        assert_eq!(channel.calls.load(Ordering::SeqCst), 11);
    }
    struct PanickingChannel {
        shutdown_panics: bool,
        shutdowns: AtomicUsize,
        closes: AtomicUsize,
    }
    impl ActiveChannel for PanickingChannel {
        fn shutdown_recv(&self) -> io::Result<()> {
            self.shutdowns.fetch_add(1, Ordering::SeqCst);
            if self.shutdown_panics {
                panic!("shutdown panic")
            }
            Ok(())
        }
        fn close_checked(&self) -> io::Result<()> {
            self.closes.fetch_add(1, Ordering::SeqCst);
            panic!("close panic")
        }
    }
    #[test]
    fn shutdown_unwind_retains_worker_and_never_attempts_close() {
        let channel = PanickingChannel {
            shutdown_panics: true,
            shutdowns: AtomicUsize::new(0),
            closes: AtomicUsize::new(0),
        };
        let flag = AtomicBool::new(false);
        let worker = std::thread::spawn(|| Err("worker error".into()));
        match stop_owned(&channel, &flag, worker) {
            Outcome::ShutdownFailed { worker, error } => {
                assert!(error.contains("panic"));
                assert_eq!(worker.join().unwrap().unwrap_err(), "worker error");
            }
            _ => panic!("shutdown panic hidden"),
        }
        assert!(flag.load(Ordering::Acquire));
        assert_eq!(channel.shutdowns.load(Ordering::SeqCst), 1);
        assert_eq!(channel.closes.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn close_unwind_is_unconfirmed_and_preserves_worker_failure() {
        let channel = PanickingChannel {
            shutdown_panics: false,
            shutdowns: AtomicUsize::new(0),
            closes: AtomicUsize::new(0),
        };
        let worker = std::thread::spawn(|| Err("synthetic send failure".into()));
        match stop_owned(&channel, &AtomicBool::new(false), worker) {
            Outcome::CloseFailed { error } => {
                assert!(error.contains("panic"));
                assert!(error.contains("synthetic send failure"));
            }
            _ => panic!("close panic hidden"),
        }
        assert_eq!(channel.shutdowns.load(Ordering::SeqCst), 1);
        assert_eq!(channel.closes.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn worker_error_after_checked_close_is_retained() {
        let flag = AtomicBool::new(false);
        let channel = fake(false, false);
        let worker = std::thread::spawn(|| Err("send failure".into()));
        match stop_owned(&channel, &flag, worker) {
            Outcome::Closed {
                worker_error: Some(e),
            } => assert!(e.contains("send failure")),
            _ => panic!("worker failure hidden"),
        }
    }
}
