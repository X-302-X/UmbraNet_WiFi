//! Координация единственного владельца cleanup активного канала.
//! Не открывает WinDivert, не трогает общую службу и не доказывает доставку.
use super::active_stop::{ActiveChannel, Outcome, Worker};
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
use super::{address::WinDivertAddress, packet_loop::LoopFailure};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultReport {
    pub owned_closed: bool,
    pub after_failed_user_shutdown: bool,
    pub message: String,
}

/// Только служебные признаки; не содержит байтов, адресов или данных пакета.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetainedFailureStatus {
    pub present: bool,
    pub worker_joined: bool,
    pub close_confirmed: bool,
    /// Признак признания неопределённости остаётся даже после удаления записи.
    pub discarded_after_acknowledgement: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscardFailureError {
    ConsentRequired,
    StateUnavailable,
    WorkerNotJoined,
    CloseUnconfirmed,
    NoRecord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopClaim {
    User,
    Worker,
    AlreadyClaimed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owner {
    Free,
    UserPending,
    UserCommitted,
    Worker,
}
struct State {
    owner: Owner,
    // Защищает от повторного/одновременного использования копируемого User claim.
    user_shutdown_started: bool,
    failed_user_shutdown: bool,
    report: Option<FaultReport>,
    // Экспериментальная ячейка одной ошибки, не подключена к Engine/UI.
    // Drop Supervisor освобождает bytes и НЕ возвращает их в сеть.
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    loop_failure: Option<LoopFailure<WinDivertAddress>>,
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    user_worker_joined: bool,
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    close_confirmed: bool,
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    discarded_after_acknowledgement: bool,
}

pub struct Supervisor {
    state: Mutex<State>,
    changed: Condvar,
}
impl Default for Supervisor {
    fn default() -> Self {
        Self::new()
    }
}
impl Supervisor {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State {
                owner: Owner::Free,
                user_shutdown_started: false,
                failed_user_shutdown: false,
                report: None,
                #[cfg(any(test, all(windows, target_arch = "x86_64")))]
                loop_failure: None,
                #[cfg(any(test, all(windows, target_arch = "x86_64")))]
                user_worker_joined: false,
                #[cfg(any(test, all(windows, target_arch = "x86_64")))]
                close_confirmed: false,
                #[cfg(any(test, all(windows, target_arch = "x86_64")))]
                discarded_after_acknowledgement: false,
            }),
            changed: Condvar::new(),
        }
    }
    /// Экспериментальная передача одной ошибки от worker ДО его cleanup.
    /// Вторую ошибку и ошибку блокировки возвращаем вызывающему с владением;
    /// перезаписи и повторной отправки пакета нет. Этот метод не подключён к
    /// Engine/UI. Вызывающий обязан не уничтожить возвращённую ошибку, а также
    /// обеспечить, чтобы сам Supervisor пережил worker и обработку Stop.
    /// Хранение только в памяти: это не подтверждение доставки или crash recovery.
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    #[allow(dead_code)]
    pub(super) fn record_loop_failure(
        &self,
        failure: LoopFailure<WinDivertAddress>,
    ) -> Result<(), LoopFailure<WinDivertAddress>> {
        let Ok(mut state) = self.state.lock() else {
            return Err(failure);
        };
        if state.loop_failure.is_some()
            || state.owner == Owner::Worker
            || state.report.is_some()
            || state.user_worker_joined
            || state.discarded_after_acknowledgement
        {
            return Err(failure);
        }
        state.loop_failure = Some(failure);
        Ok(())
    }

    /// Только наличие записи, без байтов, адресов или метаданных. Ошибка
    /// блокировки означает неизвестное состояние, не отсутствие записи.
    /// Drop Supervisor или завершение процесса уничтожает содержимое записи.
    pub fn has_retained_loop_failure(&self) -> Result<bool, &'static str> {
        let state = self
            .state
            .lock()
            .map_err(|_| "Состояние координатора DPI недоступно")?;
        #[cfg(any(test, all(windows, target_arch = "x86_64")))]
        {
            Ok(state.loop_failure.is_some())
        }
        #[cfg(not(any(test, all(windows, target_arch = "x86_64"))))]
        {
            drop(state);
            Ok(false)
        }
    }

    /// Без содержимого и без подтверждения доставки или завершения drain.
    pub fn retained_failure_status(&self) -> Result<RetainedFailureStatus, DiscardFailureError> {
        let state = self
            .state
            .lock()
            .map_err(|_| DiscardFailureError::StateUnavailable)?;
        #[cfg(any(test, all(windows, target_arch = "x86_64")))]
        {
            Ok(RetainedFailureStatus {
                present: state.loop_failure.is_some(),
                worker_joined: state.user_worker_joined,
                close_confirmed: state.close_confirmed,
                discarded_after_acknowledgement: state.discarded_after_acknowledgement,
            })
        }
        #[cfg(not(any(test, all(windows, target_arch = "x86_64"))))]
        {
            drop(state);
            Ok(RetainedFailureStatus {
                present: false,
                worker_joined: false,
                close_confirmed: false,
                discarded_after_acknowledgement: false,
            })
        }
    }

    /// Явно отказывается от сохранённой записи после согласия вызывающего.
    /// Требует подтверждённые join worker и close собственного канала; не
    /// вызывает сетевой I/O, не повторяет пакет и не снимает факт ошибки.
    /// `confirmed` — заявление вызывающего; интерфейс должен сам получить
    /// информированное согласие, сейчас он этот метод НЕ вызывает.
    /// Память освобождается обычным Drop: защищённое стирание и отсутствие
    /// других копий не гарантируются. Это не доставка, не очистка очереди и
    /// не основание автоматически включать DPI или останавливать службу.
    pub fn acknowledge_and_discard_retained_failure(
        &self,
        confirmed: bool,
    ) -> Result<(), DiscardFailureError> {
        if !confirmed {
            return Err(DiscardFailureError::ConsentRequired);
        }
        let state = self
            .state
            .lock()
            .map_err(|_| DiscardFailureError::StateUnavailable)?;
        #[cfg(any(test, all(windows, target_arch = "x86_64")))]
        {
            let mut state = state;
            if !state.user_worker_joined {
                return Err(DiscardFailureError::WorkerNotJoined);
            }
            if !state.close_confirmed {
                return Err(DiscardFailureError::CloseUnconfirmed);
            }
            let Some(record) = state.loop_failure.take() else {
                return Err(DiscardFailureError::NoRecord);
            };
            state.discarded_after_acknowledgement = true;
            // Не выполнять пользовательский Drop ошибки под mutex.
            drop(state);
            drop(record);
            Ok(())
        }
        #[cfg(not(any(test, all(windows, target_arch = "x86_64"))))]
        {
            drop(state);
            Err(DiscardFailureError::NoRecord)
        }
    }

    /// Единственный победитель становится владельцем остановки; нельзя вызывать дважды.
    pub fn reserve_user_stop(&self) -> StopClaim {
        let Ok(mut state) = self.state.lock() else {
            return StopClaim::AlreadyClaimed;
        };
        match state.owner {
            // Не повторять Shutdown с неизвестным результатом. Worker может
            // ещё работать: его handle можно только дождаться в фоне.
            Owner::Free if state.failed_user_shutdown => StopClaim::Worker,
            Owner::Free => {
                state.owner = Owner::UserPending;
                StopClaim::User
            }
            Owner::Worker => StopClaim::Worker,
            Owner::UserPending | Owner::UserCommitted => StopClaim::AlreadyClaimed,
        }
    }

    /// Вызывается после выхода worker из цикла. Пока Stop не завершил shutdown,
    /// worker ждёт его результата: при успехе cleanup принадлежит Stop, при
    /// ошибке передаётся worker. При зависшем shutdown оба остаются busy.
    pub fn finish_worker(
        &self,
        channel: &impl ActiveChannel,
        stop: &AtomicBool,
        result: &Result<(), String>,
        notify_recovery: impl FnOnce(),
    ) -> Option<FaultReport> {
        let mut state = self.state.lock().ok()?;
        while state.owner == Owner::UserPending {
            state = self.changed.wait(state).ok()?;
        }
        if state.owner != Owner::Free {
            return None;
        }
        state.owner = Owner::Worker;
        let after_failed_user_shutdown = state.failed_user_shutdown;
        #[cfg(any(test, all(windows, target_arch = "x86_64")))]
        let failure_retained = state.loop_failure.is_some();
        #[cfg(not(any(test, all(windows, target_arch = "x86_64"))))]
        let failure_retained = false;
        drop(state);
        stop.store(true, Ordering::Release);
        let _ = catch_unwind(AssertUnwindSafe(notify_recovery));
        let mut cause = match result {
            Ok(()) => "Рабочий поток DPI завершился неожиданно".to_string(),
            Err(error) => format!("Рабочий поток DPI завершился с ошибкой: {error}"),
        };
        if failure_retained {
            cause.push_str(
                "; запись сбоя удерживается в памяти координатора, доставка не подтверждена",
            );
        }
        // После неудачного Shutdown повторять вызов с неизвестным результатом
        // не нужно: рабочий цикл уже вышел, далее только проверенный close.
        let shutdown = if after_failed_user_shutdown {
            None
        } else {
            Some(catch_unwind(AssertUnwindSafe(|| channel.shutdown_recv())))
        };
        let close = catch_unwind(AssertUnwindSafe(|| channel.close_checked()));
        let (owned_closed, close_text) = match close {
            Ok(Ok(())) => (
                true,
                "Собственный канал закрыт; пакеты, оставшиеся в очереди, могли быть потеряны"
                    .to_string(),
            ),
            Ok(Err(e)) => (
                false,
                format!("Закрытие собственного канала не подтверждено: {e}"),
            ),
            Err(_) => (
                false,
                "Закрытие собственного канала не подтверждено: panic".to_string(),
            ),
        };
        let shutdown_text = match shutdown {
            None => Some("предыдущий Shutdown не подтверждён, повтор не выполнялся".to_string()),
            Some(Ok(Ok(()))) => None,
            Some(Ok(Err(e))) => Some(format!("ошибка остановки приёма: {e}")),
            Some(Err(_)) => Some("ошибка остановки приёма: panic".to_string()),
        };
        let report = FaultReport {
            owned_closed,
            after_failed_user_shutdown,
            message: format!(
                "{cause}; {}{close_text}; общая служба WinDivert автоматически не останавливалась",
                shutdown_text.map(|s| format!("{s}; ")).unwrap_or_default()
            ),
        };
        if let Ok(mut state) = self.state.lock() {
            state.report = Some(report.clone());
            #[cfg(any(test, all(windows, target_arch = "x86_64")))]
            {
                state.close_confirmed = owned_closed;
            }
        }
        Some(report)
    }

    /// При ошибке Shutdown возвращает worker владельцу и освобождает право
    /// аварийного cleanup; ещё выполняющий I/O worker не закрываем извне.
    pub fn stop(
        &self,
        claim: StopClaim,
        channel: &impl ActiveChannel,
        flag: &AtomicBool,
        worker: Worker,
    ) -> Outcome {
        match claim {
            StopClaim::AlreadyClaimed => {
                return Outcome::ShutdownFailed {
                    worker,
                    error: "Остановка канала уже выполняется".into(),
                }
            }
            StopClaim::User => {
                // Claim — копируемое значение, поэтому перепроверяем и атомарно
                // помечаем единственную попытку до вызова внешнего API.
                {
                    let Ok(mut state) = self.state.lock() else {
                        return Outcome::ShutdownFailed {
                            worker,
                            error: "Состояние остановки DPI недоступно".into(),
                        };
                    };
                    if state.owner != Owner::UserPending || state.user_shutdown_started {
                        return Outcome::ShutdownFailed {
                            worker,
                            error: "Попытка остановки приёма уже выполняется или недействительна"
                                .into(),
                        };
                    }
                    state.user_shutdown_started = true;
                }
                flag.store(true, Ordering::Release);
                let shutdown = catch_unwind(AssertUnwindSafe(|| channel.shutdown_recv()));
                let failure = match shutdown {
                    Ok(Ok(())) => None,
                    Ok(Err(e)) => Some(format!("Не удалось остановить приём WinDivert: {e}")),
                    Err(_) => Some("Не удалось остановить приём WinDivert: panic".into()),
                };
                let Ok(mut state) = self.state.lock() else {
                    return Outcome::ShutdownFailed {
                        worker,
                        error: "Состояние остановки DPI недоступно после shutdown".into(),
                    };
                };
                if state.owner != Owner::UserPending {
                    return Outcome::ShutdownFailed {
                        worker,
                        error: "Владелец остановки DPI изменился неожиданно".into(),
                    };
                }
                state.owner = if failure.is_some() {
                    Owner::Free
                } else {
                    Owner::UserCommitted
                };
                if failure.is_some() {
                    state.failed_user_shutdown = true;
                }
                self.changed.notify_all();
                drop(state);
                if let Some(error) = failure {
                    return Outcome::ShutdownFailed { worker, error };
                }
                let worker_error = match worker.join() {
                    Ok(Ok(())) => None,
                    Ok(Err(e)) => Some(format!("Ошибка потока DPI: {e}")),
                    Err(_) => Some("Ошибка потока DPI (panic)".to_string()),
                };
                // Не объявлять чистую остановку, если worker передал запись
                // ошибки, даже если его итог ошибочно оказался Ok.
                #[cfg(any(test, all(windows, target_arch = "x86_64")))]
                let worker_error = match self.state.lock() {
                    Ok(mut state) => {
                        state.user_worker_joined = true;
                        if state.loop_failure.is_some() {
                            Some(format!(
                                "{}запись сбоя удерживается в памяти координатора, доставка не подтверждена",
                                worker_error.map(|s| format!("{s}; ")).unwrap_or_default()
                            ))
                        } else {
                            worker_error
                        }
                    }
                    Err(_) => Some(format!(
                        "{}состояние координатора после завершения worker недоступно",
                        worker_error.map(|s| format!("{s}; ")).unwrap_or_default()
                    )),
                };
                // Panic после входа в close не подтверждает, был ли закрыт
                // handle; не повторяем его и сохраняем ошибку worker.
                let close_error = match catch_unwind(AssertUnwindSafe(|| channel.close_checked())) {
                    Ok(Ok(())) => None,
                    Ok(Err(error)) => Some(error.to_string()),
                    Err(_) => Some("panic".into()),
                };
                #[cfg(any(test, all(windows, target_arch = "x86_64")))]
                if let Ok(mut state) = self.state.lock() {
                    state.close_confirmed = close_error.is_none();
                }
                return match close_error {
                    None => Outcome::Closed { worker_error },
                    Some(error) => Outcome::CloseFailed {
                        error: format!(
                            "Не удалось подтвердить закрытие WinDivert: {error}{}",
                            worker_error.map(|s| format!("; {s}")).unwrap_or_default()
                        ),
                    },
                };
            }
            StopClaim::Worker => {
                let Ok(state) = self.state.lock() else {
                    return Outcome::ShutdownFailed {
                        worker,
                        error: "Состояние остановки DPI недоступно".into(),
                    };
                };
                if state.owner != Owner::Worker
                    && !(state.owner == Owner::Free && state.failed_user_shutdown)
                {
                    return Outcome::ShutdownFailed {
                        worker,
                        error: "Рабочий поток не владеет очисткой DPI".into(),
                    };
                }
            }
        }
        flag.store(true, Ordering::Release);
        let result = worker.join();
        #[cfg(any(test, all(windows, target_arch = "x86_64")))]
        if let Ok(mut state) = self.state.lock() {
            state.user_worker_joined = true;
        }
        let report = self
            .state
            .lock()
            .ok()
            .and_then(|state| state.report.clone())
            .map(|mut report| {
                if result.is_err() {
                    report
                        .message
                        .push_str("; panic рабочего потока после автоочистки");
                }
                report
            });
        match report {
            Some(report) if report.owned_closed => Outcome::Closed {
                worker_error: Some(report.message),
            },
            Some(report) => Outcome::CloseFailed {
                error: report.message,
            },
            None => Outcome::CloseFailed {
                error: format!(
                    "Автоматическая очистка DPI не подтверждена{}",
                    if result.is_err() {
                        ": panic потока"
                    } else {
                        ""
                    }
                ),
            },
        }
    }
}

#[cfg(test)]
mod ownership_tests {
    use super::*;
    use crate::capture::packet_loop::{
        run_preserving, FailureStage, PacketChannel, RetainedOriginal, RetainedState,
    };
    use std::{
        io,
        sync::{atomic::AtomicUsize, mpsc, Arc},
        thread,
        time::Duration,
    };

    struct Fake {
        received: AtomicUsize,
        shutdowns: AtomicUsize,
        closes: AtomicUsize,
        shutdown_fail: bool,
    }
    impl Fake {
        fn new(shutdown_fail: bool) -> Self {
            Self {
                received: AtomicUsize::new(0),
                shutdowns: AtomicUsize::new(0),
                closes: AtomicUsize::new(0),
                shutdown_fail,
            }
        }
    }
    impl PacketChannel for Fake {
        type Address = WinDivertAddress;
        fn receive_packet(&self) -> io::Result<(Vec<u8>, Self::Address)> {
            if self.received.fetch_add(1, Ordering::SeqCst) != 0 {
                return Err(io::Error::from_raw_os_error(232));
            }
            let mut address = WinDivertAddress::default();
            address.timestamp = 77;
            address.set_outbound(true);
            Ok((vec![1, 2, 3], address))
        }
        fn send_packet(&self, bytes: &[u8], address: &Self::Address) -> io::Result<usize> {
            assert_eq!(bytes, [1, 2, 3]);
            assert_eq!(address.timestamp, 77);
            assert!(address.outbound());
            Err(io::Error::other("synthetic send failure"))
        }
    }
    impl ActiveChannel for Fake {
        fn shutdown_recv(&self) -> io::Result<()> {
            self.shutdowns.fetch_add(1, Ordering::SeqCst);
            if self.shutdown_fail {
                Err(io::Error::other("synthetic shutdown failure"))
            } else {
                Ok(())
            }
        }
        fn close_checked(&self) -> io::Result<()> {
            self.closes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }
    fn make_failure(channel: &Fake, stop: &AtomicBool) -> LoopFailure<WinDivertAddress> {
        match run_preserving(channel, stop, |bytes, _| vec![bytes.to_vec()]) {
            Ok(()) => panic!("test needs send failure"),
            Err(failure) => failure,
        }
    }
    fn assert_record(supervisor: &Supervisor) {
        assert_eq!(supervisor.has_retained_loop_failure(), Ok(true));
        let state = supervisor.state.lock().unwrap();
        let failure = state.loop_failure.as_ref().unwrap();
        assert!(matches!(
            failure.stage,
            FailureStage::BatchSend | FailureStage::ReturnSend
        ));
        assert!(failure.error.to_string().contains("synthetic send failure"));
        let retained = failure.retained.as_ref().unwrap();
        assert_eq!(retained.bytes, [1, 2, 3]);
        assert_eq!(retained.address.timestamp, 77);
        assert!(retained.address.outbound());
        assert_eq!(retained.state, RetainedState::Uncertain);
    }
    fn record_or_panic(supervisor: &Supervisor, failure: LoopFailure<WinDivertAddress>) {
        assert!(supervisor.record_loop_failure(failure).is_ok());
    }

    #[test]
    fn experimental_worker_handoff_survives_concurrent_user_stop() {
        use super::super::worker_handoff::{run_with_handoff, Handoff};
        use std::sync::Barrier;
        for _ in 0..32 {
            let supervisor = Arc::new(Supervisor::new());
            let channel = Arc::new(Fake::new(false));
            let stop = Arc::new(AtomicBool::new(false));
            let claim = supervisor.reserve_user_stop();
            let gate = Arc::new(Barrier::new(2));
            let (s, c, f, g) = (
                supervisor.clone(),
                channel.clone(),
                stop.clone(),
                gate.clone(),
            );
            let worker = thread::spawn(move || -> Result<(), String> {
                g.wait();
                match run_with_handoff(&s, &*c, &f, |bytes, _| vec![bytes.to_vec()]) {
                    Handoff::Published(_) => {
                        let result = Err("synthetic loop fault".to_string());
                        match s.finish_worker(&*c, &f, &result, || {}) {
                            Some(report) => Err(report.message),
                            None => result,
                        }
                    }
                    Handoff::Completed => panic!("synthetic send should fail"),
                    Handoff::Rejected(_) => panic!("sole worker publication unexpectedly rejected"),
                }
            });
            gate.wait();
            match supervisor.stop(claim, &*channel, &stop, worker) {
                Outcome::Closed {
                    worker_error: Some(message),
                } => {
                    assert!(message.contains("запись сбоя"));
                    assert!(!message.contains("[1, 2, 3]"));
                }
                _ => panic!("fault was reported as a clean stop"),
            }
            assert_record(&supervisor);
            assert_eq!(channel.received.load(Ordering::SeqCst), 1);
            assert_eq!(channel.shutdowns.load(Ordering::SeqCst), 1);
            assert_eq!(channel.closes.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn worker_owned_cleanup_preserves_record_and_reports_fault_without_packet_contents() {
        let supervisor = Arc::new(Supervisor::new());
        let channel = Arc::new(Fake::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let (s, c, f) = (supervisor.clone(), channel.clone(), stop.clone());
        let worker = thread::spawn(move || {
            let failure = make_failure(&c, &f);
            record_or_panic(&s, failure);
            let result = Err("synthetic worker failure".into());
            s.finish_worker(&*c, &f, &result, || {}).unwrap()
        });
        let report = worker.join().unwrap();
        assert!(report.owned_closed);
        assert!(report.message.contains("запись сбоя"));
        assert!(!report.message.contains("[1, 2, 3]"));
        assert_eq!(channel.shutdowns.load(Ordering::SeqCst), 1);
        assert_eq!(channel.closes.load(Ordering::SeqCst), 1);
        assert_record(&supervisor);
    }

    #[test]
    fn user_owned_stop_keeps_record_even_if_worker_reports_ok() {
        let supervisor = Arc::new(Supervisor::new());
        let channel = Arc::new(Fake::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let claim = supervisor.reserve_user_stop();
        assert_eq!(claim, StopClaim::User);
        let (s, c, f) = (supervisor.clone(), channel.clone(), stop.clone());
        let worker = thread::spawn(move || -> Result<(), String> {
            let failure = make_failure(&c, &f);
            record_or_panic(&s, failure);
            let result = Ok(()); // специально: не скрывать уже переданный сбой
            assert!(s.finish_worker(&*c, &f, &result, || {}).is_none());
            result
        });
        match supervisor.stop(claim, &*channel, &stop, worker) {
            Outcome::Closed {
                worker_error: Some(message),
            } => {
                assert!(message.contains("запись сбоя"));
                assert!(!message.contains("[1, 2, 3]"));
            }
            _ => panic!("stored failure must prevent clean stop"),
        }
        assert_eq!(channel.shutdowns.load(Ordering::SeqCst), 1);
        assert_eq!(channel.closes.load(Ordering::SeqCst), 1);
        assert_record(&supervisor);
    }

    #[test]
    fn failed_shutdown_preserves_worker_and_record_during_ownership_transfer() {
        let supervisor = Arc::new(Supervisor::new());
        let channel = Arc::new(Fake::new(true));
        let stop = Arc::new(AtomicBool::new(false));
        let claim = supervisor.reserve_user_stop();
        let (recorded_tx, recorded_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (s, c, f) = (supervisor.clone(), channel.clone(), stop.clone());
        let worker = thread::spawn(move || -> Result<(), String> {
            let failure = make_failure(&c, &f);
            record_or_panic(&s, failure);
            recorded_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let result = Err("synthetic worker failure".into());
            let report = s.finish_worker(&*c, &f, &result, || {}).unwrap();
            assert!(report.after_failed_user_shutdown);
            Err(report.message)
        });
        recorded_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let worker = match supervisor.stop(claim, &*channel, &stop, worker) {
            Outcome::ShutdownFailed { worker, error } => {
                assert!(error.contains("synthetic shutdown failure"));
                worker
            }
            _ => panic!("shutdown failure hidden"),
        };
        assert_record(&supervisor);
        assert_eq!(channel.closes.load(Ordering::SeqCst), 0);
        release_tx.send(()).unwrap();
        let claim = supervisor.reserve_user_stop();
        assert_eq!(claim, StopClaim::Worker);
        match supervisor.stop(claim, &*channel, &stop, worker) {
            Outcome::Closed {
                worker_error: Some(message),
            } => assert!(message.contains("запись сбоя")),
            _ => panic!("worker cleanup outcome hidden"),
        }
        assert_eq!(channel.shutdowns.load(Ordering::SeqCst), 1);
        assert_eq!(channel.closes.load(Ordering::SeqCst), 1);
        assert_record(&supervisor);
    }

    fn failure(bytes: Vec<u8>, timestamp: i64) -> LoopFailure<WinDivertAddress> {
        let mut address = WinDivertAddress::default();
        address.timestamp = timestamp;
        LoopFailure {
            stage: FailureStage::ReturnSend,
            error: io::Error::other("synthetic"),
            retained: Some(RetainedOriginal {
                bytes,
                address,
                state: RetainedState::Uncertain,
            }),
        }
    }
    #[test]
    fn duplicate_publication_returns_new_record_and_does_not_overwrite_first() {
        let supervisor = Supervisor::new();
        assert!(supervisor.record_loop_failure(failure(vec![1], 10)).is_ok());
        let returned = match supervisor.record_loop_failure(failure(vec![2], 20)) {
            Ok(()) => panic!("overwrote first record"),
            Err(failure) => failure,
        };
        let original = returned.retained.unwrap();
        assert_eq!((original.bytes, original.address.timestamp), (vec![2], 20));
        let state = supervisor.state.lock().unwrap();
        let first = state
            .loop_failure
            .as_ref()
            .unwrap()
            .retained
            .as_ref()
            .unwrap();
        assert_eq!(
            (first.bytes.as_slice(), first.address.timestamp),
            (&[1][..], 10)
        );
    }
    #[test]
    fn concurrent_publications_have_one_winner_and_retain_rejected_packet() {
        use std::sync::Barrier;
        let supervisor = Arc::new(Supervisor::new());
        let gate = Arc::new(Barrier::new(3));
        let mut handles = Vec::new();
        for (byte, timestamp) in [(1u8, 10i64), (2, 20)] {
            let (s, g) = (supervisor.clone(), gate.clone());
            handles.push(thread::spawn(move || {
                g.wait();
                s.record_loop_failure(failure(vec![byte], timestamp))
            }));
        }
        gate.wait();
        let mut accepted = 0;
        let mut rejected = Vec::new();
        for handle in handles {
            match handle.join().unwrap() {
                Ok(()) => accepted += 1,
                Err(value) => rejected.push(value.retained.unwrap()),
            }
        }
        assert_eq!((accepted, rejected.len()), (1, 1));
        let state = supervisor.state.lock().unwrap();
        let kept = state
            .loop_failure
            .as_ref()
            .unwrap()
            .retained
            .as_ref()
            .unwrap();
        assert_ne!(kept.address.timestamp, rejected[0].address.timestamp);
        assert_eq!(kept.bytes.len(), 1);
        assert_eq!(rejected[0].bytes.len(), 1);
    }
    #[test]
    fn record_after_user_join_is_rejected_without_losing_original() {
        let supervisor = Supervisor::new();
        let channel = Fake::new(false);
        let stop = AtomicBool::new(false);
        let claim = supervisor.reserve_user_stop();
        let worker = thread::spawn(|| Ok(()));
        assert!(matches!(
            supervisor.stop(claim, &channel, &stop, worker),
            Outcome::Closed { worker_error: None }
        ));
        let returned = match supervisor.record_loop_failure(failure(vec![6], 60)) {
            Ok(()) => panic!("late failure accepted"),
            Err(value) => value,
        };
        let original = returned.retained.unwrap();
        assert_eq!((original.bytes, original.address.timestamp), (vec![6], 60));
        assert_eq!(supervisor.has_retained_loop_failure(), Ok(false));
    }
    #[test]
    fn record_after_worker_join_is_rejected_even_if_worker_panicked_before_cleanup() {
        let supervisor = Supervisor::new();
        let channel = Fake::new(true);
        let stop = AtomicBool::new(false);
        let claim = supervisor.reserve_user_stop();
        let worker =
            thread::spawn(|| -> Result<(), String> { panic!("synthetic early worker panic") });
        let worker = match supervisor.stop(claim, &channel, &stop, worker) {
            Outcome::ShutdownFailed { worker, .. } => worker,
            _ => panic!("shutdown failure hidden"),
        };
        assert_eq!(supervisor.reserve_user_stop(), StopClaim::Worker);
        assert!(matches!(
            supervisor.stop(StopClaim::Worker, &channel, &stop, worker),
            Outcome::CloseFailed { .. }
        ));
        let returned = match supervisor.record_loop_failure(failure(vec![7], 70)) {
            Ok(()) => panic!("late failure accepted"),
            Err(value) => value,
        };
        let original = returned.retained.unwrap();
        assert_eq!((original.bytes, original.address.timestamp), (vec![7], 70));
    }
    #[test]
    fn discard_requires_consent_join_and_close_and_keeps_fault_latched() {
        let supervisor = Supervisor::new();
        let channel = Fake::new(false);
        let stop = AtomicBool::new(false);
        record_or_panic(&supervisor, failure(vec![1, 2, 3], 77));
        assert_eq!(
            supervisor.acknowledge_and_discard_retained_failure(false),
            Err(DiscardFailureError::ConsentRequired)
        );
        assert_eq!(
            supervisor.acknowledge_and_discard_retained_failure(true),
            Err(DiscardFailureError::WorkerNotJoined)
        );
        let before = supervisor.retained_failure_status().unwrap();
        assert!(before.present && !before.worker_joined && !before.close_confirmed);
        assert!(!format!("{before:?}").contains("[1, 2, 3]"));
        let claim = supervisor.reserve_user_stop();
        let worker = thread::spawn(|| Ok(()));
        assert!(matches!(
            supervisor.stop(claim, &channel, &stop, worker),
            Outcome::Closed {
                worker_error: Some(_)
            }
        ));
        let ready = supervisor.retained_failure_status().unwrap();
        assert!(ready.present && ready.worker_joined && ready.close_confirmed);
        assert_eq!(
            supervisor.acknowledge_and_discard_retained_failure(false),
            Err(DiscardFailureError::ConsentRequired)
        );
        assert!(supervisor.retained_failure_status().unwrap().present);
        assert_eq!(
            supervisor.acknowledge_and_discard_retained_failure(true),
            Ok(())
        );
        let after = supervisor.retained_failure_status().unwrap();
        assert!(
            !after.present
                && after.worker_joined
                && after.close_confirmed
                && after.discarded_after_acknowledgement
        );
        assert_eq!(
            supervisor.acknowledge_and_discard_retained_failure(true),
            Err(DiscardFailureError::NoRecord)
        );
        assert!(supervisor
            .record_loop_failure(failure(vec![8], 80))
            .is_err());
        assert_eq!(channel.shutdowns.load(Ordering::SeqCst), 1);
        assert_eq!(channel.closes.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn discard_is_denied_when_close_is_unconfirmed() {
        struct CloseFails;
        impl ActiveChannel for CloseFails {
            fn shutdown_recv(&self) -> io::Result<()> {
                Ok(())
            }
            fn close_checked(&self) -> io::Result<()> {
                Err(io::Error::other("synthetic close failure"))
            }
        }
        let supervisor = Supervisor::new();
        record_or_panic(&supervisor, failure(vec![5], 55));
        let claim = supervisor.reserve_user_stop();
        let worker = thread::spawn(|| Ok(()));
        assert!(matches!(
            supervisor.stop(claim, &CloseFails, &AtomicBool::new(false), worker),
            Outcome::CloseFailed { .. }
        ));
        let status = supervisor.retained_failure_status().unwrap();
        assert!(status.present && status.worker_joined && !status.close_confirmed);
        assert_eq!(
            supervisor.acknowledge_and_discard_retained_failure(true),
            Err(DiscardFailureError::CloseUnconfirmed)
        );
        assert!(supervisor.retained_failure_status().unwrap().present);
    }
    #[test]
    fn discard_is_blocked_while_close_is_still_in_progress() {
        struct BlockingClose {
            entered: mpsc::Sender<()>,
            release: Mutex<mpsc::Receiver<()>>,
        }
        impl ActiveChannel for BlockingClose {
            fn shutdown_recv(&self) -> io::Result<()> {
                Ok(())
            }
            fn close_checked(&self) -> io::Result<()> {
                self.entered.send(()).unwrap();
                self.release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|e| io::Error::other(e.to_string()))?;
                Ok(())
            }
        }
        let supervisor = Arc::new(Supervisor::new());
        record_or_panic(&supervisor, failure(vec![6], 60));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let channel = Arc::new(BlockingClose {
            entered: entered_tx,
            release: Mutex::new(release_rx),
        });
        let claim = supervisor.reserve_user_stop();
        let (s, c) = (supervisor.clone(), channel.clone());
        let stopper = thread::spawn(move || {
            s.stop(
                claim,
                &*c,
                &AtomicBool::new(false),
                thread::spawn(|| Ok(())),
            )
        });
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let status = supervisor.retained_failure_status().unwrap();
        assert!(status.present && status.worker_joined && !status.close_confirmed);
        assert_eq!(
            supervisor.acknowledge_and_discard_retained_failure(true),
            Err(DiscardFailureError::CloseUnconfirmed)
        );
        release_tx.send(()).unwrap();
        assert!(matches!(
            stopper.join().unwrap(),
            Outcome::Closed {
                worker_error: Some(_)
            }
        ));
        assert_eq!(
            supervisor.acknowledge_and_discard_retained_failure(true),
            Ok(())
        );
    }
    #[test]
    fn worker_cleanup_close_is_not_enough_until_worker_is_joined() {
        let supervisor = Arc::new(Supervisor::new());
        let channel = Arc::new(Fake::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        record_or_panic(&supervisor, failure(vec![7], 77));
        let (tx, rx) = mpsc::channel();
        let (s, c, f) = (supervisor.clone(), channel.clone(), stop.clone());
        let worker = thread::spawn(move || -> Result<(), String> {
            let result = Err("synthetic fault".into());
            let report = s.finish_worker(&*c, &f, &result, || {}).unwrap();
            tx.send(()).unwrap();
            Err(report.message)
        });
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let before = supervisor.retained_failure_status().unwrap();
        assert!(before.present && before.close_confirmed && !before.worker_joined);
        assert_eq!(
            supervisor.acknowledge_and_discard_retained_failure(true),
            Err(DiscardFailureError::WorkerNotJoined)
        );
        assert!(matches!(
            supervisor.stop(StopClaim::Worker, &*channel, &stop, worker),
            Outcome::Closed {
                worker_error: Some(_)
            }
        ));
        assert_eq!(
            supervisor.acknowledge_and_discard_retained_failure(true),
            Ok(())
        );
        assert!(
            supervisor
                .retained_failure_status()
                .unwrap()
                .discarded_after_acknowledgement
        );
    }
    #[test]
    fn concurrent_discard_has_one_winner_and_never_replays_the_packet() {
        use std::sync::Barrier;
        let supervisor = Arc::new(Supervisor::new());
        let channel = Fake::new(false);
        let stop = AtomicBool::new(false);
        record_or_panic(&supervisor, failure(vec![4], 40));
        let claim = supervisor.reserve_user_stop();
        assert!(matches!(
            supervisor.stop(claim, &channel, &stop, thread::spawn(|| Ok(()))),
            Outcome::Closed {
                worker_error: Some(_)
            }
        ));
        let barrier = Arc::new(Barrier::new(9));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let (s, b) = (supervisor.clone(), barrier.clone());
            handles.push(thread::spawn(move || {
                b.wait();
                s.acknowledge_and_discard_retained_failure(true)
            }));
        }
        barrier.wait();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|r| **r == Err(DiscardFailureError::NoRecord))
                .count(),
            7
        );
        assert!(
            supervisor
                .retained_failure_status()
                .unwrap()
                .discarded_after_acknowledgement
        );
        assert_eq!(channel.received.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn poisoned_state_rejects_and_returns_failure_without_overwrite() {
        let supervisor = Arc::new(Supervisor::new());
        let poisoned = supervisor.clone();
        let _ = thread::spawn(move || {
            let _guard = poisoned.state.lock().unwrap();
            panic!("synthetic state poison");
        })
        .join();
        let returned = match supervisor.record_loop_failure(failure(vec![4], 40)) {
            Ok(()) => panic!("accepted into poisoned state"),
            Err(failure) => failure,
        };
        let packet = returned.retained.unwrap();
        assert_eq!((packet.bytes, packet.address.timestamp), (vec![4], 40));
        assert!(supervisor.has_retained_loop_failure().is_err());
        assert_eq!(
            supervisor.retained_failure_status(),
            Err(DiscardFailureError::StateUnavailable)
        );
        assert_eq!(
            supervisor.acknowledge_and_discard_retained_failure(false),
            Err(DiscardFailureError::ConsentRequired)
        );
        assert_eq!(
            supervisor.acknowledge_and_discard_retained_failure(true),
            Err(DiscardFailureError::StateUnavailable)
        );
        use super::super::worker_handoff::{run_with_handoff, Handoff};
        let channel = Fake::new(false);
        let rejected = run_with_handoff(
            &supervisor,
            &channel,
            &AtomicBool::new(false),
            |bytes, _| vec![bytes.to_vec()],
        );
        let Handoff::Rejected(failure) = rejected else {
            panic!("poison must return ownership")
        };
        let original = failure.retained.unwrap();
        assert_eq!(original.bytes, [1, 2, 3]);
        assert_eq!(original.address.timestamp, 77);
        assert_eq!(original.state, RetainedState::Uncertain);
        assert_eq!(channel.received.load(Ordering::SeqCst), 1);
        assert_eq!(channel.shutdowns.load(Ordering::SeqCst), 0);
        assert_eq!(channel.closes.load(Ordering::SeqCst), 0);
    }
}
