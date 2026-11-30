//! Эксперимент передачи результата packet_loop координатору.
//!
//! Этот модуль не используется Engine, не открывает канал и не запускает
//! cleanup. В случае отказа координатора исходная ошибка возвращается целиком
//! вызывающему; её нельзя преобразовывать в String и отбрасывать. Для настоящего
//! worker ещё нужен владелец такой ошибки через join и все пути остановки.
//! Код предназначен для синтетических проверок, не для живого перехвата.
use super::{
    active_supervisor::Supervisor,
    address::WinDivertAddress,
    packet_loop::{run_preserving, FailureStage, LoopFailure, PacketChannel},
};
use std::sync::atomic::AtomicBool;

/// Не содержит bytes, address или текста внешней ошибки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PublishedStage {
    Receive,
    InvalidInput,
    Processing,
    FallbackSend,
    ReturnSend,
    BatchSend,
}
impl From<FailureStage> for PublishedStage {
    fn from(stage: FailureStage) -> Self {
        match stage {
            FailureStage::Receive => Self::Receive,
            FailureStage::InvalidInput => Self::InvalidInput,
            FailureStage::Processing => Self::Processing,
            FailureStage::FallbackSend => Self::FallbackSend,
            FailureStage::ReturnSend => Self::ReturnSend,
            FailureStage::BatchSend => Self::BatchSend,
        }
    }
}

/// Отказ содержит полное владение ошибкой: в том числе исходный пакет, если
/// он сохранён циклом. Не реализует Debug, чтобы не выводить пакет случайно.
pub(super) enum Handoff {
    Completed,
    Published(PublishedStage),
    Rejected(LoopFailure<WinDivertAddress>),
}

/// Запускает цикл и однократно пытается передать ошибку в Supervisor.
/// Не инициирует shutdown, drain, close или повторную отправку. Значение
/// Completed означает лишь, что цикл завершился при stop; оно не подтверждает
/// Shutdown/close или доставку. Вариант Rejected обязательно должен сохранить
/// живой владелец: Drop, panic, abort и потеря процесса уничтожают запись.
/// Функция не проверяет чистоту process или настоящую семантику канала.
pub(super) fn run_with_handoff<C: PacketChannel<Address = WinDivertAddress>>(
    supervisor: &Supervisor,
    channel: &C,
    stop: &AtomicBool,
    process: impl FnMut(&[u8], &WinDivertAddress) -> Vec<Vec<u8>>,
) -> Handoff {
    match run_preserving(channel, stop, process) {
        Ok(()) => Handoff::Completed,
        Err(failure) => {
            let stage = failure.stage.into();
            match supervisor.record_loop_failure(failure) {
                Ok(()) => Handoff::Published(stage),
                Err(failure) => Handoff::Rejected(failure),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::packet_loop::{RetainedOriginal, RetainedState};
    use std::{
        collections::VecDeque,
        io,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        },
        thread,
    };

    struct Channel {
        input: Mutex<VecDeque<io::Result<(Vec<u8>, WinDivertAddress)>>>,
        attempts: AtomicUsize,
        fail: bool,
    }
    impl PacketChannel for Channel {
        type Address = WinDivertAddress;
        fn receive_packet(&self) -> io::Result<(Vec<u8>, Self::Address)> {
            self.input
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected receive")
        }
        fn send_packet(&self, packet: &[u8], _: &Self::Address) -> io::Result<usize> {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                Err(io::Error::other("sensitive synthetic error"))
            } else {
                Ok(packet.len())
            }
        }
    }
    fn address(timestamp: i64) -> WinDivertAddress {
        let mut address = WinDivertAddress::default();
        address.timestamp = timestamp;
        address.set_outbound(true);
        address
    }
    fn channel(items: Vec<io::Result<(Vec<u8>, WinDivertAddress)>>, fail: bool) -> Channel {
        Channel {
            input: Mutex::new(items.into()),
            attempts: AtomicUsize::new(0),
            fail,
        }
    }
    fn assert_rejected(handoff: Handoff, expected: &[u8], timestamp: i64) {
        let Handoff::Rejected(failure) = handoff else {
            panic!("error ownership not returned")
        };
        let RetainedOriginal {
            bytes,
            address,
            state,
        } = failure.retained.unwrap();
        assert_eq!(bytes, expected);
        assert_eq!(address.timestamp, timestamp);
        assert!(address.outbound());
        assert_eq!(state, RetainedState::Uncertain);
    }

    #[test]
    fn failed_send_is_published_once_with_safe_summary() {
        let supervisor = Supervisor::new();
        let channel = channel(vec![Ok((vec![11, 22, 33], address(71)))], true);
        let result = run_with_handoff(
            &supervisor,
            &channel,
            &AtomicBool::new(false),
            |bytes, _| vec![bytes.to_vec()],
        );
        let Handoff::Published(stage) = result else {
            panic!("failure not published")
        };
        assert_eq!(stage, PublishedStage::BatchSend);
        assert!(!format!("{stage:?}").contains("11"));
        assert_eq!(channel.attempts.load(Ordering::SeqCst), 1);
        assert_eq!(supervisor.has_retained_loop_failure(), Ok(true));
    }

    #[test]
    fn duplicate_publication_returns_second_original_without_retry() {
        let supervisor = Supervisor::new();
        let first = channel(vec![Ok((vec![1], address(10)))], true);
        let second = channel(vec![Ok((vec![2, 3], address(20)))], true);
        assert!(matches!(
            run_with_handoff(&supervisor, &first, &AtomicBool::new(false), |b, _| vec![
                b.to_vec()
            ]),
            Handoff::Published(_)
        ));
        let rejected = run_with_handoff(&supervisor, &second, &AtomicBool::new(false), |b, _| {
            vec![b.to_vec()]
        });
        assert_rejected(rejected, &[2, 3], 20);
        assert_eq!(supervisor.has_retained_loop_failure(), Ok(true));
        assert_eq!(first.attempts.load(Ordering::SeqCst), 1);
        assert_eq!(second.attempts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn error_ownership_survives_typed_thread_join_if_publication_rejected() {
        let supervisor = Arc::new(Supervisor::new());
        let first = channel(vec![Ok((vec![1], address(10)))], true);
        assert!(matches!(
            run_with_handoff(&supervisor, &first, &AtomicBool::new(false), |b, _| vec![
                b.to_vec()
            ]),
            Handoff::Published(_)
        ));
        let s = supervisor.clone();
        let worker = thread::spawn(move || {
            let channel = channel(vec![Ok((vec![4, 5], address(50)))], true);
            let result = run_with_handoff(&s, &channel, &AtomicBool::new(false), |b, _| {
                vec![b.to_vec()]
            });
            assert_eq!(channel.attempts.load(Ordering::SeqCst), 1);
            result
        });
        let result = worker.join().unwrap_or_else(|_| panic!("worker panicked"));
        assert_rejected(result, &[4, 5], 50);
        assert_eq!(supervisor.has_retained_loop_failure(), Ok(true));
    }

    #[test]
    fn stopped_empty_queue_completes_without_publication_or_send() {
        let supervisor = Supervisor::new();
        let channel = channel(vec![Err(io::Error::from_raw_os_error(232))], false);
        assert!(matches!(
            run_with_handoff(
                &supervisor,
                &channel,
                &AtomicBool::new(true),
                |_, _| panic!("no packet")
            ),
            Handoff::Completed
        ));
        assert_eq!(channel.attempts.load(Ordering::SeqCst), 0);
        assert_eq!(supervisor.has_retained_loop_failure(), Ok(false));
    }

    #[test]
    fn stop_returns_original_once_and_publishes_return_send_failure() {
        let supervisor = Supervisor::new();
        let channel = channel(vec![Ok((vec![8], address(80)))], true);
        let result = run_with_handoff(&supervisor, &channel, &AtomicBool::new(true), |_, _| {
            panic!("stop must bypass processing")
        });
        assert!(matches!(
            result,
            Handoff::Published(PublishedStage::ReturnSend)
        ));
        assert_eq!(channel.attempts.load(Ordering::SeqCst), 1);
        assert_eq!(supervisor.has_retained_loop_failure(), Ok(true));
    }

    #[test]
    fn invalid_empty_input_is_published_without_send() {
        let supervisor = Supervisor::new();
        let channel = channel(vec![Ok((Vec::new(), address(90)))], false);
        let result = run_with_handoff(&supervisor, &channel, &AtomicBool::new(false), |_, _| {
            panic!("empty input")
        });
        assert!(matches!(
            result,
            Handoff::Published(PublishedStage::InvalidInput)
        ));
        assert_eq!(channel.attempts.load(Ordering::SeqCst), 0);
        assert_eq!(supervisor.has_retained_loop_failure(), Ok(true));
    }

    #[test]
    fn bad_processing_and_failed_fallback_publish_original_only_once() {
        let supervisor = Supervisor::new();
        let channel = channel(vec![Ok((vec![9], address(90)))], true);
        let result = run_with_handoff(&supervisor, &channel, &AtomicBool::new(false), |_, _| {
            Vec::new()
        });
        assert!(matches!(
            result,
            Handoff::Published(PublishedStage::FallbackSend)
        ));
        assert_eq!(channel.attempts.load(Ordering::SeqCst), 1);
        assert_eq!(supervisor.has_retained_loop_failure(), Ok(true));
    }

    #[test]
    fn receive_failure_is_a_failure_even_without_retained_packet() {
        let supervisor = Supervisor::new();
        let channel = channel(vec![Err(io::Error::other("private source message"))], false);
        let result = run_with_handoff(&supervisor, &channel, &AtomicBool::new(false), |_, _| {
            panic!("no packet")
        });
        assert!(matches!(
            result,
            Handoff::Published(PublishedStage::Receive)
        ));
        assert_eq!(supervisor.has_retained_loop_failure(), Ok(true));
        assert_eq!(channel.attempts.load(Ordering::SeqCst), 0);
    }
}
