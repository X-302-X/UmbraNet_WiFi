//! Цикл активного канала, включая вычитывание очереди после Shutdown(RECV).
//! Возврат исходных байтов в API не гарантирует неизменности на проводе:
//! WinDivert 2.2 может пересчитать суммы при снятых флагах checksum.
//! Это не гарантирует доставку пакетов и не снимает предохранитель запуска.
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};

const ERROR_NO_DATA: i32 = 232;

pub(crate) trait PacketChannel {
    type Address: Copy;
    fn receive_packet(&self) -> io::Result<(Vec<u8>, Self::Address)>;
    fn send_packet(&self, packet: &[u8], address: &Self::Address) -> io::Result<usize>;
}

/// Состояние исходного пакета относительно этого цикла, а не доказательство
/// отсутствия побочных эффектов вне него и не разрешение на повторную отправку.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RetainedState {
    /// Непригодный пустой input; цикл не запускал send для него.
    NotAttempted,
    /// Был начат return или batch: результат и эффекты неизвестны.
    Uncertain,
}
// В production-адаптере ниже эти поля пока намеренно не используются.
#[allow(dead_code)]
#[derive(Debug)]
pub(super) struct RetainedOriginal<A> {
    pub bytes: Vec<u8>,
    pub address: A,
    pub state: RetainedState,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FailureStage {
    Receive,
    InvalidInput,
    Processing,
    FallbackSend,
    ReturnSend,
    BatchSend,
}
/// Владеет оригиналом при неопределённой отправке. Drop освобождает память и
/// не возвращает пакет в сеть; никакой автоматический retry не разрешён.
#[allow(dead_code)] // engine пока возвращает только io::Error
#[derive(Debug)]
pub(super) struct LoopFailure<A> {
    pub stage: FailureStage,
    pub error: io::Error,
    pub retained: Option<RetainedOriginal<A>>,
}
fn uncertain<A>(
    stage: FailureStage,
    error: io::Error,
    bytes: Vec<u8>,
    address: A,
) -> LoopFailure<A> {
    LoopFailure {
        stage,
        error,
        retained: Some(RetainedOriginal {
            bytes,
            address,
            state: RetainedState::Uncertain,
        }),
    }
}

/// При ошибке обработки однократно возвращаем оригинал. Ошибка send сохраняет
/// оригинал как неопределённый; даже полный ответ send не доказывает доставку.
fn processing_failure<C: PacketChannel>(
    channel: &C,
    raw: Vec<u8>,
    address: C::Address,
    error: io::Error,
) -> LoopFailure<C::Address> {
    match crate::traffic::reinject::send_packets(std::slice::from_ref(&raw), |packet| {
        channel.send_packet(packet, &address)
    }) {
        Ok(()) => LoopFailure {
            stage: FailureStage::Processing,
            error,
            retained: None,
        },
        Err(send_error) => {
            let combined = io::Error::new(
                send_error.kind(),
                format!("{error}; не удалось вернуть исходный пакет: {send_error}"),
            );
            uncertain(FailureStage::FallbackSend, combined, raw, address)
        }
    }
}

/// Внутренний интерфейс с сохранением оригинала при ошибке send. Не подключён
/// автоматически к Supervisor/fault_drain и не является готовым cleanup. При stop владелец
/// обязан отдельно установить флаг и выполнить Shutdown(RECV). Callback должен
/// только вычислять результат; это не обеспечено типом. При panic=abort, panic
/// вне обработанных callback, зависании или уничтожении процесса сохранность не
/// гарантирована. Все retained записи принадлежат вызывающему, а не драйверу.
pub(super) fn run_preserving<C: PacketChannel>(
    channel: &C,
    stop: &AtomicBool,
    mut process: impl FnMut(&[u8], &C::Address) -> Vec<Vec<u8>>,
) -> Result<(), LoopFailure<C::Address>> {
    loop {
        let (raw, address) = match channel.receive_packet() {
            Ok(value) => value,
            Err(error)
                if error.raw_os_error() == Some(ERROR_NO_DATA) && stop.load(Ordering::Acquire) =>
            {
                return Ok(())
            }
            Err(error) => {
                return Err(LoopFailure {
                    stage: FailureStage::Receive,
                    error,
                    retained: None,
                })
            }
        };
        if raw.is_empty() {
            return Err(LoopFailure {
                stage: FailureStage::InvalidInput,
                error: io::Error::new(io::ErrorKind::InvalidData, "WinDivert вернул пустой пакет"),
                retained: Some(RetainedOriginal {
                    bytes: raw,
                    address,
                    state: RetainedState::NotAttempted,
                }),
            });
        }
        if stop.load(Ordering::Acquire) {
            if let Err(error) =
                crate::traffic::reinject::send_packets(std::slice::from_ref(&raw), |packet| {
                    channel.send_packet(packet, &address)
                })
            {
                return Err(uncertain(FailureStage::ReturnSend, error, raw, address));
            }
            continue;
        }
        let processed = match catch_unwind(AssertUnwindSafe(|| process(&raw, &address))) {
            Ok(packets) => packets,
            Err(_) => {
                return Err(processing_failure(
                    channel,
                    raw,
                    address,
                    io::Error::other("Обработчик DPI завершился с panic"),
                ))
            }
        };
        if stop.load(Ordering::Acquire) {
            if let Err(error) =
                crate::traffic::reinject::send_packets(std::slice::from_ref(&raw), |packet| {
                    channel.send_packet(packet, &address)
                })
            {
                return Err(uncertain(FailureStage::ReturnSend, error, raw, address));
            }
        } else {
            if processed.is_empty() || processed.iter().any(Vec::is_empty) {
                return Err(processing_failure(
                    channel,
                    raw,
                    address,
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Обработка вернула пустую или некорректную пачку",
                    ),
                ));
            }
            if let Err(error) = crate::traffic::reinject::send_packets(&processed, |packet| {
                channel.send_packet(packet, &address)
            }) {
                return Err(uncertain(FailureStage::BatchSend, error, raw, address));
            }
        }
    }
}

/// Совместимость с прежним интерфейсом Engine. ОШИБКА: этот адаптер возвращает
/// только io::Error и отбрасывает сохранённый оригинал. Пока реальный владелец
/// не принимает LoopFailure, включать живой перехват через него нельзя.
/// ERROR_NO_DATA при stop не подтверждает Shutdown, доставку, join или close.
pub(crate) fn run<C: PacketChannel>(
    channel: &C,
    stop: &AtomicBool,
    process: impl FnMut(&[u8], &C::Address) -> Vec<Vec<u8>>,
) -> io::Result<()> {
    run_preserving(channel, stop, process).map_err(|failure| failure.error)
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl PacketChannel for super::windivert::DivertChannel {
    type Address = super::address::WinDivertAddress;
    fn receive_packet(&self) -> io::Result<(Vec<u8>, Self::Address)> {
        self.receive()
    }
    fn send_packet(&self, packet: &[u8], address: &Self::Address) -> io::Result<usize> {
        self.send(packet, address).map(|n| n as usize)
    }
}

// Стенд совместимости использует настоящий run с in-memory каналом. Не
// подключает ledger к WinDivert и намеренно проверяет ограничения адаптера.
#[cfg(test)]
#[path = "packet_loop_accounting_tests.rs"]
mod accounting_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::{Cell, RefCell},
        collections::VecDeque,
    };
    struct Channel {
        queue: RefCell<VecDeque<io::Result<(Vec<u8>, u32)>>>,
        sent: RefCell<Vec<(Vec<u8>, u32)>>,
        partial: Cell<bool>,
    }
    impl Channel {
        fn new(queue: Vec<io::Result<(Vec<u8>, u32)>>) -> Self {
            Self {
                queue: RefCell::new(queue.into()),
                sent: RefCell::new(vec![]),
                partial: Cell::new(false),
            }
        }
    }
    impl PacketChannel for Channel {
        type Address = u32;
        fn receive_packet(&self) -> io::Result<(Vec<u8>, u32)> {
            self.queue
                .borrow_mut()
                .pop_front()
                .expect("missing test receive")
        }
        fn send_packet(&self, p: &[u8], a: &u32) -> io::Result<usize> {
            self.sent.borrow_mut().push((p.to_vec(), *a));
            Ok(if self.partial.get() { 0 } else { p.len() })
        }
    }
    fn no_data() -> io::Result<(Vec<u8>, u32)> {
        Err(io::Error::from_raw_os_error(ERROR_NO_DATA))
    }
    #[test]
    fn stop_drains_originals_and_preserves_address() {
        let c = Channel::new(vec![Ok((vec![1], 10)), Ok((vec![2], 11)), no_data()]);
        let stop = AtomicBool::new(true);
        run(&c, &stop, |_, _| panic!("draining must not modify")).unwrap();
        assert_eq!(*c.sent.borrow(), vec![(vec![1], 10), (vec![2], 11)]);
    }
    #[test]
    fn stop_during_processing_returns_original() {
        let c = Channel::new(vec![Ok((vec![1], 9)), no_data()]);
        let stop = AtomicBool::new(false);
        run(&c, &stop, |_, _| {
            stop.store(true, Ordering::Release);
            vec![vec![99]]
        })
        .unwrap();
        assert_eq!(*c.sent.borrow(), vec![(vec![1], 9)]);
    }
    #[test]
    fn unexpected_eof_and_receive_failures_are_errors_even_when_stopping() {
        for (set, code) in [(false, 232), (true, 5)] {
            let c = Channel::new(vec![Err(io::Error::from_raw_os_error(code))]);
            assert_eq!(
                run(&c, &AtomicBool::new(set), |_, _| vec![])
                    .unwrap_err()
                    .raw_os_error(),
                Some(code)
            );
        }
    }
    #[test]
    fn partial_send_and_empty_results_fail_instead_of_claiming_drain() {
        let c = Channel::new(vec![Ok((vec![1], 0))]);
        c.partial.set(true);
        assert_eq!(
            run(&c, &AtomicBool::new(true), |_, _| vec![])
                .unwrap_err()
                .kind(),
            io::ErrorKind::WriteZero
        );
        let c = Channel::new(vec![Ok((vec![1], 0))]);
        assert_eq!(
            run(&c, &AtomicBool::new(false), |_, _| vec![])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
    #[test]
    fn processing_panic_returns_original_once_and_stops_with_error() {
        let channel = Channel::new(vec![Ok((vec![1, 2, 3], 42))]);
        let result = run(&channel, &AtomicBool::new(false), |_, _| -> Vec<Vec<u8>> {
            panic!("processor failure")
        });
        assert!(result.unwrap_err().to_string().contains("panic"));
        assert_eq!(*channel.sent.borrow(), vec![(vec![1, 2, 3], 42)]);
    }
    #[test]
    fn malformed_batches_are_rejected_before_sending_any_modified_packet() {
        for output in [vec![], vec![vec![9], vec![]], vec![vec![], vec![9]]] {
            let channel = Channel::new(vec![Ok((vec![1, 2], 19))]);
            let result = run(&channel, &AtomicBool::new(false), |_, _| output.clone());
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert_eq!(*channel.sent.borrow(), vec![(vec![1, 2], 19)]);
        }
    }
    #[test]
    fn fallback_send_failure_preserves_both_errors_without_retry() {
        let channel = Channel::new(vec![Ok((vec![1], 3))]);
        channel.partial.set(true);
        let error = run(&channel, &AtomicBool::new(false), |_, _| vec![]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        assert!(error.to_string().contains("пустую"));
        assert!(error
            .to_string()
            .contains("не удалось вернуть исходный пакет"));
        assert_eq!(*channel.sent.borrow(), vec![(vec![1], 3)]);
    }
    #[test]
    fn processing_panic_during_stop_is_not_hidden_by_drain() {
        let channel = Channel::new(vec![Ok((vec![1], 7))]);
        let stop = AtomicBool::new(false);
        let error = run(&channel, &stop, |_, _| -> Vec<Vec<u8>> {
            stop.store(true, Ordering::Release);
            panic!("processing panic during stop")
        })
        .unwrap_err();
        assert!(error.to_string().contains("panic"));
        assert_eq!(*channel.sent.borrow(), vec![(vec![1], 7)]);
    }
    #[test]
    fn failed_modified_send_never_retries_original() {
        let channel = Channel::new(vec![Ok((vec![1], 7))]);
        channel.partial.set(true);
        let error = run(&channel, &AtomicBool::new(false), |_, _| {
            vec![vec![9], vec![8]]
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        assert_eq!(*channel.sent.borrow(), vec![(vec![9], 7)]);
    }
    #[test]
    fn later_send_failure_does_not_duplicate_an_already_sent_fragment() {
        struct FailSecond {
            receives: Cell<usize>,
            sent: RefCell<Vec<(Vec<u8>, u32)>>,
        }
        impl PacketChannel for FailSecond {
            type Address = u32;
            fn receive_packet(&self) -> io::Result<(Vec<u8>, u32)> {
                assert_eq!(self.receives.replace(1), 0);
                Ok((vec![1, 2, 3], 17))
            }
            fn send_packet(&self, packet: &[u8], address: &u32) -> io::Result<usize> {
                let mut sent = self.sent.borrow_mut();
                sent.push((packet.to_vec(), *address));
                if sent.len() == 2 {
                    Err(io::Error::other("вторая отправка не удалась"))
                } else {
                    Ok(packet.len())
                }
            }
        }
        let channel = FailSecond {
            receives: Cell::new(0),
            sent: RefCell::new(vec![]),
        };
        let error = run(&channel, &AtomicBool::new(false), |_, _| {
            vec![vec![9], vec![8], vec![7]]
        })
        .unwrap_err();
        assert!(error.to_string().contains("вторая отправка"));
        assert_eq!(*channel.sent.borrow(), vec![(vec![9], 17), (vec![8], 17)]);
    }
    struct PanicSend {
        queue: RefCell<VecDeque<io::Result<(Vec<u8>, u32)>>>,
        attempts: RefCell<Vec<(Vec<u8>, u32)>>,
        panic_at: usize,
    }
    impl PacketChannel for PanicSend {
        type Address = u32;
        fn receive_packet(&self) -> io::Result<(Vec<u8>, u32)> {
            self.queue
                .borrow_mut()
                .pop_front()
                .expect("missing receive")
        }
        fn send_packet(&self, packet: &[u8], address: &u32) -> io::Result<usize> {
            let mut attempts = self.attempts.borrow_mut();
            attempts.push((packet.to_vec(), *address));
            if attempts.len() == self.panic_at {
                panic!("test: send may already have had a side effect");
            }
            Ok(packet.len())
        }
    }
    #[test]
    fn send_unwind_in_started_batch_never_retries_original_or_remaining_parts() {
        for panic_at in 1..=3 {
            let channel = PanicSend {
                queue: RefCell::new(vec![Ok((vec![1], 17))].into()),
                attempts: RefCell::new(Vec::new()),
                panic_at,
            };
            let error = run(&channel, &AtomicBool::new(false), |_, _| {
                vec![vec![9], vec![8], vec![7]]
            })
            .unwrap_err();
            assert!(error.to_string().contains("результат неизвестен"));
            assert_eq!(
                *channel.attempts.borrow(),
                vec![(vec![9], 17), (vec![8], 17), (vec![7], 17)][..panic_at]
            );
        }
    }
    #[test]
    fn processor_and_fallback_send_unwind_report_both_without_retry() {
        let channel = PanicSend {
            queue: RefCell::new(vec![Ok((vec![1], 17))].into()),
            attempts: RefCell::new(Vec::new()),
            panic_at: 1,
        };
        let error = run(&channel, &AtomicBool::new(false), |_, _| -> Vec<Vec<u8>> {
            panic!("processor failure")
        })
        .unwrap_err();
        let text = error.to_string();
        assert!(text.contains("Обработчик DPI") && text.contains("результат неизвестен"));
        assert_eq!(*channel.attempts.borrow(), vec![(vec![1], 17)]);
    }
    #[test]
    fn send_unwind_during_drain_does_not_claim_completion_or_read_next() {
        let channel = PanicSend {
            queue: RefCell::new(vec![Ok((vec![1], 17)), Ok((vec![2], 18)), no_data()].into()),
            attempts: RefCell::new(Vec::new()),
            panic_at: 1,
        };
        let error = run(&channel, &AtomicBool::new(true), |_, _| {
            panic!("processor during drain")
        })
        .unwrap_err();
        assert!(error.to_string().contains("результат неизвестен"));
        assert_eq!(*channel.attempts.borrow(), vec![(vec![1], 17)]);
        assert_eq!(channel.queue.borrow().len(), 2);
    }
    #[test]
    fn preserving_loop_keeps_original_after_uncertain_batch_or_return() {
        for mode in 0..4 {
            let stop = AtomicBool::new(mode == 0);
            let channel = PanicSend {
                queue: RefCell::new(vec![Ok((vec![1, 2, 3], 42))].into()),
                attempts: RefCell::new(Vec::new()),
                panic_at: if mode == 0 { 1 } else { mode },
            };
            let failure = run_preserving(&channel, &stop, |_, _| vec![vec![9], vec![8], vec![7]])
                .unwrap_err();
            assert_eq!(
                failure.stage,
                if mode == 0 {
                    FailureStage::ReturnSend
                } else {
                    FailureStage::BatchSend
                }
            );
            assert!(failure.error.to_string().contains("результат неизвестен"));
            let retained = failure.retained.unwrap();
            assert_eq!(
                (retained.bytes, retained.address, retained.state),
                (vec![1, 2, 3], 42, RetainedState::Uncertain)
            );
            let expected = if mode == 0 {
                vec![(vec![1, 2, 3], 42)]
            } else {
                vec![(vec![9], 42), (vec![8], 42), (vec![7], 42)][..mode].to_vec()
            };
            assert_eq!(*channel.attempts.borrow(), expected);
        }
    }
    #[test]
    fn preserving_loop_keeps_failed_fallback_and_distinguishes_successful_fallback() {
        for fail_send in [false, true] {
            let channel = Channel::new(vec![Ok((vec![3, 4], 12))]);
            channel.partial.set(fail_send);
            let failure =
                run_preserving(&channel, &AtomicBool::new(false), |_, _| vec![]).unwrap_err();
            assert!(failure.error.to_string().contains("пустую"));
            assert_eq!(*channel.sent.borrow(), vec![(vec![3, 4], 12)]);
            if fail_send {
                assert_eq!(failure.stage, FailureStage::FallbackSend);
                assert!(failure.error.to_string().contains("не удалось вернуть"));
                let retained = failure.retained.unwrap();
                assert_eq!(
                    (retained.bytes, retained.address, retained.state),
                    (vec![3, 4], 12, RetainedState::Uncertain)
                );
            } else {
                assert_eq!(failure.stage, FailureStage::Processing);
                assert!(failure.retained.is_none());
            }
        }
    }
    #[test]
    fn preserving_loop_keeps_empty_input_and_receive_error_has_no_fabricated_packet() {
        let channel = Channel::new(vec![Ok((vec![], 91))]);
        let failure = run_preserving(&channel, &AtomicBool::new(false), |_, _| {
            panic!("not called")
        })
        .unwrap_err();
        assert_eq!(failure.stage, FailureStage::InvalidInput);
        let retained = failure.retained.unwrap();
        assert_eq!(
            (retained.bytes, retained.address, retained.state),
            (vec![], 91, RetainedState::NotAttempted)
        );
        assert!(channel.sent.borrow().is_empty());
        let channel = Channel::new(vec![Err(io::Error::from_raw_os_error(5))]);
        let failure = run_preserving(&channel, &AtomicBool::new(true), |_, _| vec![]).unwrap_err();
        assert_eq!(failure.stage, FailureStage::Receive);
        assert_eq!(failure.error.raw_os_error(), Some(5));
        assert!(failure.retained.is_none());
    }
    #[test]
    fn preserving_loop_keeps_failed_return_when_stop_arrives_during_processing() {
        let stop = AtomicBool::new(false);
        let channel = Channel::new(vec![Ok((vec![8, 9], 55))]);
        channel.partial.set(true);
        let failure = run_preserving(&channel, &stop, |_, _| {
            stop.store(true, Ordering::Release);
            vec![vec![99]]
        })
        .unwrap_err();
        assert_eq!(failure.stage, FailureStage::ReturnSend);
        let retained = failure.retained.unwrap();
        assert_eq!(
            (retained.bytes, retained.address, retained.state),
            (vec![8, 9], 55, RetainedState::Uncertain)
        );
        assert_eq!(*channel.sent.borrow(), vec![(vec![8, 9], 55)]);
    }
    #[test]
    fn normal_processing_sends_in_order_until_error() {
        let c = Channel::new(vec![Ok((vec![1], 7)), no_data()]);
        let result = run(&c, &AtomicBool::new(false), |_, _| vec![vec![2], vec![3]]);
        assert!(result.is_err());
        assert_eq!(*c.sent.borrow(), vec![(vec![2], 7), (vec![3], 7)]);
    }

    // Никакого драйвера, сети или настоящей отправки. Этот стенд вызывает
    // существующий run() только с ручным PacketChannel в памяти.
    mod offline_contract {
        use super::*;
        use crate::{
            store::Store,
            strategy::Strategy,
            traffic::{
                offline_quic_router::Direction,
                offline_uz1_buffer::{Limits, Model, Outcome},
                quic_connections::Config,
                udp_desync::build_fake_udp,
            },
        };
        use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
        use aes::Aes128;
        use aes_gcm::{
            aead::{AeadInPlace, KeyInit as AeadKeyInit},
            Aes128Gcm, Nonce,
        };
        use std::{fs, path::PathBuf, sync::atomic::AtomicU64};

        enum Event {
            Packet(Vec<u8>, u32),
            StopAndEnd,
            Error(i32),
            EndWithoutStop,
        }
        #[derive(Clone, Copy)]
        enum SendFault {
            None,
            Short(usize),
            Error(usize),
        }
        struct MockChannel<'a> {
            events: RefCell<VecDeque<Event>>,
            attempts: RefCell<Vec<(Vec<u8>, u32)>>,
            completed: RefCell<Vec<(Vec<u8>, u32)>>,
            fault: SendFault,
            stop_on_send: Option<usize>,
            stop: &'a AtomicBool,
        }
        impl<'a> MockChannel<'a> {
            fn new(stop: &'a AtomicBool, events: Vec<Event>) -> Self {
                Self {
                    events: RefCell::new(events.into()),
                    attempts: RefCell::new(Vec::new()),
                    completed: RefCell::new(Vec::new()),
                    fault: SendFault::None,
                    stop_on_send: None,
                    stop,
                }
            }
        }
        impl PacketChannel for MockChannel<'_> {
            type Address = u32;
            fn receive_packet(&self) -> io::Result<(Vec<u8>, u32)> {
                match self.events.borrow_mut().pop_front() {
                    Some(Event::Packet(p, a)) => Ok((p, a)),
                    Some(Event::StopAndEnd) => {
                        self.stop.store(true, Ordering::Release);
                        Err(io::Error::from_raw_os_error(ERROR_NO_DATA))
                    }
                    Some(Event::Error(code)) => Err(io::Error::from_raw_os_error(code)),
                    Some(Event::EndWithoutStop) => Err(io::Error::from_raw_os_error(ERROR_NO_DATA)),
                    None => Err(io::Error::other("тест не предусмотрел повторный receive")),
                }
            }
            fn send_packet(&self, p: &[u8], a: &u32) -> io::Result<usize> {
                let n = {
                    let mut calls = self.attempts.borrow_mut();
                    calls.push((p.to_vec(), *a));
                    calls.len()
                };
                if self.stop_on_send == Some(n) {
                    self.stop.store(true, Ordering::Release);
                }
                match self.fault {
                    SendFault::Short(at) if at == n => Ok(p.len().saturating_sub(1)),
                    SendFault::Error(at) if at == n => {
                        Err(io::Error::other("синтетический сбой send"))
                    }
                    _ => {
                        self.completed.borrow_mut().push((p.to_vec(), *a));
                        Ok(p.len())
                    }
                }
            }
        }
        struct Temp(PathBuf);
        impl Temp {
            fn new() -> Self {
                static NEXT: AtomicU64 = AtomicU64::new(0);
                let path = std::env::temp_dir().join(format!(
                    "umbra-mock-contract-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                fs::create_dir(&path).unwrap();
                Self(path)
            }
        }
        impl Drop for Temp {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        fn bytes(s: &str) -> Vec<u8> {
            s.as_bytes()
                .chunks_exact(2)
                .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
                .collect()
        }
        fn udp(payload: &[u8]) -> Vec<u8> {
            let base = bytes("4500001f007b000040118e1cc0000201c63364029c4001bb000bb142616263");
            build_fake_udp(&base, &[], payload).unwrap()
        }
        fn buffer(domain: &str) -> (Temp, Model) {
            let temp = Temp::new();
            let mut store = Store::open(&temp.0).unwrap();
            store.apply("add_domain", domain, true).unwrap();
            let strategy =
                Strategy::from_profile_json(include_str!("../../../../strtegs_Uz/uz1.json"))
                    .unwrap();
            let plan = store.prepare_session(&strategy).unwrap();
            let template =
                include_bytes!("../../tests/fixtures/uz1/quic_initial_www_google_com.bin");
            let model = Model::new(
                plan,
                Config::new(4, 4096, 10, 30, 5).unwrap(),
                Limits::new(4, 4, 8000, 5).unwrap(),
                template,
            )
            .unwrap();
            (temp, model)
        }
        fn mock_initial(pn: u32, frames: &[u8]) -> Vec<u8> {
            mock_initial_with_scid(pn, frames, &[])
        }
        fn mock_initial_with_scid(pn: u32, frames: &[u8], scid: &[u8]) -> Vec<u8> {
            assert!(scid.len() <= 20);
            assert!(frames.len() <= 1162);
            let mut plain = frames.to_vec();
            plain.resize(1162, 0);
            let mut header = vec![
                0xc3, 0, 0, 0, 1, 8, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08,
            ];
            header.push(scid.len() as u8);
            header.extend_from_slice(scid);
            header.extend_from_slice(&[0, 0x44, 0x9e]);
            let pn_offset = header.len();
            header.extend_from_slice(&pn.to_be_bytes());
            let key = [
                0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1,
                0xa2, 0x2d,
            ];
            let hp = [
                0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad,
                0xed, 0xd2,
            ];
            let mut iv = [
                0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c,
            ];
            for (a, b) in iv[4..].iter_mut().zip((pn as u64).to_be_bytes()) {
                *a ^= b;
            }
            <Aes128Gcm as AeadKeyInit>::new_from_slice(&key)
                .unwrap()
                .encrypt_in_place(Nonce::from_slice(&iv), &header, &mut plain)
                .unwrap();
            let mut block = aes::cipher::Block::<Aes128>::clone_from_slice(&plain[..16]);
            <Aes128 as BlockKeyInit>::new_from_slice(&hp)
                .unwrap()
                .encrypt_block(&mut block);
            header[0] ^= block[0] & 0x0f;
            for i in 0..4 {
                header[pn_offset + i] ^= block[1 + i];
            }
            header.extend_from_slice(&plain);
            header
        }
        #[test]
        fn mock_passthrough_returns_each_original_with_original_metadata() {
            let flag = AtomicBool::new(false);
            let mock = MockChannel::new(
                &flag,
                vec![
                    Event::Packet(vec![1, 2, 3], 71),
                    Event::Packet(vec![4, 5], 72),
                    Event::StopAndEnd,
                ],
            );
            run(&mock, &flag, |raw, _| vec![raw.to_vec()]).unwrap();
            assert_eq!(
                *mock.attempts.borrow(),
                vec![(vec![1, 2, 3], 71), (vec![4, 5], 72)]
            );
            assert_eq!(*mock.completed.borrow(), *mock.attempts.borrow());
            // Движок включён: guard больше не блокирует запуск.
            assert!(crate::safety::active_start_guard().is_ok());
        }
        #[test]
        fn mock_stop_before_processing_drains_original_without_calling_processor() {
            let flag = AtomicBool::new(true);
            let mock = MockChannel::new(
                &flag,
                vec![
                    Event::Packet(vec![3, 4], 101),
                    Event::Packet(vec![5], 102),
                    Event::StopAndEnd,
                ],
            );
            run(&mock, &flag, |_, _| {
                panic!("stop должен обходить обработчик")
            })
            .unwrap();
            assert_eq!(
                *mock.attempts.borrow(),
                vec![(vec![3, 4], 101), (vec![5], 102)]
            );
        }
        #[test]
        fn mock_stop_during_processing_returns_only_current_original() {
            let flag = AtomicBool::new(false);
            let mock =
                MockChannel::new(&flag, vec![Event::Packet(vec![1, 2], 6), Event::StopAndEnd]);
            run(&mock, &flag, |_, _| {
                flag.store(true, Ordering::Release);
                vec![vec![8], vec![9]]
            })
            .unwrap();
            assert_eq!(*mock.attempts.borrow(), vec![(vec![1, 2], 6)]);
        }
        #[test]
        fn mock_stop_during_batch_does_not_cancel_remaining_items_in_current_implementation() {
            let flag = AtomicBool::new(false);
            let mut mock = MockChannel::new(
                &flag,
                vec![
                    Event::Packet(vec![1], 11),
                    Event::Packet(vec![2], 12),
                    Event::StopAndEnd,
                ],
            );
            mock.stop_on_send = Some(1);
            let mut processed = 0;
            run(&mock, &flag, |_, _| {
                processed += 1;
                vec![vec![91], vec![92]]
            })
            .unwrap();
            // Важное ограничение: stop не проверяется между send пачки.
            assert_eq!(processed, 1);
            assert_eq!(
                *mock.attempts.borrow(),
                vec![(vec![91], 11), (vec![92], 11), (vec![2], 12)]
            );
        }
        #[test]
        fn mock_partial_or_error_after_first_send_never_claims_rollback_or_retries_original() {
            for fault in [SendFault::Short(2), SendFault::Error(2)] {
                let flag = AtomicBool::new(false);
                let mut mock = MockChannel::new(
                    &flag,
                    vec![Event::Packet(vec![1], 17), Event::Packet(vec![2], 18)],
                );
                mock.fault = fault;
                assert!(run(&mock, &flag, |_, _| vec![
                    vec![8, 9],
                    vec![10, 11],
                    vec![12]
                ])
                .is_err());
                assert_eq!(
                    *mock.attempts.borrow(),
                    vec![(vec![8, 9], 17), (vec![10, 11], 17)]
                );
                assert_eq!(*mock.completed.borrow(), vec![(vec![8, 9], 17)]);
                assert_eq!(mock.events.borrow().len(), 1);
            }
        }
        #[test]
        fn mock_no_data_without_stop_and_other_errors_during_stop_are_not_success() {
            let flag = AtomicBool::new(false);
            let mock = MockChannel::new(&flag, vec![Event::EndWithoutStop]);
            assert_eq!(
                run(&mock, &flag, |raw, _| vec![raw.to_vec()])
                    .unwrap_err()
                    .raw_os_error(),
                Some(ERROR_NO_DATA)
            );
            let flag = AtomicBool::new(true);
            let mock = MockChannel::new(&flag, vec![Event::Error(5)]);
            assert_eq!(
                run(&mock, &flag, |raw, _| vec![raw.to_vec()])
                    .unwrap_err()
                    .raw_os_error(),
                Some(5)
            );
        }
        #[test]
        fn mock_unknown_target_is_passed_through_not_modified() {
            let (_temp, mut model) = buffer("other.example");
            let rfc = include_bytes!("../../tests/fixtures/uz1/quic_rfc9001_client_initial.bin");
            let raw = udp(rfc);
            let flag = AtomicBool::new(false);
            let mock = MockChannel::new(
                &flag,
                vec![Event::Packet(raw.clone(), 222), Event::StopAndEnd],
            );
            run(&mock, &flag, |input, _| {
                assert!(matches!(
                    model.observe(input, Direction::Outbound, 1).unwrap(),
                    Outcome::Rejected { .. }
                ));
                vec![input.to_vec()]
            })
            .unwrap();
            assert_eq!(*mock.attempts.borrow(), vec![(raw, 222)]);
            assert!(!crate::safety::udp_target_verified());
        }
        // Сравнения ниже намеренно показывают НЕсовместимость интерфейсов.
        // Всё исполняется в памяти; они не соединяют модели с живым циклом.
        #[test]
        fn mock_stopped_ledger_cannot_account_for_packets_received_during_drain() {
            use crate::traffic::offline_return_contract::{Contract, Error, Phase};
            let mut ledger = Contract::new(4).unwrap();
            assert_eq!(ledger.stop().phase, Phase::Stopped);
            // Stopped — лишь известные модели записи, не факт пустого источника.
            assert_eq!(ledger.receive(1), Err(Error::Closed));
            let flag = AtomicBool::new(true);
            let mock = MockChannel::new(
                &flag,
                vec![
                    Event::Packet(vec![1], 101),
                    Event::Packet(vec![2], 102),
                    Event::StopAndEnd,
                ],
            );
            run(&mock, &flag, |_, _| panic!("drain bypasses processor")).unwrap();
            assert_eq!(
                *mock.attempts.borrow(),
                vec![(vec![1], 101), (vec![2], 102)]
            );
            assert_eq!(ledger.snapshot().mock_accepted, 0);
        }

        #[test]
        fn mock_action_queue_stop_and_existing_batch_send_have_different_contracts() {
            use crate::traffic::offline_action_queue::{MockResult, Queue, Status};
            let mut queue = Queue::new(&[91, 92]).unwrap();
            let work = queue.begin().unwrap().unwrap();
            let stopped = queue.stop();
            assert_eq!(
                (stopped.status, stopped.waiting, stopped.discarded),
                (Status::StopWaiting, 1, 1)
            );
            let finished = queue.finish(work.ticket, MockResult::Applied).unwrap();
            assert_eq!(
                (finished.status, finished.applied, finished.discarded),
                (Status::Stopped, 1, 1)
            );
            let flag = AtomicBool::new(false);
            let mut mock =
                MockChannel::new(&flag, vec![Event::Packet(vec![1], 11), Event::StopAndEnd]);
            mock.stop_on_send = Some(1);
            run(&mock, &flag, |_, _| vec![vec![91], vec![92]]).unwrap();
            assert_eq!(
                *mock.attempts.borrow(),
                vec![(vec![91], 11), (vec![92], 11)]
            );
        }

        #[test]
        fn mock_drain_send_failure_stops_before_later_queued_packet_and_does_not_retry() {
            for fault in [SendFault::Short(1), SendFault::Error(1)] {
                let flag = AtomicBool::new(true);
                let mut mock = MockChannel::new(
                    &flag,
                    vec![
                        Event::Packet(vec![1, 2], 101),
                        Event::Packet(vec![3, 4], 102),
                        Event::StopAndEnd,
                    ],
                );
                mock.fault = fault;
                assert!(run(&mock, &flag, |_, _| panic!("drain bypasses processor")).is_err());
                assert_eq!(*mock.attempts.borrow(), vec![(vec![1, 2], 101)]);
                assert!(mock.completed.borrow().is_empty());
                assert_eq!(mock.events.borrow().len(), 2);
            }
        }

        #[test]
        fn mock_failed_shutdown_does_not_cancel_already_started_batch() {
            use crate::capture::{
                active_stop::{ActiveChannel, Outcome},
                active_supervisor::{StopClaim, Supervisor},
            };
            use std::sync::{atomic::AtomicUsize, mpsc, Arc, Mutex};
            use std::time::Duration;

            // Ручные задержки дают наблюдать конкретное чередование событий,
            // а не проверяют реальный драйвер или гарантируют все гонки.
            struct Mock {
                received: AtomicUsize,
                sends: Mutex<Vec<Vec<u8>>>,
                entered: Mutex<Option<mpsc::Sender<()>>>,
                release: Mutex<mpsc::Receiver<()>>,
                shutdowns: AtomicUsize,
                closes: AtomicUsize,
            }
            impl PacketChannel for Mock {
                type Address = u32;
                fn receive_packet(&self) -> io::Result<(Vec<u8>, u32)> {
                    match self.received.fetch_add(1, Ordering::SeqCst) {
                        0 => Ok((vec![1], 10)),
                        _ => Err(io::Error::from_raw_os_error(ERROR_NO_DATA)),
                    }
                }
                fn send_packet(&self, packet: &[u8], _: &u32) -> io::Result<usize> {
                    self.sends.lock().unwrap().push(packet.to_vec());
                    if let Some(entered) = self.entered.lock().unwrap().take() {
                        entered.send(()).unwrap();
                        self.release
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(5))
                            .map_err(|_| io::Error::other("mock send не дождался продолжения"))?;
                    }
                    Ok(packet.len())
                }
            }
            impl ActiveChannel for Mock {
                fn shutdown_recv(&self) -> io::Result<()> {
                    self.shutdowns.fetch_add(1, Ordering::SeqCst);
                    Err(io::Error::other("mock shutdown failed"))
                }
                fn close_checked(&self) -> io::Result<()> {
                    self.closes.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            }
            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let channel = Arc::new(Mock {
                received: AtomicUsize::new(0),
                sends: Mutex::new(vec![]),
                entered: Mutex::new(Some(entered_tx)),
                release: Mutex::new(release_rx),
                shutdowns: AtomicUsize::new(0),
                closes: AtomicUsize::new(0),
            });
            let flag = Arc::new(AtomicBool::new(false));
            let (worker_channel, worker_flag) = (Arc::clone(&channel), Arc::clone(&flag));
            let worker = std::thread::spawn(move || {
                run(&*worker_channel, &worker_flag, |_, _| {
                    vec![vec![91], vec![92]]
                })
                .map_err(|e| e.to_string())
            });
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let supervisor = Supervisor::new();
            assert_eq!(supervisor.reserve_user_stop(), StopClaim::User);
            let worker = match supervisor.stop(StopClaim::User, &*channel, &flag, worker) {
                Outcome::ShutdownFailed { worker, error } => {
                    assert!(error.contains("mock shutdown failed"));
                    worker
                }
                _ => panic!("mock shutdown failure must be reported"),
            };
            assert!(flag.load(Ordering::Acquire));
            assert_eq!(channel.shutdowns.load(Ordering::SeqCst), 1);
            assert_eq!(channel.closes.load(Ordering::SeqCst), 0);
            release_tx.send(()).unwrap();
            // NO_DATA в этой заглушке задан тестом, а не получен от драйвера.
            assert!(worker.join().unwrap().is_ok());
            assert_eq!(*channel.sends.lock().unwrap(), vec![vec![91], vec![92]]);
            assert_eq!(channel.closes.load(Ordering::SeqCst), 0);
        }
        #[test]
        fn mock_shutdown_failure_then_worker_cleanup_tracks_drain_and_faults() {
            use crate::capture::{
                active_stop::{ActiveChannel, Outcome},
                active_supervisor::{StopClaim, Supervisor},
            };
            use std::sync::{atomic::AtomicUsize, mpsc, Arc, Mutex};
            use std::time::Duration;

            struct Mock {
                events: Mutex<VecDeque<io::Result<(Vec<u8>, u32)>>>,
                attempts: Mutex<Vec<(Vec<u8>, u32)>>,
                entered: Mutex<Option<mpsc::Sender<()>>>,
                release: Mutex<mpsc::Receiver<()>>,
                send_error_at: Option<usize>,
                close_fails: bool,
                shutdowns: AtomicUsize,
                closes: AtomicUsize,
            }
            impl PacketChannel for Mock {
                type Address = u32;
                fn receive_packet(&self) -> io::Result<(Vec<u8>, u32)> {
                    self.events
                        .lock()
                        .unwrap()
                        .pop_front()
                        .expect("unexpected mock receive")
                }
                fn send_packet(&self, packet: &[u8], address: &u32) -> io::Result<usize> {
                    let n = {
                        let mut calls = self.attempts.lock().unwrap();
                        calls.push((packet.to_vec(), *address));
                        calls.len()
                    };
                    if let Some(tx) = self.entered.lock().unwrap().take() {
                        tx.send(()).unwrap();
                        self.release
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(5))
                            .map_err(|_| io::Error::other("mock send timed out"))?;
                    }
                    if self.send_error_at == Some(n) {
                        return Err(io::Error::other("mock send failed"));
                    }
                    Ok(packet.len())
                }
            }
            impl ActiveChannel for Mock {
                fn shutdown_recv(&self) -> io::Result<()> {
                    self.shutdowns.fetch_add(1, Ordering::SeqCst);
                    Err(io::Error::other("mock shutdown failed"))
                }
                fn close_checked(&self) -> io::Result<()> {
                    self.closes.fetch_add(1, Ordering::SeqCst);
                    if self.close_fails {
                        Err(io::Error::other("mock close failed"))
                    } else {
                        Ok(())
                    }
                }
            }
            // Each scenario is an artificial timeline, not a driver test.
            for scenario in 0..5 {
                let (entered_tx, entered_rx) = mpsc::channel();
                let (release_tx, release_rx) = mpsc::channel();
                let (report_tx, report_rx) = mpsc::channel();
                let end = if scenario == 3 {
                    io::Error::from_raw_os_error(5)
                } else {
                    io::Error::from_raw_os_error(ERROR_NO_DATA)
                };
                let channel = Arc::new(Mock {
                    events: Mutex::new(vec![Ok((vec![1], 10)), Ok((vec![2], 20)), Err(end)].into()),
                    attempts: Mutex::new(vec![]),
                    entered: Mutex::new(Some(entered_tx)),
                    release: Mutex::new(release_rx),
                    send_error_at: match scenario {
                        1 => Some(2),
                        2 => Some(3),
                        _ => None,
                    },
                    close_fails: scenario == 4,
                    shutdowns: AtomicUsize::new(0),
                    closes: AtomicUsize::new(0),
                });
                let flag = Arc::new(AtomicBool::new(false));
                let supervisor = Arc::new(Supervisor::new());
                let notifications = Arc::new(AtomicUsize::new(0));
                let (c, f, s, notice) = (
                    channel.clone(),
                    flag.clone(),
                    supervisor.clone(),
                    notifications.clone(),
                );
                let worker = std::thread::spawn(move || {
                    let result =
                        run(&*c, &f, |_, _| vec![vec![91], vec![92]]).map_err(|e| e.to_string());
                    let report = s
                        .finish_worker(&*c, &f, &result, || {
                            notice.fetch_add(1, Ordering::SeqCst);
                        })
                        .unwrap();
                    report_tx.send((result, report)).unwrap();
                    Err("mock worker recovery".to_string())
                });
                entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                let claim = supervisor.reserve_user_stop();
                assert_eq!(claim, StopClaim::User);
                let worker = match supervisor.stop(claim, &*channel, &flag, worker) {
                    Outcome::ShutdownFailed { worker, error } => {
                        assert!(error.contains("mock shutdown failed"));
                        worker
                    }
                    _ => panic!("shutdown error hidden"),
                };
                // Пока send удерживается заглушкой, cleanup ещё не происходил.
                assert_eq!(channel.shutdowns.load(Ordering::SeqCst), 1);
                assert_eq!(channel.closes.load(Ordering::SeqCst), 0);
                assert!(report_rx.try_recv().is_err());
                release_tx.send(()).unwrap();
                let (result, report) = report_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                assert!(worker.join().unwrap().is_err());
                assert!(report.after_failed_user_shutdown);
                assert_eq!(report.owned_closed, scenario != 4);
                assert!(report
                    .message
                    .contains("предыдущий Shutdown не подтверждён"));
                if scenario == 4 {
                    assert!(report.message.contains("mock close failed"));
                } else {
                    assert!(report.message.contains("могли быть потеряны"));
                }
                assert_eq!(channel.shutdowns.load(Ordering::SeqCst), 1);
                assert_eq!(channel.closes.load(Ordering::SeqCst), 1);
                assert_eq!(notifications.load(Ordering::SeqCst), 1);
                assert_eq!(result.is_err(), matches!(scenario, 1..=3));
                let expected = if scenario == 1 {
                    vec![(vec![91], 10), (vec![92], 10)]
                } else {
                    vec![(vec![91], 10), (vec![92], 10), (vec![2], 20)]
                };
                assert_eq!(*channel.attempts.lock().unwrap(), expected);
                assert_eq!(
                    channel.events.lock().unwrap().len(),
                    match scenario {
                        1 => 2,
                        2 => 1,
                        _ => 0,
                    }
                );
                // NO_DATA и mock close не доказывают реальное опустошение или доставку.
                assert_eq!(supervisor.reserve_user_stop(), StopClaim::Worker);
            }
        }
        #[test]
        fn mock_pending_buffer_cannot_be_represented_by_empty_existing_batch() {
            let (_temp, mut model) = buffer("example.com");
            let raw = udp(&mock_initial(2, &[1])); // допустимый Initial с PING без ClientHello
            let flag = AtomicBool::new(false);
            let mock = MockChannel::new(&flag, vec![Event::Packet(raw.clone(), 223)]);
            let err = run(&mock, &flag, |input, _| {
                assert_eq!(
                    model.observe(input, Direction::Outbound, 1).unwrap(),
                    Outcome::Pending
                );
                vec![] // намеренно ошибочный прямой адаптер, НЕ подключаем к live
            })
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(*mock.attempts.borrow(), vec![(raw.clone(), 223)]);
            // Буфер всё ещё держит копию; без отдельного контракта повторный
            // её возврат мог бы дублировать то, что уже принято mock send.
            let report = model.stop();
            assert_eq!(
                (
                    report.discarded_flows,
                    report.discarded_packets,
                    report.discarded_bytes
                ),
                (1, 1, raw.len())
            );
        }
    }
}
