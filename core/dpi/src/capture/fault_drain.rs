//! Экспериментальный ограниченный drain ПОСЛЕ уже случившегося сбоя.
//! НЕ подключён к Engine, WinDivert или Supervisor. Не повторяет ранее
//! начатую операцию и не обрабатывает прежние Held/Uncertain. Экспериментальная
//! передача владения сохраняет LoopFailure рядом с отчётом; другие записи
//! обязан сохранять отдельный владелец. Разрешение на продолжение и подтверждение shutdown
//! передаются вызывающим; здесь не проверяется их подлинность. Выполнение на
//! синтетическом канале не доказывает безопасность такого порядка в сети.
//!
//! Каждое новое событие источника получает максимум одну попытку. При сбое
//! оно остаётся в отчёте Uncertain; дальнейшие события могут быть обработаны,
//! но их порядок/доставка не гарантируются. Ошибка первого пути необратима:
//! даже полное вычитывание не называется чистым восстановлением. Если отчёт
//! или процесс уничтожен, сохраняемые пакеты теряются. Нет crash recovery.
use super::packet_loop::{LoopFailure, PacketChannel};
use std::{
    io,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::atomic::{AtomicBool, Ordering},
};

const ERROR_NO_DATA: i32 = 232;
const MAX_PACKETS: usize = 256;
const MAX_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub(super) enum SendFailure {
    Error(io::Error),
    UnexpectedLength { expected: usize, reported: usize },
    Unwind,
}
/// Исходные байты и metadata только одного полученного события.
#[derive(Debug)]
pub(super) enum Retained<A> {
    /// Операция началась и могла иметь побочный эффект: повтор запрещён.
    Uncertain {
        bytes: Vec<u8>,
        address: A,
        failure: SendFailure,
    },
    /// Не отправлялся этим drain, но это не доказывает отсутствие действия вне него.
    NotAttempted { bytes: Vec<u8>, address: A },
}
#[derive(Debug)]
pub(super) enum EndReason {
    SourceEnded,
    ReceiveError(io::Error),
    PacketLimit,
    MemoryLimit,
    EmptyPacket,
    StopFlagCleared,
}
#[derive(Debug)]
pub(super) struct Report<A> {
    /// Безусловно true: прежний сбой не исправляется успешным drain.
    pub previous_fault: bool,
    pub received: usize,
    pub accepted_by_callback: usize,
    pub attempted: usize,
    pub retained_capacity: usize,
    /// Сумма capacity retained ограничена лимитом, за исключением одного
    /// NotAttempted, который не удалось разместить после получения из канала.
    pub retained: Vec<Retained<A>>,
    pub end: EndReason,
}

/// Совместный отчёт сохраняет первоначальную ошибку и новый drain отдельно.
/// Только структура в памяти: её уничтожение теряет хранимые байты.
#[derive(Debug)]
pub(super) struct RecoveryReport<A> {
    pub initial: LoopFailure<A>,
    pub drain: Report<A>,
}
/// При отказе до I/O вызывающий получает прежнюю ошибку и оригинал обратно.
#[derive(Debug)]
pub(super) struct RecoveryRejected<A> {
    pub initial: LoopFailure<A>,
    pub error: io::Error,
}
/// Экспериментальная явная передача владения: не повторяет первоначальный
/// пакет и не отменяет первоначальную ошибку. НЕ вызывает Shutdown и НЕ связан
/// с реальным Supervisor; bool — только заявление вызывающего. Сбой/потеря
/// процесса или panic вне обработанных callback могут уничтожить все записи.
pub(super) fn continue_after_failure<C: PacketChannel>(
    channel: &C,
    stop: &AtomicBool,
    shutdown_confirmed: bool,
    packet_limit: usize,
    retained_limit: usize,
    initial: LoopFailure<C::Address>,
) -> Result<RecoveryReport<C::Address>, RecoveryRejected<C::Address>> {
    match drain_after_fault(
        channel,
        stop,
        shutdown_confirmed,
        packet_limit,
        retained_limit,
    ) {
        Ok(drain) => Ok(RecoveryReport { initial, drain }),
        Err(error) => Err(RecoveryRejected { initial, error }),
    }
}

/// Только для контролируемых экспериментов. До вызова владелец обязан отдельно
/// сообщить stop, завершить либо зафиксировать прежнюю операцию и проверить
/// успешный shutdown приёма. `shutdown_confirmed` — утверждение вызывающего,
/// НЕ доказательство состояния драйвера. Если оно ложно, никакого I/O нет.
///
/// Предел packet_limit не предполагает, что очередь опустела. Лимит capacity
/// ограничивает уже удержанные Vec, но не метаданные, внутренние структуры,
/// временные копии и одно принятое событие, которое не поместилось. Нет
/// таймера: блокирующие receive/send могут зависнуть. Нельзя использовать эту
/// политику для реального трафика до проверки задержек, порядка, offload,
/// границ буфера, повторов, остановки и восстановления после crash.
pub(super) fn drain_after_fault<C: PacketChannel>(
    channel: &C,
    stop: &AtomicBool,
    shutdown_confirmed: bool,
    packet_limit: usize,
    retained_limit: usize,
) -> io::Result<Report<C::Address>> {
    if !shutdown_confirmed || !stop.load(Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "drain требует stop и заявленного shutdown",
        ));
    }
    if packet_limit == 0
        || packet_limit > MAX_PACKETS
        || retained_limit == 0
        || retained_limit > MAX_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "некорректные границы drain",
        ));
    }
    let mut report = Report {
        previous_fault: true,
        received: 0,
        accepted_by_callback: 0,
        attempted: 0,
        retained_capacity: 0,
        retained: Vec::new(),
        end: EndReason::PacketLimit,
    };
    loop {
        if !stop.load(Ordering::Acquire) {
            report.end = EndReason::StopFlagCleared;
            break;
        }
        if report.received == packet_limit {
            report.end = EndReason::PacketLimit;
            break;
        }
        let (bytes, address) = match channel.receive_packet() {
            Ok(packet) => packet,
            Err(error) if error.raw_os_error() == Some(ERROR_NO_DATA) => {
                report.end = if stop.load(Ordering::Acquire) {
                    EndReason::SourceEnded
                } else {
                    EndReason::StopFlagCleared
                };
                break;
            }
            Err(error) => {
                report.end = EndReason::ReceiveError(error);
                break;
            }
        };
        report.received += 1;
        if !stop.load(Ordering::Acquire) {
            report
                .retained
                .push(Retained::NotAttempted { bytes, address });
            report.end = EndReason::StopFlagCleared;
            break;
        }
        if bytes.is_empty() {
            report
                .retained
                .push(Retained::NotAttempted { bytes, address });
            report.end = EndReason::EmptyPacket;
            break;
        }
        // Забронировать место на случай неопределённого результата ДО send.
        // Одно не поместившееся событие возвращается владельцу, а не теряется.
        if report
            .retained_capacity
            .checked_add(bytes.capacity())
            .is_none_or(|n| n > retained_limit)
        {
            report
                .retained
                .push(Retained::NotAttempted { bytes, address });
            report.end = EndReason::MemoryLimit;
            break;
        }
        report.attempted += 1;
        let send = catch_unwind(AssertUnwindSafe(|| channel.send_packet(&bytes, &address)));
        let failure = match send {
            Ok(Ok(sent)) if sent == bytes.len() => {
                report.accepted_by_callback += 1;
                continue;
            }
            Ok(Ok(sent)) => SendFailure::UnexpectedLength {
                expected: bytes.len(),
                reported: sent,
            },
            Ok(Err(error)) => SendFailure::Error(error),
            Err(payload) => {
                // Сохранить событие ДО уничтожения пользовательского payload.
                report.retained_capacity += bytes.capacity();
                report.retained.push(Retained::Uncertain {
                    bytes,
                    address,
                    failure: SendFailure::Unwind,
                });
                // Второй unwind от Drop не даёт вернуть report владельцу;
                // panic=abort, уничтожение процесса и crash не решены.
                drop(payload);
                continue;
            }
        };
        report.retained_capacity += bytes.capacity();
        report.retained.push(Retained::Uncertain {
            bytes,
            address,
            failure,
        });
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::{Cell, RefCell},
        collections::VecDeque,
    };
    #[derive(Clone, Copy)]
    enum Response {
        Full,
        Error,
        Partial,
        Oversize,
        Panic,
        ClearStop,
    }
    enum Input {
        Packet(Vec<u8>, u32),
        End,
        Error,
        ClearStop(Vec<u8>, u32),
    }
    struct Mock<'a> {
        stop: &'a AtomicBool,
        inputs: RefCell<VecDeque<Input>>,
        responses: RefCell<VecDeque<Response>>,
        receives: Cell<usize>,
        attempts: RefCell<Vec<(Vec<u8>, u32)>>,
    }
    impl<'a> Mock<'a> {
        fn new(stop: &'a AtomicBool, inputs: Vec<Input>, responses: Vec<Response>) -> Self {
            Self {
                stop,
                inputs: RefCell::new(inputs.into()),
                responses: RefCell::new(responses.into()),
                receives: Cell::new(0),
                attempts: RefCell::new(Vec::new()),
            }
        }
    }
    impl PacketChannel for Mock<'_> {
        type Address = u32;
        fn receive_packet(&self) -> io::Result<(Vec<u8>, u32)> {
            self.receives.set(self.receives.get() + 1);
            match self
                .inputs
                .borrow_mut()
                .pop_front()
                .expect("unexpected receive")
            {
                Input::Packet(bytes, address) => Ok((bytes, address)),
                Input::End => Err(io::Error::from_raw_os_error(ERROR_NO_DATA)),
                Input::Error => Err(io::Error::other("synthetic receive failed")),
                Input::ClearStop(bytes, address) => {
                    self.stop.store(false, Ordering::Release);
                    Ok((bytes, address))
                }
            }
        }
        fn send_packet(&self, bytes: &[u8], address: &u32) -> io::Result<usize> {
            self.attempts.borrow_mut().push((bytes.to_vec(), *address));
            match self
                .responses
                .borrow_mut()
                .pop_front()
                .expect("unexpected send")
            {
                Response::Full => Ok(bytes.len()),
                Response::Error => Err(io::Error::other("synthetic send failed")),
                Response::Partial => Ok(bytes.len() - 1),
                Response::Oversize => Ok(bytes.len() + 1),
                Response::Panic => panic!("synthetic send panic"),
                Response::ClearStop => {
                    self.stop.store(false, Ordering::Release);
                    Ok(bytes.len())
                }
            }
        }
    }
    #[test]
    fn no_io_without_stop_shutdown_assertion_or_valid_limits() {
        let stop = AtomicBool::new(false);
        let channel = Mock::new(&stop, vec![], vec![]);
        assert!(drain_after_fault(&channel, &stop, true, 1, 8).is_err());
        stop.store(true, Ordering::Release);
        assert!(drain_after_fault(&channel, &stop, false, 1, 8).is_err());
        for (packets, bytes) in [(0, 8), (257, 8), (1, 0), (1, MAX_BYTES + 1)] {
            assert!(drain_after_fault(&channel, &stop, true, packets, bytes).is_err());
        }
        assert_eq!(channel.receives.get(), 0);
        assert!(channel.attempts.borrow().is_empty());
    }
    #[test]
    fn later_new_events_are_distinct_from_an_uncertain_attempt_no_automatic_retry() {
        let stop = AtomicBool::new(true);
        let channel = Mock::new(
            &stop,
            vec![
                Input::Packet(vec![1, 2], 10),
                Input::Packet(vec![1, 2], 11),
                Input::Packet(vec![3], 12),
                Input::End,
            ],
            vec![Response::Error, Response::Partial, Response::Full],
        );
        let result = drain_after_fault(&channel, &stop, true, 4, 100).unwrap();
        assert!(result.previous_fault);
        assert_eq!(
            (
                result.received,
                result.attempted,
                result.accepted_by_callback
            ),
            (3, 3, 1)
        );
        assert!(matches!(result.end, EndReason::SourceEnded));
        assert_eq!(
            *channel.attempts.borrow(),
            vec![(vec![1, 2], 10), (vec![1, 2], 11), (vec![3], 12)]
        );
        assert_eq!(result.retained.len(), 2);
        match &result.retained[0] {
            Retained::Uncertain {
                bytes,
                address,
                failure: SendFailure::Error(error),
            } => {
                assert_eq!(bytes, &[1, 2]);
                assert_eq!(*address, 10);
                assert!(error.to_string().contains("synthetic"));
            }
            _ => panic!("first must remain uncertain"),
        }
        match &result.retained[1] {
            Retained::Uncertain {
                bytes,
                address,
                failure: SendFailure::UnexpectedLength { expected, reported },
            } => {
                assert_eq!(bytes, &[1, 2]);
                assert_eq!(*address, 11);
                assert_eq!((*expected, *reported), (2, 1));
            }
            _ => panic!("second must remain uncertain"),
        }
    }
    #[test]
    fn panic_and_oversize_are_uncertain_not_retried_and_do_not_claim_recovery() {
        let stop = AtomicBool::new(true);
        let channel = Mock::new(
            &stop,
            vec![
                Input::Packet(vec![1], 1),
                Input::Packet(vec![2], 2),
                Input::End,
            ],
            vec![Response::Panic, Response::Oversize],
        );
        let report = drain_after_fault(&channel, &stop, true, 3, 128).unwrap();
        assert_eq!(
            (
                report.attempted,
                report.accepted_by_callback,
                report.retained.len()
            ),
            (2, 0, 2)
        );
        assert!(report.previous_fault && matches!(report.end, EndReason::SourceEnded));
        assert!(matches!(
            &report.retained[0],
            Retained::Uncertain {
                failure: SendFailure::Unwind,
                ..
            }
        ));
        assert!(matches!(
            &report.retained[1],
            Retained::Uncertain {
                failure: SendFailure::UnexpectedLength {
                    expected: 1,
                    reported: 2
                },
                ..
            }
        ));
        assert_eq!(*channel.attempts.borrow(), vec![(vec![1], 1), (vec![2], 2)]);
    }
    #[test]
    fn existing_loop_failure_then_experimental_drain_does_not_resend_first_packet() {
        let stop = AtomicBool::new(true);
        let channel = Mock::new(
            &stop,
            vec![
                Input::Packet(vec![1, 2], 10),
                Input::Packet(vec![3, 4], 11),
                Input::Packet(vec![5], 12),
                Input::End,
            ],
            vec![Response::Error, Response::Partial, Response::Full],
        );
        // run не сохраняет оригинал с неопределённым результатом. Здесь список
        // попыток лишь тестовый свидетель, не механизм live-восстановления.
        let first = crate::capture::packet_loop::run(&channel, &stop, |_, _| {
            panic!("drain must not process")
        });
        assert!(first.is_err());
        assert_eq!(*channel.attempts.borrow(), vec![(vec![1, 2], 10)]);
        let report = drain_after_fault(&channel, &stop, true, 4, 128).unwrap();
        assert_eq!(
            *channel.attempts.borrow(),
            vec![(vec![1, 2], 10), (vec![3, 4], 11), (vec![5], 12)]
        );
        assert_eq!(
            (
                report.received,
                report.attempted,
                report.accepted_by_callback
            ),
            (2, 2, 1)
        );
        assert_eq!(report.retained.len(), 1);
        assert!(matches!(
            &report.retained[0],
            Retained::Uncertain { address: 11, .. }
        ));
        assert!(report.previous_fault && matches!(report.end, EndReason::SourceEnded));
    }
    #[test]
    fn explicit_handoff_keeps_initial_and_later_uncertain_originals_separate() {
        use crate::capture::packet_loop::{run_preserving, FailureStage, RetainedState};
        let stop = AtomicBool::new(true);
        let channel = Mock::new(
            &stop,
            vec![
                Input::Packet(vec![1, 2], 10),
                Input::Packet(vec![3, 4], 11),
                Input::Packet(vec![5], 12),
                Input::End,
            ],
            vec![Response::Error, Response::Partial, Response::Full],
        );
        let failure =
            run_preserving(&channel, &stop, |_, _| panic!("processor during drain")).unwrap_err();
        assert_eq!(failure.stage, FailureStage::ReturnSend);
        let recovery = continue_after_failure(&channel, &stop, true, 4, 128, failure).unwrap();
        let original = recovery.initial.retained.unwrap();
        assert_eq!(
            (original.bytes, original.address, original.state),
            (vec![1, 2], 10, RetainedState::Uncertain)
        );
        assert_eq!(
            (
                recovery.drain.received,
                recovery.drain.attempted,
                recovery.drain.accepted_by_callback
            ),
            (2, 2, 1)
        );
        assert!(
            recovery.drain.previous_fault && matches!(recovery.drain.end, EndReason::SourceEnded)
        );
        assert!(
            matches!(&recovery.drain.retained[0],Retained::Uncertain{bytes,address:11,..} if bytes == &[3,4])
        );
        assert_eq!(
            *channel.attempts.borrow(),
            vec![(vec![1, 2], 10), (vec![3, 4], 11), (vec![5], 12)]
        );
    }
    #[test]
    fn handoff_after_partial_batch_never_replays_original_or_remaining_parts() {
        use crate::capture::packet_loop::{run_preserving, FailureStage, RetainedState};
        let stop = AtomicBool::new(false);
        let channel = Mock::new(
            &stop,
            vec![
                Input::Packet(vec![1, 2], 10),
                Input::Packet(vec![5], 12),
                Input::End,
            ],
            vec![Response::Full, Response::Error, Response::Full],
        );
        let failure =
            run_preserving(&channel, &stop, |_, _| vec![vec![9], vec![8], vec![7]]).unwrap_err();
        assert_eq!(failure.stage, FailureStage::BatchSend);
        // Здесь нет реального shutdown — тест передаёт условное подтверждение.
        stop.store(true, Ordering::Release);
        let recovery = continue_after_failure(&channel, &stop, true, 3, 128, failure).unwrap();
        let original = recovery.initial.retained.unwrap();
        assert_eq!(
            (original.bytes, original.address, original.state),
            (vec![1, 2], 10, RetainedState::Uncertain)
        );
        assert_eq!(
            *channel.attempts.borrow(),
            vec![(vec![9], 10), (vec![8], 10), (vec![5], 12)]
        );
        assert!(
            recovery.drain.previous_fault && matches!(recovery.drain.end, EndReason::SourceEnded)
        );
        assert_eq!(recovery.drain.accepted_by_callback, 1);
    }
    #[test]
    fn rejected_handoff_returns_ownership_and_performs_no_new_io() {
        use crate::capture::packet_loop::{run_preserving, RetainedState};
        let stop = AtomicBool::new(true);
        let channel = Mock::new(
            &stop,
            vec![Input::Packet(vec![1], 10), Input::End],
            vec![Response::Error],
        );
        let failure = run_preserving(&channel, &stop, |_, _| vec![]).unwrap_err();
        assert_eq!(channel.receives.get(), 1);
        let rejected = continue_after_failure(&channel, &stop, false, 2, 128, failure).unwrap_err();
        assert_eq!(rejected.error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(channel.receives.get(), 1);
        let rejected =
            continue_after_failure(&channel, &stop, true, 0, 128, rejected.initial).unwrap_err();
        assert_eq!(rejected.error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(channel.receives.get(), 1);
        stop.store(false, Ordering::Release);
        let rejected =
            continue_after_failure(&channel, &stop, true, 2, 128, rejected.initial).unwrap_err();
        assert_eq!(rejected.error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(channel.receives.get(), 1);
        let original = rejected.initial.retained.unwrap();
        assert_eq!(
            (original.bytes, original.address, original.state),
            (vec![1], 10, RetainedState::Uncertain)
        );
        assert_eq!(*channel.attempts.borrow(), vec![(vec![1], 10)]);
    }
    #[test]
    fn budget_and_empty_input_return_received_packet_without_send() {
        let stop = AtomicBool::new(true);
        let mut oversized = Vec::with_capacity(64);
        oversized.extend_from_slice(&[1, 2]);
        let channel = Mock::new(
            &stop,
            vec![Input::Packet(oversized, 44), Input::End],
            vec![],
        );
        let report = drain_after_fault(&channel, &stop, true, 2, 8).unwrap();
        assert!(matches!(report.end, EndReason::MemoryLimit));
        assert_eq!(
            (report.received, report.attempted, report.retained_capacity),
            (1, 0, 0)
        );
        assert!(channel.attempts.borrow().is_empty());
        assert!(
            matches!(&report.retained[0],Retained::NotAttempted{bytes,address:44} if bytes == &[1,2] && bytes.capacity() >=64)
        );
        let channel = Mock::new(&stop, vec![Input::Packet(vec![], 45)], vec![]);
        let report = drain_after_fault(&channel, &stop, true, 2, 8).unwrap();
        assert!(matches!(report.end, EndReason::EmptyPacket));
        assert!(
            matches!(&report.retained[0],Retained::NotAttempted{bytes,address:45} if bytes.is_empty())
        );
        assert!(channel.attempts.borrow().is_empty());
    }
    #[test]
    fn uncertain_entries_consume_budget_before_next_attempt() {
        let stop = AtomicBool::new(true);
        let mut first = Vec::with_capacity(32);
        first.push(1);
        let mut second = Vec::with_capacity(32);
        second.push(2);
        let limit = first.capacity();
        assert!(second.capacity() > 0);
        let channel = Mock::new(
            &stop,
            vec![
                Input::Packet(first, 1),
                Input::Packet(second, 2),
                Input::End,
            ],
            vec![Response::Error],
        );
        let report = drain_after_fault(&channel, &stop, true, 3, limit).unwrap();
        assert!(matches!(report.end, EndReason::MemoryLimit));
        assert_eq!((report.received, report.attempted), (2, 1));
        assert_eq!(report.retained_capacity, limit);
        assert_eq!(*channel.attempts.borrow(), vec![(vec![1], 1)]);
        assert!(matches!(
            &report.retained[0],
            Retained::Uncertain { address: 1, .. }
        ));
        assert!(
            matches!(&report.retained[1],Retained::NotAttempted{bytes,address:2} if bytes == &[2])
        );
        assert_eq!(channel.inputs.borrow().len(), 1);
    }
    #[test]
    fn bounded_packet_count_does_not_assume_source_was_empty() {
        let stop = AtomicBool::new(true);
        let channel = Mock::new(
            &stop,
            vec![Input::Packet(vec![1], 9), Input::End],
            vec![Response::Full],
        );
        let report = drain_after_fault(&channel, &stop, true, 1, 16).unwrap();
        assert!(matches!(report.end, EndReason::PacketLimit));
        assert_eq!(channel.inputs.borrow().len(), 1);
        assert!(report.previous_fault);
    }
    #[test]
    fn receive_error_and_stop_cleared_do_not_claim_drain_end() {
        let stop = AtomicBool::new(true);
        let channel = Mock::new(
            &stop,
            vec![Input::Packet(vec![1], 9), Input::Error],
            vec![Response::Full],
        );
        let report = drain_after_fault(&channel, &stop, true, 2, 16).unwrap();
        assert!(
            matches!(report.end,EndReason::ReceiveError(ref error) if error.to_string().contains("synthetic"))
        );
        assert_eq!(report.accepted_by_callback, 1);
        let channel = Mock::new(&stop, vec![Input::ClearStop(vec![2], 10)], vec![]);
        let report = drain_after_fault(&channel, &stop, true, 2, 16).unwrap();
        assert!(matches!(report.end, EndReason::StopFlagCleared));
        assert!(
            matches!(&report.retained[0],Retained::NotAttempted{bytes,address:10} if bytes == &[2])
        );
        assert!(channel.attempts.borrow().is_empty());
        stop.store(true, Ordering::Release);
        let channel = Mock::new(
            &stop,
            vec![Input::Packet(vec![3], 11), Input::End],
            vec![Response::ClearStop],
        );
        let report = drain_after_fault(&channel, &stop, true, 2, 16).unwrap();
        assert!(matches!(report.end, EndReason::StopFlagCleared));
        assert_eq!(report.accepted_by_callback, 1);
        assert_eq!(channel.inputs.borrow().len(), 1);
    }
}
