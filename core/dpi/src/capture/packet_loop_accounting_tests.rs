//! Только стенд в памяти для связки СУЩЕСТВУЮЩЕГО packet_loop::run и Ledger.
//! Адаптер ниже заведомо ограничен pass-through одним оригиналом: он не умеет
//! buffering, batch, группу, WinDivert, реальное владение или восстановление.
//! Дублирует тестовые байты и не является production-адаптером.
use super::{run, PacketChannel, ERROR_NO_DATA};
use crate::capture::original_ledger::{Ledger, Packet, ResultKind, ReturnAttempt, Ticket, Token};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    io,
    sync::atomic::{AtomicBool, Ordering},
};

enum Event {
    Packet(Vec<u8>, u32),
    StopThenPacket(Vec<u8>, u32),
    End,
    ReceiveError,
}
#[derive(Clone, Copy)]
enum SendMode {
    Full,
    Error,
    Partial,
    Panic,
}
struct Harness<'a> {
    stop: &'a AtomicBool,
    events: RefCell<VecDeque<Event>>,
    ledger: RefCell<Ledger<u32>>,
    active_token: Cell<Option<Token>>,
    in_flight: Cell<Option<Ticket>>,
    attempts: RefCell<Vec<(Vec<u8>, u32)>>,
    rejected: RefCell<Option<Packet<u32>>>,
    send: SendMode,
    bound_attempt: bool,
}
impl<'a> Harness<'a> {
    fn new(stop: &'a AtomicBool, events: Vec<Event>, mode: SendMode, bytes: usize) -> Self {
        Self {
            stop,
            events: RefCell::new(events.into()),
            ledger: RefCell::new(Ledger::new(4, bytes).unwrap()),
            active_token: Cell::new(None),
            in_flight: Cell::new(None),
            attempts: RefCell::new(Vec::new()),
            rejected: RefCell::new(None),
            send: mode,
            bound_attempt: false,
        }
    }
    // После ошибки packet_loop источник мог остаться с невычитанными данными.
    fn note_loop_result(&self, result: &io::Result<()>) {
        if result.is_err() {
            self.ledger.borrow_mut().note_loss();
        }
    }
}
impl PacketChannel for Harness<'_> {
    type Address = u32;
    fn receive_packet(&self) -> io::Result<(Vec<u8>, u32)> {
        if self.active_token.get().is_some() || self.in_flight.get().is_some() {
            self.ledger.borrow_mut().note_loss();
            return Err(io::Error::other("previous synthetic original unresolved"));
        }
        let event = self
            .events
            .borrow_mut()
            .pop_front()
            .expect("test script exhausted");
        let (bytes, address) = match event {
            Event::Packet(bytes, address) => (bytes, address),
            Event::StopThenPacket(bytes, address) => {
                self.stop.store(true, Ordering::Release);
                (bytes, address)
            }
            Event::End => {
                if self.stop.load(Ordering::Acquire) {
                    let mut ledger = self.ledger.borrow_mut();
                    ledger.request_stop();
                    ledger.source_end().unwrap();
                } else {
                    self.ledger.borrow_mut().note_loss();
                }
                return Err(io::Error::from_raw_os_error(ERROR_NO_DATA));
            }
            Event::ReceiveError => {
                self.ledger.borrow_mut().note_loss();
                return Err(io::Error::other("synthetic receive failure"));
            }
        };
        let mut ledger = self.ledger.borrow_mut();
        if self.stop.load(Ordering::Acquire) {
            ledger.request_stop();
        }
        // Только тест: оригинал дублируется между run и ledger.
        match ledger.receive(Packet::new(bytes.clone(), address)) {
            Ok(token) => {
                self.active_token.set(Some(token));
                Ok((bytes, address))
            }
            Err(rejected) => {
                *self.rejected.borrow_mut() = Some(rejected.packet);
                Err(io::Error::other("synthetic ledger rejected input"))
            }
        }
    }
    fn send_packet(&self, bytes: &[u8], address: &u32) -> io::Result<usize> {
        let token = self
            .active_token
            .take()
            .expect("expected synthetic original");
        if self.bound_attempt {
            let outcome = self
                .ledger
                .borrow_mut()
                .attempt_return(token, |original| {
                    assert_eq!(original.bytes(), bytes, "pass-through only");
                    assert_eq!(original.metadata(), address);
                    self.attempts
                        .borrow_mut()
                        .push((original.bytes().to_vec(), *original.metadata()));
                    match self.send {
                        SendMode::Full => Ok(original.bytes().len()),
                        SendMode::Error => Err(io::Error::other("synthetic send error")),
                        SendMode::Partial => Ok(original.bytes().len().saturating_sub(1)),
                        SendMode::Panic => panic!("synthetic send panic"),
                    }
                })
                .map_err(|e| io::Error::other(format!("ledger error: {e:?}")))?;
            return match outcome {
                ReturnAttempt::Accepted => Ok(bytes.len()),
                ReturnAttempt::Partial { reported, .. } => Ok(reported),
                ReturnAttempt::Error(error) => Err(error),
                ReturnAttempt::Unwind => Err(io::Error::other("send panic; результат неизвестен")),
            };
        }
        let ticket = {
            let mut ledger = self.ledger.borrow_mut();
            let original = ledger.held(token).unwrap();
            assert_eq!(
                original.bytes(),
                bytes,
                "adapter supports pass-through only"
            );
            assert_eq!(original.metadata(), address);
            ledger.begin_return(token).unwrap()
        };
        self.in_flight.set(Some(ticket));
        self.attempts.borrow_mut().push((bytes.to_vec(), *address));
        // Panic намеренно не перехватывается здесь, чтобы проверить, что
        // внешний catch в send_packets не завершает ledger автоматически.
        if matches!(self.send, SendMode::Panic) {
            panic!("synthetic send panic");
        }
        let (result, returned) = match self.send {
            SendMode::Full => (ResultKind::Accepted, Ok(bytes.len())),
            SendMode::Error => (
                ResultKind::Error,
                Err(io::Error::other("synthetic send error")),
            ),
            SendMode::Partial => (ResultKind::Partial, Ok(bytes.len().saturating_sub(1))),
            SendMode::Panic => unreachable!(),
        };
        self.ledger.borrow_mut().finish(ticket, result).unwrap();
        self.in_flight.set(None);
        returned
    }
}

#[test]
fn pass_through_and_late_drain_inputs_are_accounted_in_existing_loop() {
    let stop = AtomicBool::new(false);
    let harness = Harness::new(
        &stop,
        vec![
            Event::Packet(vec![1, 2], 10),
            Event::StopThenPacket(vec![3, 4], 20),
            Event::Packet(vec![5], 30),
            Event::End,
        ],
        SendMode::Full,
        1024,
    );
    let mut processed = 0;
    let result = run(&harness, &stop, |bytes, _| {
        processed += 1;
        vec![bytes.to_vec()]
    });
    harness.note_loop_result(&result);
    assert!(result.is_ok());
    assert_eq!(processed, 1);
    assert_eq!(
        *harness.attempts.borrow(),
        vec![(vec![1, 2], 10), (vec![3, 4], 20), (vec![5], 30)]
    );
    assert!(harness.ledger.borrow().accounted()); // локально, не доставка/close
}

#[test]
fn send_error_or_partial_marks_uncertain_and_does_not_retry_or_read_more() {
    for mode in [SendMode::Error, SendMode::Partial] {
        let stop = AtomicBool::new(true);
        let harness = Harness::new(
            &stop,
            vec![
                Event::Packet(vec![1, 2], 10),
                Event::Packet(vec![3], 20),
                Event::End,
            ],
            mode,
            1024,
        );
        let result = run(&harness, &stop, |_, _| panic!("drain never processes"));
        harness.note_loop_result(&result);
        assert!(result.is_err());
        assert_eq!(*harness.attempts.borrow(), vec![(vec![1, 2], 10)]);
        assert_eq!(harness.events.borrow().len(), 2);
        let snapshot = harness.ledger.borrow().snapshot();
        assert_eq!(snapshot.uncertain, 1);
        assert!(snapshot.fault && !snapshot.source_ended);
        assert!(!harness.ledger.borrow().accounted());
    }
}

#[test]
fn external_catch_of_send_panic_does_not_finish_ledger_ticket() {
    let stop = AtomicBool::new(false);
    let harness = Harness::new(
        &stop,
        vec![Event::Packet(vec![1, 2], 10)],
        SendMode::Panic,
        1024,
    );
    let result = run(&harness, &stop, |bytes, _| vec![bytes.to_vec()]);
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("результат неизвестен"));
    assert_eq!(*harness.attempts.borrow(), vec![(vec![1, 2], 10)]);
    let snapshot = harness.ledger.borrow().snapshot();
    assert_eq!((snapshot.returning, snapshot.uncertain), (1, 0));
    assert!(!harness.ledger.borrow().accounted());
    // Это обязанность будущего владельца операции, не автоматический retry.
    let ticket = harness.in_flight.take().unwrap();
    harness
        .ledger
        .borrow_mut()
        .finish(ticket, ResultKind::Unknown)
        .unwrap();
    let snapshot = harness.ledger.borrow().snapshot();
    assert_eq!((snapshot.returning, snapshot.uncertain), (0, 1));
    assert!(snapshot.fault);
}

#[test]
fn rejected_capacity_keeps_test_packet_without_assuming_return_or_delivery() {
    let stop = AtomicBool::new(false);
    let harness = Harness::new(
        &stop,
        vec![Event::Packet(vec![1, 2, 3], 7)],
        SendMode::Full,
        1,
    );
    let result = run(&harness, &stop, |bytes, _| vec![bytes.to_vec()]);
    harness.note_loop_result(&result);
    assert!(result.is_err());
    assert!(harness.attempts.borrow().is_empty());
    assert_eq!(
        harness.rejected.borrow_mut().take().unwrap().into_parts(),
        (vec![1, 2, 3], 7)
    );
    let snapshot = harness.ledger.borrow().snapshot();
    assert!(snapshot.rejected_input && snapshot.fault && !snapshot.source_ended);
}

#[test]
fn receive_error_or_end_without_stop_is_not_a_clean_drain() {
    for event in [Event::ReceiveError, Event::End] {
        let stop = AtomicBool::new(false);
        let harness = Harness::new(&stop, vec![event], SendMode::Full, 1024);
        let result = run(&harness, &stop, |bytes, _| vec![bytes.to_vec()]);
        harness.note_loop_result(&result);
        assert!(result.is_err());
        let snapshot = harness.ledger.borrow().snapshot();
        assert!(snapshot.fault && !snapshot.source_ended);
        assert!(!harness.ledger.borrow().accounted());
    }
}

#[test]
fn bound_attempt_handles_full_and_fault_results_in_existing_loop_without_inflight_leak() {
    for mode in [
        SendMode::Full,
        SendMode::Error,
        SendMode::Partial,
        SendMode::Panic,
    ] {
        let stop = AtomicBool::new(false);
        let mut harness = Harness::new(
            &stop,
            vec![
                Event::StopThenPacket(vec![1, 2], 17),
                Event::Packet(vec![3], 18),
                Event::End,
            ],
            mode,
            1024,
        );
        harness.bound_attempt = true;
        let mut processed = 0;
        let result = run(&harness, &stop, |bytes, _| {
            processed += 1;
            vec![bytes.to_vec()]
        });
        harness.note_loop_result(&result);
        assert_eq!(processed, 0);
        let snapshot = harness.ledger.borrow().snapshot();
        assert_eq!(snapshot.returning, 0);
        assert!(harness.in_flight.get().is_none());
        if matches!(mode, SendMode::Full) {
            assert!(result.is_ok());
            assert_eq!(
                *harness.attempts.borrow(),
                vec![(vec![1, 2], 17), (vec![3], 18)]
            );
            assert!(harness.ledger.borrow().accounted());
        } else {
            assert!(result.is_err());
            assert_eq!(*harness.attempts.borrow(), vec![(vec![1, 2], 17)]);
            assert_eq!(snapshot.uncertain, 1);
            assert!(snapshot.fault && !snapshot.source_ended);
            assert_eq!(harness.events.borrow().len(), 2);
            assert!(!harness.ledger.borrow().accounted());
        }
    }
}

#[test]
fn bound_attempt_holds_no_ticket_after_processor_panic_and_failed_fallback() {
    let stop = AtomicBool::new(false);
    for mode in [SendMode::Error, SendMode::Partial, SendMode::Panic] {
        let mut harness = Harness::new(&stop, vec![Event::Packet(vec![4, 5], 23)], mode, 1024);
        harness.bound_attempt = true;
        let error = run(&harness, &stop, |_, _| -> Vec<Vec<u8>> {
            panic!("synthetic processor failure")
        })
        .unwrap_err();
        assert!(error.to_string().contains("Обработчик DPI"));
        assert_eq!(*harness.attempts.borrow(), vec![(vec![4, 5], 23)]);
        let snapshot = harness.ledger.borrow().snapshot();
        assert_eq!((snapshot.returning, snapshot.uncertain), (0, 1));
        assert!(snapshot.fault);
    }
}
