//! ТОЛЬКО тестовый стенд для двух независимых офлайн-моделей.
//! Метки произвольны: не обозначают fake, оригинал, реальные send или порядок e1.
//! Ни один реальный обработчик, драйвер или сеть не участвуют.
use umbranet_dpi::{
    safety,
    traffic::{
        offline_action_queue::{
            Error as QError, MockResult as QResult, Queue, Snapshot as QSnapshot, Status, Ticket,
            Work,
        },
        offline_return_contract::{
            Contract, Error as RError, MockResult as RResult, Phase, Receipt,
            Snapshot as RSnapshot, Token,
        },
    },
};

/// Консервативная гипотеза исключительно стенда: если хотя бы одно условное
/// действие выдано, оно МОГЛО затронуть оригинал. Поэтому стенд не выполняет
/// автоматический fallback и блокирует учёт оригиналов при stop/сбое/завершении.
/// Это не утверждение о содержимом действий и не предлагаемая live-реализация.
struct Harness {
    queue: Queue,
    ledger: Contract,
    originals: Vec<Token>,
    started: bool,
    halted: bool,
}
impl Harness {
    fn new(original_labels: &[u16], action_labels: &[u16]) -> Self {
        assert!(!original_labels.is_empty());
        let mut ledger = Contract::new(original_labels.len()).unwrap();
        let mut originals = Vec::new();
        for label in original_labels {
            let token = ledger.receive(*label).unwrap();
            ledger.hold(token).unwrap();
            originals.push(token);
        }
        Self {
            queue: Queue::new(action_labels).unwrap(),
            ledger,
            originals,
            started: false,
            halted: false,
        }
    }
    fn begin(&mut self) -> Result<Option<Work>, QError> {
        if self.halted {
            return Err(QError::Closed);
        }
        let work = self.queue.begin()?;
        if work.is_some() {
            self.started = true;
        }
        Ok(work)
    }
    fn finish(&mut self, ticket: Ticket, result: QResult) -> Result<QSnapshot, QError> {
        let output = self.queue.finish(ticket, result);
        match output {
            Ok(s)
                if matches!(
                    s.status,
                    Status::Failed | Status::FailedWaiting | Status::Completed
                ) =>
            {
                self.halted = true;
                // Завершение условной очереди не сообщает, что было с оригиналами.
                if self.started || s.status != Status::Completed {
                    self.ledger.loss();
                }
            }
            Err(_) => {
                self.halted = true;
                self.ledger.loss();
            }
            _ => {}
        }
        output
    }
    fn stop(&mut self) -> (QSnapshot, RSnapshot) {
        self.halted = true;
        let queue = self.queue.stop();
        let ledger = if self.started {
            self.ledger.loss()
        } else {
            self.ledger.stop()
        };
        (queue, ledger)
    }
    fn lost(&mut self) -> (Result<QSnapshot, QError>, RSnapshot) {
        self.halted = true;
        let q = self.queue.fail_unknown();
        let r = self.ledger.loss();
        (q, r)
    }
    /// Только тестовая политика: до выдачи любого действия и после stop.
    fn begin_original(&mut self, index: usize) -> Result<(Receipt, u16), RError> {
        if !self.halted || self.started {
            return Err(RError::Closed);
        }
        self.ledger.begin_return(self.originals[index])
    }
    fn finish_original(&mut self, receipt: Receipt, result: RResult) -> Result<RSnapshot, RError> {
        self.ledger.finish_return(receipt, result)
    }
}
fn invariant(q: QSnapshot, r: RSnapshot) {
    assert_eq!(
        q.total,
        q.queued + q.waiting + q.applied + q.failed + q.discarded
    );
    assert!(q.waiting <= 1);
    assert!(r.returning <= 1);
    if r.phase == Phase::Stopped {
        assert_eq!(r.received + r.held + r.returning + r.uncertain, 0);
    }
    if r.uncertain > 0 {
        assert_eq!(r.phase, Phase::Blocked);
    }
}

#[test]
fn stop_before_any_action_keeps_known_originals_for_explicit_mock_return() {
    let mut h = Harness::new(&[18, 18], &[71, 42, 71]);
    assert_eq!(h.begin_original(0), Err(RError::Closed));
    let (q, r) = h.stop();
    invariant(q, r);
    assert_eq!(
        (q.status, q.discarded, r.phase, r.held),
        (Status::Stopped, 3, Phase::Draining, 2)
    );
    // Этот порядок определён только тестом, а не стратегией.
    let (a, label) = h.begin_original(1).unwrap();
    assert_eq!(label, 18);
    assert_eq!(h.begin_original(0), Err(RError::Busy));
    h.finish_original(a, RResult::Accepted).unwrap();
    assert_eq!(h.begin_original(1), Err(RError::Duplicate));
    let (b, _) = h.begin_original(0).unwrap();
    let r = h.finish_original(b, RResult::Accepted).unwrap();
    invariant(h.queue.snapshot(), r);
    assert_eq!((r.phase, r.mock_accepted), (Phase::Stopped, 2));
    assert_eq!(h.begin(), Err(QError::Closed));
    assert!(safety::active_start_guard().is_ok()); // движок включён
    assert!(!safety::udp_target_verified());
}

#[test]
fn stop_while_action_pending_keeps_uncertainty_and_refuses_original_retry() {
    let mut h = Harness::new(&[100], &[9, 8, 7]);
    let work = h.begin().unwrap().unwrap();
    let (q, r) = h.stop();
    invariant(q, r);
    assert_eq!(
        (q.status, q.waiting, q.discarded, r.phase, r.held),
        (Status::StopWaiting, 1, 2, Phase::Blocked, 1)
    );
    assert_eq!(h.begin(), Err(QError::Closed));
    assert_eq!(h.begin_original(0), Err(RError::Closed));
    let (q2, r2) = h.stop();
    assert_eq!((q2, r2), (q, r));
    let q = h.finish(work.ticket, QResult::Applied).unwrap();
    invariant(q, h.ledger.snapshot());
    assert_eq!(q.status, Status::Stopped);
    assert_eq!(h.ledger.snapshot().phase, Phase::Blocked);
    assert_eq!(h.begin_original(0), Err(RError::Closed));
}

#[test]
fn stop_between_actions_and_after_batch_does_not_guess_original_status() {
    for complete in [false, true] {
        let mut h = Harness::new(&[5], &[1, 2]);
        let a = h.begin().unwrap().unwrap();
        h.finish(a.ticket, QResult::Applied).unwrap();
        if complete {
            let b = h.begin().unwrap().unwrap();
            h.finish(b.ticket, QResult::Applied).unwrap();
        }
        let (q, r) = h.stop();
        invariant(q, r);
        assert_eq!(r.phase, Phase::Blocked);
        assert_eq!(r.mock_accepted, 0);
        assert_eq!(r.held, 1);
        assert_eq!(
            q.status,
            if complete {
                Status::Completed
            } else {
                Status::Stopped
            }
        );
        assert_eq!(h.begin_original(0), Err(RError::Closed));
    }
}

#[test]
fn failure_at_every_action_position_aborts_remaining_and_never_resends_original() {
    for fail_at in 0..5 {
        let mut h = Harness::new(&[10, 20], &[1, 2, 3, 4, 5]);
        for _ in 0..fail_at {
            let w = h.begin().unwrap().unwrap();
            h.finish(w.ticket, QResult::Applied).unwrap();
        }
        let w = h.begin().unwrap().unwrap();
        let q = h.finish(w.ticket, QResult::Failed).unwrap();
        let r = h.ledger.snapshot();
        invariant(q, r);
        assert_eq!(
            (q.status, q.applied, q.failed, q.discarded),
            (Status::Failed, fail_at, 1, 4 - fail_at)
        );
        assert_eq!((r.phase, r.held, r.mock_accepted), (Phase::Blocked, 2, 0));
        assert_eq!(h.begin(), Err(QError::Closed));
        assert_eq!(h.begin_original(0), Err(RError::Closed));
    }
}

#[test]
fn missing_action_ack_stays_unresolved_until_valid_mock_ack_and_never_unblocks() {
    let mut h = Harness::new(&[10], &[4, 5]);
    let w = h.begin().unwrap().unwrap();
    let (q, r) = h.lost();
    let q = q.unwrap();
    invariant(q, r);
    assert_eq!(
        (q.status, q.waiting, r.phase),
        (Status::FailedWaiting, 1, Phase::Blocked)
    );
    assert_eq!(h.stop().0.status, Status::FailedWaiting);
    assert_eq!(h.begin_original(0), Err(RError::Closed));
    assert_eq!(
        h.finish(w.ticket, QResult::Applied).unwrap().status,
        Status::Failed
    );
    assert_eq!(h.ledger.snapshot().phase, Phase::Blocked);
}

#[test]
fn wrong_queue_ticket_keeps_actual_work_pending_and_blocks_originals() {
    let mut h = Harness::new(&[10], &[1, 2]);
    let actual = h.begin().unwrap().unwrap();
    let mut other = Queue::new(&[1]).unwrap();
    let foreign = other.begin().unwrap().unwrap();
    assert_eq!(
        h.finish(foreign.ticket, QResult::Applied),
        Err(QError::BadTicket)
    );
    let q = h.queue.snapshot();
    let r = h.ledger.snapshot();
    invariant(q, r);
    assert_eq!(
        (q.status, q.waiting, r.phase),
        (Status::FailedWaiting, 1, Phase::Blocked)
    );
    assert_eq!(
        h.finish(actual.ticket, QResult::Applied).unwrap().status,
        Status::Failed
    );
    assert_eq!(h.begin_original(0), Err(RError::Closed));
}

#[test]
fn uncertain_mock_original_return_stops_other_returns_without_retries() {
    for outcome in [RResult::Error, RResult::Partial, RResult::Unknown] {
        let mut h = Harness::new(&[4, 5], &[9]);
        h.stop();
        let (r, _) = h.begin_original(0).unwrap();
        let snapshot = h.finish_original(r, outcome).unwrap();
        invariant(h.queue.snapshot(), snapshot);
        assert_eq!(
            (snapshot.phase, snapshot.uncertain, snapshot.held),
            (Phase::Blocked, 1, 1)
        );
        assert_eq!(h.begin_original(0), Err(RError::Closed));
        assert_eq!(h.begin_original(1), Err(RError::Closed));
        assert_eq!(h.stop().1.phase, Phase::Blocked);
    }
}

#[test]
fn stop_at_all_boundaries_never_assumes_that_begun_action_was_cancelled() {
    for started_before_stop in 0..=5 {
        for waiting in [false, true] {
            if waiting && started_before_stop == 5 {
                continue;
            }
            let mut h = Harness::new(&[7], &[0, 1, 2, 3, 4]);
            for _ in 0..started_before_stop {
                let w = h.begin().unwrap().unwrap();
                h.finish(w.ticket, QResult::Applied).unwrap();
            }
            let pending = if waiting {
                Some(h.begin().unwrap().unwrap())
            } else {
                None
            };
            let (q, r) = h.stop();
            invariant(q, r);
            let any_action = started_before_stop > 0 || waiting;
            assert_eq!(
                r.phase,
                if any_action {
                    Phase::Blocked
                } else {
                    Phase::Draining
                }
            );
            assert_eq!(h.begin(), Err(QError::Closed));
            if let Some(w) = pending {
                assert_eq!(q.status, Status::StopWaiting);
                h.finish(w.ticket, QResult::Applied).unwrap();
            }
            if any_action {
                assert_eq!(h.begin_original(0), Err(RError::Closed));
            } else {
                let (r, _) = h.begin_original(0).unwrap();
                assert_eq!(
                    h.finish_original(r, RResult::Accepted).unwrap().phase,
                    Phase::Stopped
                );
            }
        }
    }
}

#[test]
fn empty_queue_has_no_started_actions_and_can_be_stopped_without_guessing() {
    let mut h = Harness::new(&[2], &[]);
    assert_eq!(h.begin(), Ok(None));
    let (q, r) = h.stop();
    invariant(q, r);
    assert_eq!((q.status, r.phase), (Status::Completed, Phase::Draining));
    let (receipt, _) = h.begin_original(0).unwrap();
    assert_eq!(
        h.finish_original(receipt, RResult::Accepted).unwrap().phase,
        Phase::Stopped
    );
}

#[test]
fn repeated_stop_while_mock_original_is_inflight_never_confirms_it_early() {
    let mut h = Harness::new(&[1], &[99]);
    h.stop();
    let (receipt, _) = h.begin_original(0).unwrap();
    let (q, r) = h.stop();
    invariant(q, r);
    assert_eq!(
        (q.status, r.phase, r.returning, r.mock_accepted),
        (Status::Stopped, Phase::Draining, 1, 0)
    );
    assert_eq!(h.begin_original(0), Err(RError::Duplicate));
    let r = h.finish_original(receipt, RResult::Accepted).unwrap();
    assert_eq!(
        (r.phase, r.returning, r.mock_accepted),
        (Phase::Stopped, 0, 1)
    );
}

#[test]
fn missing_ack_at_each_position_keeps_outstanding_work_and_blocks_fallback() {
    for missing_at in 0..5 {
        let mut h = Harness::new(&[7], &[2, 4, 6, 8, 10]);
        for _ in 0..missing_at {
            let w = h.begin().unwrap().unwrap();
            h.finish(w.ticket, QResult::Applied).unwrap();
        }
        let w = h.begin().unwrap().unwrap();
        let (q, r) = h.lost();
        let q = q.unwrap();
        invariant(q, r);
        assert_eq!(
            (q.status, q.applied, q.waiting, q.discarded),
            (Status::FailedWaiting, missing_at, 1, 4 - missing_at)
        );
        assert_eq!(r.phase, Phase::Blocked);
        assert_eq!(h.begin_original(0), Err(RError::Closed));
        let q = h.finish(w.ticket, QResult::Failed).unwrap();
        invariant(q, h.ledger.snapshot());
        assert_eq!((q.status, q.failed), (Status::Failed, 1));
        assert_eq!(h.ledger.snapshot().phase, Phase::Blocked);
    }
}

#[test]
fn duplicate_original_ack_during_drain_does_not_release_other_original() {
    let mut h = Harness::new(&[1, 2], &[9]);
    h.stop();
    let (receipt, _) = h.begin_original(0).unwrap();
    h.finish_original(receipt, RResult::Accepted).unwrap();
    assert_eq!(
        h.finish_original(receipt, RResult::Accepted),
        Err(RError::BadReceipt)
    );
    assert_eq!(h.ledger.snapshot().phase, Phase::Blocked);
    assert_eq!(h.begin_original(1), Err(RError::Closed));
}

#[test]
fn deterministic_mixed_events_preserve_conservative_batch_invariants() {
    for seed in 0..512u32 {
        let mut h = Harness::new(&[10, 20], &[3, 4, 5, 6]);
        let mut q_other = Queue::new(&[8]).unwrap();
        let mut q_ticket = q_other.begin().unwrap().unwrap().ticket;
        let mut r_other = Contract::new(1).unwrap();
        let t = r_other.receive(8).unwrap();
        let mut r_receipt = r_other.begin_return(t).unwrap().0;
        let mut x = seed.wrapping_add(0x13579246);
        for _ in 0..32 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let before = h.ledger.snapshot();
            invariant(h.queue.snapshot(), before);
            match x % 9 {
                0 => {
                    if let Ok(Some(work)) = h.begin() {
                        q_ticket = work.ticket;
                    }
                }
                1 => {
                    let _ = h.finish(q_ticket, QResult::Applied);
                }
                2 => {
                    let _ = h.finish(q_ticket, QResult::Failed);
                }
                3 => {
                    let _ = h.stop();
                }
                4 => {
                    let _ = h.lost();
                }
                5 => {
                    if let Ok((receipt, _)) = h.begin_original(0) {
                        r_receipt = receipt;
                    }
                }
                6 => {
                    let _ = h.finish_original(r_receipt, RResult::Accepted);
                }
                7 => {
                    let _ = h.finish_original(r_receipt, RResult::Unknown);
                }
                _ => {
                    let _ = h.queue.snapshot();
                }
            }
            let q = h.queue.snapshot();
            let r = h.ledger.snapshot();
            invariant(q, r);
            assert_eq!(
                r.received + r.held + r.returning + r.mock_accepted + r.uncertain,
                2
            );
            if before.phase == Phase::Blocked {
                assert_eq!(r.phase, Phase::Blocked);
            }
            if h.started && h.halted {
                assert_eq!(r.phase, Phase::Blocked);
                assert_eq!(r.mock_accepted, 0);
            }
        }
    }
}
