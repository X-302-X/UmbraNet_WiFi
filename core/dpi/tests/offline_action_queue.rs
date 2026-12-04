use umbranet_dpi::{
    safety,
    traffic::offline_action_queue::{Error, MockResult, Queue, Snapshot, Status, Ticket},
};

fn invariant(s: Snapshot) {
    assert_eq!(
        s.total,
        s.queued + s.waiting + s.applied + s.failed + s.discarded
    );
    assert!(s.waiting <= 1);
    match s.status {
        Status::Waiting | Status::StopWaiting | Status::FailedWaiting => assert_eq!(s.waiting, 1),
        _ => assert_eq!(s.waiting, 0),
    }
    if matches!(
        s.status,
        Status::StopWaiting
            | Status::FailedWaiting
            | Status::Stopped
            | Status::Failed
            | Status::Completed
    ) {
        assert_eq!(s.queued, 0);
    }
}
fn work(q: &mut Queue) -> (Ticket, u16) {
    let w = q.begin().unwrap().unwrap();
    (w.ticket, w.label)
}

#[test]
fn executes_only_synthetic_labels_one_at_a_time_fifo() {
    let mut q = Queue::new(&[10, 20, 10, 30]).unwrap();
    invariant(q.snapshot());
    for (i, label) in [10, 20, 10, 30].into_iter().enumerate() {
        let (ticket, seen) = work(&mut q);
        assert_eq!(seen, label);
        assert_eq!(q.begin(), Err(Error::Busy));
        let s = q.finish(ticket, MockResult::Applied).unwrap();
        invariant(s);
        assert_eq!(s.applied, i + 1);
    }
    assert_eq!(q.snapshot().status, Status::Completed);
    assert_eq!(q.begin(), Ok(None));
    assert_eq!(q.stop().status, Status::Completed);
    assert!(safety::active_start_guard().is_ok()); // движок включён
    assert!(!safety::udp_target_verified());
}

#[test]
fn stop_before_start_and_while_waiting_never_issues_more_actions() {
    let mut q = Queue::new(&[1, 2, 3]).unwrap();
    let s = q.stop();
    invariant(s);
    assert_eq!((s.status, s.discarded), (Status::Stopped, 3));
    assert_eq!(q.stop(), s);
    assert_eq!(q.begin(), Err(Error::Closed));
    let mut q = Queue::new(&[1, 2, 3]).unwrap();
    let (t, _) = work(&mut q);
    let s = q.stop();
    invariant(s);
    assert_eq!(
        (s.status, s.queued, s.waiting, s.discarded),
        (Status::StopWaiting, 0, 1, 2)
    );
    assert_eq!(q.stop(), s);
    assert_eq!(q.begin(), Err(Error::Closed));
    let s = q.finish(t, MockResult::Applied).unwrap();
    invariant(s);
    assert_eq!((s.status, s.applied, s.discarded), (Status::Stopped, 1, 2));
    assert_eq!(q.finish(t, MockResult::Applied), Err(Error::Closed));
}

#[test]
fn simulated_failure_discards_remaining_and_never_reports_success() {
    let mut q = Queue::new(&[1, 2, 3, 4]).unwrap();
    let (a, _) = work(&mut q);
    q.finish(a, MockResult::Applied).unwrap();
    let (b, _) = work(&mut q);
    let s = q.finish(b, MockResult::Failed).unwrap();
    invariant(s);
    assert_eq!(
        (s.status, s.applied, s.failed, s.discarded),
        (Status::Failed, 1, 1, 2)
    );
    assert_eq!(q.begin(), Err(Error::Closed));
    assert_eq!(q.stop(), s);
    let mut q = Queue::new(&[1, 2]).unwrap();
    let (t, _) = work(&mut q);
    assert_eq!(q.stop().status, Status::StopWaiting);
    let s = q.finish(t, MockResult::Failed).unwrap();
    invariant(s);
    assert_eq!((s.status, s.failed, s.discarded), (Status::Failed, 1, 1));
}

#[test]
fn missing_ack_keeps_queue_unresolved_after_stop_or_failure() {
    let mut q = Queue::new(&[1, 2]).unwrap();
    let (t, _) = work(&mut q);
    assert_eq!(q.stop().status, Status::StopWaiting);
    let s = q.fail_unknown().unwrap();
    invariant(s);
    assert_eq!(
        (s.status, s.waiting, s.discarded),
        (Status::FailedWaiting, 1, 1)
    );
    assert_eq!(q.stop(), s);
    assert_eq!(q.begin(), Err(Error::Closed));
    assert_eq!(q.fail_unknown().unwrap(), s);
    let s = q.finish(t, MockResult::Applied).unwrap();
    invariant(s);
    assert_eq!((s.status, s.waiting, s.applied), (Status::Failed, 0, 1));
    assert_eq!(q.begin(), Err(Error::Closed));
}

#[test]
fn wrong_cross_session_and_duplicate_ticket_fail_closed_without_erasing_current() {
    let mut q = Queue::new(&[1, 2, 3]).unwrap();
    let mut other = Queue::new(&[1]).unwrap();
    let (a, _) = work(&mut q);
    let (foreign, _) = work(&mut other);
    assert_ne!(a, foreign);
    assert_eq!(
        q.finish(foreign, MockResult::Applied),
        Err(Error::BadTicket)
    );
    let s = q.snapshot();
    invariant(s);
    assert_eq!(
        (s.status, s.waiting, s.discarded),
        (Status::FailedWaiting, 1, 2)
    );
    assert_eq!(q.begin(), Err(Error::Closed));
    let s = q.finish(a, MockResult::Applied).unwrap();
    invariant(s);
    assert_eq!(s.status, Status::Failed);
    assert_eq!(
        other.finish(foreign, MockResult::Applied).unwrap().status,
        Status::Completed
    );
    let mut q = Queue::new(&[1, 2, 3]).unwrap();
    let (a, _) = work(&mut q);
    q.finish(a, MockResult::Applied).unwrap();
    let (b, _) = work(&mut q);
    assert_eq!(q.finish(a, MockResult::Applied), Err(Error::BadTicket));
    assert_eq!(q.snapshot().status, Status::FailedWaiting);
    assert_eq!(
        q.finish(b, MockResult::Applied).unwrap().status,
        Status::Failed
    );
}

#[test]
fn bad_ticket_without_active_operation_revokes_queue() {
    let mut q = Queue::new(&[1, 2]).unwrap();
    let mut other = Queue::new(&[9]).unwrap();
    let (foreign, _) = work(&mut other);
    assert_eq!(
        q.finish(foreign, MockResult::Applied),
        Err(Error::BadTicket)
    );
    let s = q.snapshot();
    invariant(s);
    assert_eq!((s.status, s.discarded), (Status::Failed, 2));
    assert_eq!(q.begin(), Err(Error::Closed));
}

#[test]
fn queue_bounds_and_every_ticket_at_max_capacity() {
    assert!(matches!(Queue::new(&vec![0; 257]), Err(Error::Capacity)));
    let mut empty = Queue::new(&[]).unwrap();
    invariant(empty.snapshot());
    assert_eq!(empty.begin(), Ok(None));
    let labels = (0u16..256).collect::<Vec<_>>();
    let mut q = Queue::new(&labels).unwrap();
    for n in labels {
        let (t, label) = work(&mut q);
        assert_eq!(n, label);
        invariant(q.finish(t, MockResult::Applied).unwrap());
    }
    assert_eq!(
        (q.snapshot().status, q.snapshot().applied),
        (Status::Completed, 256)
    );
}

#[test]
fn many_deterministic_event_sequences_preserve_accounting_and_stop_gate() {
    for seed in 0..512u32 {
        let mut q = Queue::new(&[11, 22, 33, 44]).unwrap();
        let mut other = Queue::new(&[99]).unwrap();
        let (foreign, _) = work(&mut other);
        let mut last = foreign;
        let mut x = seed.wrapping_add(0x98765432);
        for _ in 0..32 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let before = q.snapshot();
            invariant(before);
            match x % 7 {
                0 => {
                    let answer = q.begin();
                    if matches!(
                        before.status,
                        Status::StopWaiting
                            | Status::FailedWaiting
                            | Status::Stopped
                            | Status::Failed
                    ) {
                        assert_eq!(answer, Err(Error::Closed));
                    }
                    if let Ok(Some(w)) = answer {
                        last = w.ticket;
                    }
                }
                1 => {
                    let _ = q.finish(last, MockResult::Applied);
                }
                2 => {
                    let _ = q.finish(last, MockResult::Failed);
                }
                3 => {
                    let _ = q.finish(foreign, MockResult::Applied);
                }
                4 => {
                    let _ = q.stop();
                }
                5 => {
                    let _ = q.fail_unknown();
                }
                _ => {
                    let _ = q.snapshot();
                }
            }
            let after = q.snapshot();
            invariant(after);
            if matches!(
                before.status,
                Status::StopWaiting | Status::FailedWaiting | Status::Stopped | Status::Failed
            ) {
                assert!(!matches!(
                    after.status,
                    Status::Ready | Status::Waiting | Status::Completed
                ));
            }
        }
    }
}

#[test]
fn stop_at_every_queue_boundary_never_starts_another_operation() {
    let labels = [0, 1, 2, 3, 4, 5];
    for finished in 0..labels.len() {
        for inflight in [false, true] {
            let mut q = Queue::new(&labels).unwrap();
            for _ in 0..finished {
                let (t, _) = work(&mut q);
                q.finish(t, MockResult::Applied).unwrap();
            }
            let active = if inflight { Some(work(&mut q).0) } else { None };
            let s = q.stop();
            invariant(s);
            assert_eq!(s.discarded, labels.len() - finished - usize::from(inflight));
            assert_eq!(
                s.status,
                if inflight {
                    Status::StopWaiting
                } else {
                    Status::Stopped
                }
            );
            assert_eq!(q.begin(), Err(Error::Closed));
            assert_eq!(q.stop(), s);
            if let Some(t) = active {
                let s = q.finish(t, MockResult::Applied).unwrap();
                invariant(s);
                assert_eq!(s.status, Status::Stopped);
                assert_eq!(q.begin(), Err(Error::Closed));
            }
        }
    }
}

#[test]
fn failure_at_each_position_discards_rest_and_keeps_previous_results() {
    let labels = [1, 2, 3, 4, 5, 6];
    for fail_at in 0..labels.len() {
        let mut q = Queue::new(&labels).unwrap();
        for _ in 0..fail_at {
            let (t, _) = work(&mut q);
            q.finish(t, MockResult::Applied).unwrap();
        }
        let (t, _) = work(&mut q);
        let s = q.finish(t, MockResult::Failed).unwrap();
        invariant(s);
        assert_eq!(
            (s.status, s.applied, s.failed, s.discarded),
            (Status::Failed, fail_at, 1, labels.len() - fail_at - 1)
        );
        assert_eq!(q.stop(), s);
        assert_eq!(q.begin(), Err(Error::Closed));
    }
}
