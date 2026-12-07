use umbranet_dpi::{
    safety,
    traffic::offline_return_contract::{Contract, Error, MockResult, Phase, Snapshot, Token},
};

fn total(s: Snapshot) -> usize {
    s.received + s.held + s.returning + s.mock_accepted + s.uncertain
}
fn invariant(s: Snapshot) {
    assert!(total(s) <= 256);
    assert!(s.returning <= 1);
    if s.phase == Phase::Stopped {
        assert_eq!(s.received + s.held + s.returning + s.uncertain, 0);
        assert!(!s.capacity_event_unrecorded);
    }
    if s.uncertain > 0 || s.capacity_event_unrecorded {
        assert_eq!(s.phase, Phase::Blocked);
    }
}
fn ret(c: &mut Contract, t: Token, label: u16) {
    let (r, seen) = c.begin_return(t).unwrap();
    assert_eq!(seen, label);
    let s = c.finish_return(r, MockResult::Accepted).unwrap();
    invariant(s);
}

#[test]
fn hold_is_explicit_and_stop_drains_only_known_originals_once() {
    let mut c = Contract::new(8).unwrap();
    let a = c.receive(11).unwrap();
    let b = c.receive(12).unwrap();
    c.hold(a).unwrap();
    c.hold(a).unwrap();
    let s = c.stop();
    invariant(s);
    assert_eq!((s.phase, s.received, s.held), (Phase::Draining, 1, 1));
    assert_eq!(c.receive(13), Err(Error::Closed));
    assert_eq!(c.hold(b), Err(Error::Closed));
    ret(&mut c, b, 12);
    assert_eq!(c.snapshot().phase, Phase::Draining);
    ret(&mut c, a, 11);
    let s = c.snapshot();
    invariant(s);
    assert_eq!((s.phase, s.mock_accepted), (Phase::Stopped, 2));
    assert_eq!(c.begin_return(a), Err(Error::Closed));
    assert_eq!(c.stop(), s);
    assert!(safety::active_start_guard().is_ok()); // движок включён
    assert!(!safety::udp_target_verified());
}

#[test]
fn equal_labels_are_distinct_events_and_neither_can_be_returned_twice() {
    let mut c = Contract::new(3).unwrap();
    let a = c.receive(77).unwrap();
    let b = c.receive(77).unwrap();
    assert_ne!(a, b);
    let (r, label) = c.begin_return(a).unwrap();
    assert_eq!(label, 77);
    assert_eq!(c.begin_return(a), Err(Error::Duplicate));
    assert_eq!(c.begin_return(b), Err(Error::Busy));
    c.finish_return(r, MockResult::Accepted).unwrap();
    assert_eq!(c.begin_return(a), Err(Error::Duplicate));
    ret(&mut c, b, 77);
    assert_eq!(c.stop().phase, Phase::Stopped);
}

#[test]
fn stop_during_inflight_waits_then_explicitly_handles_remaining_entries() {
    let mut c = Contract::new(5).unwrap();
    let a = c.receive(1).unwrap();
    let b = c.receive(2).unwrap();
    c.hold(b).unwrap();
    let (r, _) = c.begin_return(a).unwrap();
    let s = c.stop();
    invariant(s);
    assert_eq!((s.phase, s.returning, s.held), (Phase::Draining, 1, 1));
    assert_eq!(c.begin_return(b), Err(Error::Busy));
    assert_eq!(c.stop(), s);
    assert_eq!(
        c.finish_return(r, MockResult::Accepted).unwrap().phase,
        Phase::Draining
    );
    ret(&mut c, b, 2);
    assert_eq!(c.snapshot().phase, Phase::Stopped);
}

#[test]
fn error_partial_or_unknown_return_is_uncertain_and_never_retried() {
    for result in [MockResult::Error, MockResult::Partial, MockResult::Unknown] {
        let mut c = Contract::new(4).unwrap();
        let a = c.receive(1).unwrap();
        let b = c.receive(2).unwrap();
        c.hold(b).unwrap();
        let (r, _) = c.begin_return(a).unwrap();
        let s = c.finish_return(r, result).unwrap();
        invariant(s);
        assert_eq!(
            (s.phase, s.uncertain, s.held, s.mock_accepted),
            (Phase::Blocked, 1, 1, 0)
        );
        assert_eq!(c.begin_return(a), Err(Error::Closed));
        assert_eq!(c.begin_return(b), Err(Error::Closed));
        assert_eq!(c.stop().phase, Phase::Blocked);
        assert_eq!(
            c.finish_return(r, MockResult::Accepted),
            Err(Error::BadReceipt)
        );
        assert_eq!(c.snapshot(), s);
    }
}

#[test]
fn foreign_or_stale_receipt_blocks_but_preserves_actual_inflight() {
    let mut a = Contract::new(3).unwrap();
    let mut b = Contract::new(3).unwrap();
    let ta = a.receive(5).unwrap();
    let tb = b.receive(5).unwrap();
    let (ra, _) = a.begin_return(ta).unwrap();
    let (rb, _) = b.begin_return(tb).unwrap();
    assert_eq!(
        a.finish_return(rb, MockResult::Accepted),
        Err(Error::BadReceipt)
    );
    let s = a.snapshot();
    invariant(s);
    assert_eq!(
        (s.phase, s.returning, s.mock_accepted),
        (Phase::Blocked, 1, 0)
    );
    let s = a.finish_return(ra, MockResult::Accepted).unwrap();
    invariant(s);
    assert_eq!(
        (s.phase, s.returning, s.mock_accepted),
        (Phase::Blocked, 0, 1)
    );
    assert_eq!(
        b.finish_return(rb, MockResult::Accepted).unwrap().phase,
        Phase::Running
    );
    assert_eq!(
        b.finish_return(rb, MockResult::Accepted),
        Err(Error::BadReceipt)
    );
    assert_eq!(b.snapshot().phase, Phase::Blocked);
}

#[test]
fn foreign_token_blocks_session_and_cannot_be_confused_by_same_label() {
    let mut a = Contract::new(2).unwrap();
    let mut b = Contract::new(2).unwrap();
    let own = a.receive(1).unwrap();
    let foreign = b.receive(1).unwrap();
    assert_eq!(a.hold(foreign), Err(Error::BadToken));
    assert_eq!(a.snapshot().phase, Phase::Blocked);
    assert_eq!(a.begin_return(own), Err(Error::Closed));
    ret(&mut b, foreign, 1);
    assert_eq!(b.stop().phase, Phase::Stopped);
}

#[test]
fn loss_keeps_inflight_unresolved_and_late_ack_cannot_clear_block() {
    let mut c = Contract::new(3).unwrap();
    let a = c.receive(6).unwrap();
    let b = c.receive(7).unwrap();
    let (r, _) = c.begin_return(a).unwrap();
    let s = c.loss();
    invariant(s);
    assert_eq!((s.phase, s.returning, s.received), (Phase::Blocked, 1, 1));
    assert_eq!(c.stop(), s);
    assert_eq!(c.begin_return(b), Err(Error::Closed));
    let s = c.finish_return(r, MockResult::Accepted).unwrap();
    invariant(s);
    assert_eq!(
        (s.phase, s.mock_accepted, s.received),
        (Phase::Blocked, 1, 1)
    );
}

#[test]
fn capacity_is_lifetime_bound_and_excess_event_is_not_claimed_as_recorded() {
    assert!(matches!(Contract::new(0), Err(Error::InvalidLimit)));
    assert!(matches!(Contract::new(257), Err(Error::InvalidLimit)));
    let mut c = Contract::new(1).unwrap();
    let a = c.receive(4).unwrap();
    ret(&mut c, a, 4);
    assert_eq!(c.receive(5), Err(Error::Capacity));
    let s = c.snapshot();
    invariant(s);
    assert_eq!(
        (s.phase, s.mock_accepted, s.capacity_event_unrecorded),
        (Phase::Blocked, 1, true)
    );
    assert_eq!(total(s), 1);
    assert_eq!(c.stop().phase, Phase::Blocked);
    let mut c = Contract::new(256).unwrap();
    for label in 0..256u16 {
        let t = c.receive(label).unwrap();
        ret(&mut c, t, label);
    }
    let s = c.stop();
    invariant(s);
    assert_eq!((s.phase, s.mock_accepted), (Phase::Stopped, 256));
}

#[test]
fn stop_at_each_synthetic_boundary_never_implicitly_finishes_a_return() {
    for cut in 0..4 {
        let mut c = Contract::new(4).unwrap();
        let a = c.receive(10).unwrap();
        let b = c.receive(20).unwrap();
        if cut >= 1 {
            c.hold(a).unwrap();
        }
        let receipt = if cut >= 2 {
            Some(c.begin_return(a).unwrap().0)
        } else {
            None
        };
        if cut == 3 {
            c.finish_return(receipt.unwrap(), MockResult::Accepted)
                .unwrap();
        }
        let s = c.stop();
        invariant(s);
        assert_eq!(s.phase, Phase::Draining);
        if cut == 2 {
            assert_eq!(s.returning, 1);
            assert_eq!(c.begin_return(b), Err(Error::Busy));
            c.finish_return(receipt.unwrap(), MockResult::Accepted)
                .unwrap();
        }
        if cut < 2 {
            ret(&mut c, a, 10);
        }
        ret(&mut c, b, 20);
        assert_eq!(c.snapshot().phase, Phase::Stopped);
    }
}

#[test]
fn many_deterministic_event_sequences_keep_invariants_and_never_unblock() {
    for seed in 0..512u32 {
        let mut c = Contract::new(5).unwrap();
        let mut other = Contract::new(2).unwrap();
        let foreign = other.receive(9).unwrap();
        let mut tokens = vec![foreign];
        let mut receipts = Vec::new();
        let mut x = 0x91324678u32.wrapping_add(seed);
        for _ in 0..32 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let before = c.snapshot();
            invariant(before);
            match x % 8 {
                0 => {
                    if let Ok(t) = c.receive((x >> 8) as u16) {
                        tokens.push(t);
                    }
                }
                1 => {
                    let _ = c.hold(tokens[x as usize % tokens.len()]);
                }
                2 => {
                    if let Ok((r, _)) = c.begin_return(tokens[x as usize % tokens.len()]) {
                        receipts.push(r);
                    }
                }
                3 | 4 => {
                    if !receipts.is_empty() {
                        let r = receipts[x as usize % receipts.len()];
                        let result = if x % 8 == 3 {
                            MockResult::Accepted
                        } else {
                            MockResult::Unknown
                        };
                        let _ = c.finish_return(r, result);
                    }
                }
                5 => {
                    let _ = c.stop();
                }
                6 => {
                    let _ = c.loss();
                }
                _ => {
                    let _ = c.snapshot();
                }
            }
            let after = c.snapshot();
            invariant(after);
            if before.phase == Phase::Blocked {
                assert_eq!(after.phase, Phase::Blocked);
            }
            if before.phase == Phase::Stopped {
                assert_eq!(
                    after.phase,
                    if x % 8 == 6 {
                        Phase::Blocked
                    } else {
                        Phase::Stopped
                    }
                );
            }
            if before.phase != Phase::Running {
                assert_ne!(after.phase, Phase::Running);
            }
        }
    }
}

#[test]
fn late_loss_revokes_only_the_modelled_completion() {
    let mut c = Contract::new(2).unwrap();
    let token = c.receive(4).unwrap();
    ret(&mut c, token, 4);
    assert_eq!(c.stop().phase, Phase::Stopped);
    let s = c.loss();
    invariant(s);
    assert_eq!(s.phase, Phase::Blocked);
    assert_eq!(s.mock_accepted, 1);
    assert_eq!(c.receive(5), Err(Error::Closed));
}
