use umbranet_dpi::capture::{
    address::WinDivertAddress,
    original_ledger::{Error, Ledger, Packet, ResultKind},
};

#[test]
fn tracks_distinct_bytes_and_metadata_until_explicit_mock_ack() {
    let mut ledger = Ledger::new(3, 256).unwrap();
    let first = ledger.receive(Packet::new(vec![1, 2, 3], 71u32)).unwrap();
    let second = ledger.receive(Packet::new(vec![1, 2, 3], 72u32)).unwrap();
    assert_ne!(first, second); // даже одинаковые байты — разные события
    assert_eq!(ledger.held(first).unwrap().bytes(), [1, 2, 3]);
    assert_eq!(*ledger.held(second).unwrap().metadata(), 72);
    ledger.request_stop();
    let late = ledger.receive(Packet::new(vec![9], 73u32)).unwrap();
    ledger.source_end().unwrap();
    for (token, address) in [(first, 71), (second, 72), (late, 73)] {
        let ticket = ledger.begin_return(token).unwrap();
        assert_eq!(*ledger.active_packet(ticket).unwrap().metadata(), address);
        assert!(!ledger.accounted());
        ledger.finish(ticket, ResultKind::Accepted).unwrap();
    }
    assert!(ledger.accounted()); // только локальный учёт, НЕ доставка/close
    assert_eq!(ledger.snapshot().buffer_capacity, 0);
}

#[test]
fn real_address_type_is_preserved_without_mutating_flags() {
    let mut address = WinDivertAddress::default();
    address.timestamp = 42;
    address.set_outbound(true);
    let mut ledger = Ledger::new(1, 100).unwrap();
    let token = ledger
        .receive(Packet::new(vec![7, 8], address))
        .map_err(|e| e.error)
        .unwrap();
    let ticket = ledger.begin_return(token).unwrap();
    let preserved = ledger.active_packet(ticket).unwrap();
    assert_eq!(preserved.bytes(), [7, 8]);
    assert_eq!(preserved.metadata().timestamp, 42);
    assert!(preserved.metadata().outbound());
    ledger.finish(ticket, ResultKind::Accepted).unwrap();
}

#[test]
fn rejected_capacity_returns_exact_owned_packet_and_never_claims_success() {
    let mut ledger = Ledger::new(1, 100).unwrap();
    ledger.receive(Packet::new(vec![1], 10)).unwrap();
    let rejected = ledger.receive(Packet::new(vec![2, 3], 11)).unwrap_err();
    assert_eq!(rejected.error, Error::Capacity);
    assert_eq!(rejected.packet.into_parts(), (vec![2, 3], 11));
    assert_eq!(ledger.snapshot().held, 1);
    assert!(ledger.snapshot().rejected_input);
    ledger.request_stop();
    ledger.source_end().unwrap();
    assert!(!ledger.accounted());
}

#[test]
fn capacity_limits_allocation_not_only_current_length() {
    let mut data = Vec::with_capacity(128);
    data.push(1);
    let actual_capacity = data.capacity();
    assert!(actual_capacity >= 128);
    let mut ledger = Ledger::new(2, 64).unwrap();
    let rejected = ledger.receive(Packet::new(data, 22)).unwrap_err();
    assert_eq!(rejected.error, Error::Capacity);
    let (data, metadata) = rejected.packet.into_parts();
    assert_eq!(data, [1]);
    assert_eq!(data.capacity(), actual_capacity);
    assert_eq!(metadata, 22);
}

#[test]
fn error_partial_unknown_preserve_record_and_block_retries() {
    for result in [ResultKind::Error, ResultKind::Partial, ResultKind::Unknown] {
        for batch in [false, true] {
            let mut ledger = Ledger::new(2, 100).unwrap();
            let token = ledger.receive(Packet::new(vec![1, 2], 7)).unwrap();
            let ticket = if batch {
                ledger.begin_batch(token).unwrap()
            } else {
                ledger.begin_return(token).unwrap()
            };
            ledger.request_stop();
            ledger.finish(ticket, result).unwrap();
            assert_eq!(ledger.snapshot().uncertain, 1);
            assert!(ledger.snapshot().fault);
            assert_eq!(ledger.begin_return(token), Err(Error::Closed));
            assert_eq!(ledger.begin_batch(token), Err(Error::Closed));
            ledger.source_end().unwrap();
            assert!(!ledger.accounted());
        }
    }
}

#[test]
fn begun_batch_cannot_be_retried_as_original_and_must_be_acknowledged() {
    let mut ledger = Ledger::new(2, 100).unwrap();
    let token = ledger.receive(Packet::new(vec![1, 2], 9)).unwrap();
    let ticket = ledger.begin_batch(token).unwrap();
    ledger.request_stop();
    assert_eq!(ledger.begin_return(token), Err(Error::Busy));
    assert_eq!(ledger.held(token).unwrap_err(), Error::BadState);
    ledger.source_end().unwrap();
    assert!(!ledger.accounted());
    ledger.finish(ticket, ResultKind::Accepted).unwrap();
    assert!(ledger.accounted());
}

#[test]
fn bad_or_stale_tickets_block_but_do_not_cancel_pending_real_ticket() {
    let mut a = Ledger::new(2, 100).unwrap();
    let mut b = Ledger::new(2, 100).unwrap();
    let x = a.receive(Packet::new(vec![1], 1)).unwrap();
    let y = b.receive(Packet::new(vec![2], 2)).unwrap();
    let right = a.begin_return(x).unwrap();
    let wrong = b.begin_return(y).unwrap();
    assert_eq!(a.finish(wrong, ResultKind::Accepted), Err(Error::BadTicket));
    assert_eq!(a.snapshot().returning, 1);
    assert_eq!(a.active_packet(right).unwrap().bytes(), [1]);
    a.finish(right, ResultKind::Accepted).unwrap();
    assert!(a.snapshot().fault);
    a.request_stop();
    a.source_end().unwrap();
    assert!(!a.accounted());
    assert_eq!(a.finish(right, ResultKind::Accepted), Err(Error::BadTicket));
}

#[test]
fn in_flight_blocks_other_operations_but_late_correct_ack_can_update_account() {
    let mut ledger = Ledger::new(3, 100).unwrap();
    let first = ledger.receive(Packet::new(vec![1], 1)).unwrap();
    let second = ledger.receive(Packet::new(vec![2], 2)).unwrap();
    let ticket = ledger.begin_return(first).unwrap();
    assert_eq!(ledger.begin_return(second), Err(Error::Busy));
    ledger.note_loss();
    ledger.finish(ticket, ResultKind::Accepted).unwrap();
    assert_eq!(ledger.snapshot().held, 1);
    assert!(ledger.snapshot().fault);
    assert_eq!(ledger.begin_return(second), Err(Error::Closed));
}

#[test]
fn stop_end_and_bad_tokens_never_authorize_new_batch_or_fake_completion() {
    let mut ledger = Ledger::new(2, 100).unwrap();
    assert_eq!(ledger.source_end(), Err(Error::BadState));
    let token = ledger.receive(Packet::new(vec![1], 3)).unwrap();
    ledger.request_stop();
    assert_eq!(ledger.begin_batch(token), Err(Error::Closed));
    ledger.source_end().unwrap();
    assert_eq!(ledger.source_end(), Err(Error::BadState));
    let rejected = ledger.receive(Packet::new(vec![9], 4)).unwrap_err();
    assert_eq!(rejected.error, Error::Closed);
    assert_eq!(rejected.packet.into_parts(), (vec![9], 4));
    assert!(!ledger.accounted());
}

#[test]
fn memory_can_be_reused_without_reusing_old_identity() {
    let mut ledger = Ledger::new(1, 32).unwrap();
    let old = ledger.receive(Packet::new(vec![1], 1)).unwrap();
    let t = ledger.begin_return(old).unwrap();
    ledger.finish(t, ResultKind::Accepted).unwrap();
    let next = ledger.receive(Packet::new(vec![2], 2)).unwrap();
    assert_ne!(old, next);
    assert_eq!(ledger.held(old).unwrap_err(), Error::BadToken);
    assert_eq!(ledger.held(next).unwrap().bytes(), [2]);
}

#[test]
fn invalid_or_empty_input_is_not_silently_consumed() {
    assert!(matches!(Ledger::<u32>::new(0, 1), Err(Error::InvalidLimit)));
    assert!(matches!(Ledger::<u32>::new(1, 0), Err(Error::InvalidLimit)));
    let mut ledger = Ledger::new(1, 5).unwrap();
    let rejected = ledger.receive(Packet::new(vec![], 99)).unwrap_err();
    assert_eq!(rejected.error, Error::Empty);
    assert_eq!(rejected.packet.into_parts(), (vec![], 99));
    assert!(ledger.snapshot().fault);
}

#[test]
fn explicit_review_transfer_preserves_owned_bytes_and_metadata_after_error() {
    let mut ledger = Ledger::new(3, 256).unwrap();
    let a = ledger.receive(Packet::new(vec![1, 2], 11)).unwrap();
    let b = ledger.receive(Packet::new(vec![1, 2], 12)).unwrap();
    assert_eq!(ledger.take_held_for_review(a).unwrap_err(), Error::BadState);
    ledger.note_loss();
    ledger.request_stop();
    assert_eq!(ledger.held_tokens(), vec![a, b]);
    let first = ledger.take_held_for_review(a).unwrap();
    assert_eq!(first.into_parts(), (vec![1, 2], 11));
    assert_eq!(ledger.held_tokens(), vec![b]);
    assert_eq!(ledger.take_held_for_review(a).unwrap_err(), Error::BadToken);
    let second = ledger.take_held_for_review(b).unwrap();
    assert_eq!(second.into_parts(), (vec![1, 2], 12));
    assert_eq!(ledger.snapshot().buffer_capacity, 0);
    assert!(ledger.snapshot().released_for_review && ledger.snapshot().fault);
    ledger.source_end().unwrap();
    assert!(!ledger.accounted());
}

#[test]
fn review_transfer_waits_for_any_active_operation_and_never_extracts_uncertain() {
    for batch in [false, true] {
        let mut ledger = Ledger::new(2, 100).unwrap();
        let a = ledger.receive(Packet::new(vec![1], 11)).unwrap();
        let b = ledger.receive(Packet::new(vec![2], 12)).unwrap();
        let t = if batch {
            ledger.begin_batch(a).unwrap()
        } else {
            ledger.begin_return(a).unwrap()
        };
        ledger.request_stop();
        assert_eq!(ledger.held_tokens(), vec![b]);
        assert_eq!(ledger.take_held_for_review(a).unwrap_err(), Error::Busy);
        assert_eq!(ledger.take_held_for_review(b).unwrap_err(), Error::Busy);
        ledger.finish(t, ResultKind::Unknown).unwrap();
        assert_eq!(
            ledger.take_held_for_review(a).unwrap_err(),
            Error::Unresolved
        );
        assert_eq!(
            ledger.take_held_for_review(b).unwrap_err(),
            Error::Unresolved
        );
        assert_eq!(ledger.snapshot().uncertain, 1);
        assert_eq!(ledger.snapshot().held, 1);
        assert!(!ledger.snapshot().released_for_review);
    }
}

#[test]
fn review_transfer_allowed_after_completed_active_operation_but_never_claims_delivery() {
    let mut ledger = Ledger::new(2, 100).unwrap();
    let a = ledger.receive(Packet::new(vec![1], 1)).unwrap();
    let b = ledger.receive(Packet::new(vec![2], 2)).unwrap();
    let t = ledger.begin_return(a).unwrap();
    ledger.request_stop();
    assert_eq!(ledger.take_held_for_review(b).unwrap_err(), Error::Busy);
    ledger.finish(t, ResultKind::Accepted).unwrap();
    assert_eq!(
        ledger.take_held_for_review(b).unwrap().into_parts(),
        (vec![2], 2)
    );
    ledger.source_end().unwrap();
    assert!(!ledger.accounted());
}

#[test]
fn review_transfer_rejects_foreign_tokens_without_losing_local_original() {
    let mut a = Ledger::new(1, 100).unwrap();
    let mut b = Ledger::new(1, 100).unwrap();
    let own = a.receive(Packet::new(vec![1], 3)).unwrap();
    let foreign = b.receive(Packet::new(vec![2], 4)).unwrap();
    a.request_stop();
    assert_eq!(
        a.take_held_for_review(foreign).unwrap_err(),
        Error::BadToken
    );
    assert_eq!(a.held_tokens(), vec![own]);
    assert_eq!(a.held(own).unwrap().bytes(), [1]);
    assert!(!a.snapshot().released_for_review);
}

#[test]
fn review_transfer_preserves_windivert_address_without_network() {
    let mut address = WinDivertAddress::default();
    address.timestamp = 55;
    address.set_outbound(true);
    let mut ledger = Ledger::new(1, 100).unwrap();
    let token = ledger
        .receive(Packet::new(vec![8, 9], address))
        .map_err(|e| e.error)
        .unwrap();
    ledger.request_stop();
    let packet = ledger
        .take_held_for_review(token)
        .map_err(|e| format!("{e:?}"))
        .unwrap();
    let (bytes, metadata) = packet.into_parts();
    assert_eq!(bytes, [8, 9]);
    assert_eq!(metadata.timestamp, 55);
    assert!(metadata.outbound());
}

#[test]
fn group_batch_marks_every_original_atomically_and_stays_in_flight_at_stop() {
    let mut ledger = Ledger::new(4, 100).unwrap();
    let a = ledger.receive(Packet::new(vec![1], 11)).unwrap();
    let b = ledger.receive(Packet::new(vec![1], 12)).unwrap();
    let c = ledger.receive(Packet::new(vec![2], 13)).unwrap();
    let t = ledger.begin_group(&[a, b, c]).unwrap();
    assert_eq!((ledger.snapshot().held, ledger.snapshot().batch), (0, 3));
    for (id, meta) in [(a, 11), (b, 12), (c, 13)] {
        assert_eq!(*ledger.group_packet(t, id).unwrap().metadata(), meta);
    }
    ledger.request_stop();
    ledger.source_end().unwrap();
    assert_eq!(ledger.begin_return(a), Err(Error::Busy));
    assert_eq!(ledger.take_held_for_review(a).unwrap_err(), Error::Busy);
    assert!(!ledger.accounted());
    ledger.finish_group(t, ResultKind::Accepted).unwrap();
    assert!(ledger.accounted());
    assert_eq!(ledger.snapshot().buffer_capacity, 0);
}

#[test]
fn group_batch_uncertain_result_marks_all_originals_without_retries() {
    for result in [ResultKind::Error, ResultKind::Partial, ResultKind::Unknown] {
        let mut ledger = Ledger::new(3, 100).unwrap();
        let a = ledger.receive(Packet::new(vec![1], 1)).unwrap();
        let b = ledger.receive(Packet::new(vec![2], 2)).unwrap();
        let t = ledger.begin_group(&[a, b]).unwrap();
        ledger.finish_group(t, result).unwrap();
        ledger.request_stop();
        assert_eq!(ledger.snapshot().uncertain, 2);
        assert_eq!(ledger.begin_return(a), Err(Error::Closed));
        assert_eq!(
            ledger.take_held_for_review(b).unwrap_err(),
            Error::Unresolved
        );
        ledger.source_end().unwrap();
        assert!(!ledger.accounted());
    }
}

#[test]
fn group_validation_never_partially_moves_records() {
    let mut ledger = Ledger::new(3, 100).unwrap();
    let a = ledger.receive(Packet::new(vec![1], 1)).unwrap();
    let b = ledger.receive(Packet::new(vec![2], 2)).unwrap();
    assert_eq!(ledger.begin_group(&[]), Err(Error::InvalidGroup));
    assert_eq!(ledger.begin_group(&[a, a]), Err(Error::InvalidGroup));
    assert_eq!((ledger.snapshot().held, ledger.snapshot().batch), (2, 0));
    let mut foreign = Ledger::new(1, 10).unwrap();
    let x = foreign.receive(Packet::new(vec![3], 3)).unwrap();
    assert_eq!(ledger.begin_group(&[a, x]), Err(Error::BadToken));
    assert_eq!((ledger.snapshot().held, ledger.snapshot().batch), (2, 0));
    assert_eq!(ledger.held(b).unwrap().bytes(), [2]);
    assert!(ledger.snapshot().fault);
}

#[test]
fn bad_group_ticket_does_not_cancel_active_group_or_clear_fault() {
    let mut a = Ledger::new(2, 100).unwrap();
    let mut b = Ledger::new(1, 100).unwrap();
    let a1 = a.receive(Packet::new(vec![1], 1)).unwrap();
    let a2 = a.receive(Packet::new(vec![2], 2)).unwrap();
    let b1 = b.receive(Packet::new(vec![3], 3)).unwrap();
    let right = a.begin_group(&[a1, a2]).unwrap();
    let wrong = b.begin_group(&[b1]).unwrap();
    assert_eq!(
        a.finish_group(wrong, ResultKind::Accepted),
        Err(Error::BadTicket)
    );
    assert_eq!(a.snapshot().batch, 2);
    assert_eq!(a.group_packet(right, a2).unwrap().bytes(), [2]);
    a.finish_group(right, ResultKind::Accepted).unwrap();
    assert!(a.snapshot().fault);
    a.request_stop();
    a.source_end().unwrap();
    assert!(!a.accounted());
}

#[test]
fn one_return_attempt_uses_original_bytes_metadata_and_completes_after_stop() {
    use umbranet_dpi::capture::original_ledger::ReturnAttempt;
    let mut ledger = Ledger::new(2, 128).unwrap();
    let token = ledger.receive(Packet::new(vec![1, 2, 3], 77)).unwrap();
    ledger.request_stop();
    let mut calls = 0;
    let result = ledger
        .attempt_return(token, |packet| {
            calls += 1;
            assert_eq!(packet.bytes(), [1, 2, 3]);
            assert_eq!(*packet.metadata(), 77);
            Ok(packet.bytes().len())
        })
        .unwrap();
    assert!(matches!(result, ReturnAttempt::Accepted));
    assert_eq!(calls, 1);
    assert_eq!(
        (
            ledger.snapshot().held,
            ledger.snapshot().returning,
            ledger.snapshot().uncertain
        ),
        (0, 0, 0)
    );
    ledger.source_end().unwrap();
    assert!(ledger.accounted()); // только учёт, не подтверждение сети
}

#[test]
fn return_attempt_errors_partial_and_unwind_are_uncertain_without_retry() {
    use std::io;
    use umbranet_dpi::capture::original_ledger::ReturnAttempt;
    for case in 0..5 {
        let mut ledger = Ledger::new(2, 128).unwrap();
        let token = ledger.receive(Packet::new(vec![3, 4, 5], 91)).unwrap();
        let mut calls = 0;
        let result = ledger
            .attempt_return(token, |packet| {
                calls += 1;
                assert_eq!(packet.bytes(), [3, 4, 5]);
                assert_eq!(*packet.metadata(), 91);
                match case {
                    0 => Err(io::Error::other("mock send failure")),
                    1 => Ok(0),
                    2 => Ok(2),
                    3 => Ok(4), // больше ожидаемого тоже не полный успех
                    _ => panic!("mock callback unwind"),
                }
            })
            .unwrap();
        match (case, result) {
            (0, ReturnAttempt::Error(error)) => {
                assert!(error.to_string().contains("mock send failure"))
            }
            (
                1,
                ReturnAttempt::Partial {
                    expected: 3,
                    reported: 0,
                },
            )
            | (
                2,
                ReturnAttempt::Partial {
                    expected: 3,
                    reported: 2,
                },
            )
            | (
                3,
                ReturnAttempt::Partial {
                    expected: 3,
                    reported: 4,
                },
            )
            | (4, ReturnAttempt::Unwind) => (),
            other => panic!("unexpected result: {other:?}"),
        }
        assert_eq!(calls, 1);
        let snapshot = ledger.snapshot();
        assert_eq!(
            (snapshot.held, snapshot.returning, snapshot.uncertain),
            (0, 0, 1)
        );
        assert!(snapshot.fault && snapshot.buffer_capacity >= 3);
        assert!(matches!(
            ledger.attempt_return(token, |_| {
                calls += 1;
                Ok(3)
            }),
            Err(Error::Closed)
        ));
        assert_eq!(calls, 1);
        ledger.request_stop();
        assert_eq!(
            ledger.take_held_for_review(token).unwrap_err(),
            Error::Unresolved
        );
        ledger.source_end().unwrap();
        assert!(!ledger.accounted());
    }
}

#[test]
fn return_attempt_does_not_call_on_busy_bad_token_or_fault() {
    let mut ledger = Ledger::new(3, 128).unwrap();
    let a = ledger.receive(Packet::new(vec![1], 7)).unwrap();
    let b = ledger.receive(Packet::new(vec![2], 8)).unwrap();
    let active = ledger.begin_batch(a).unwrap();
    let mut calls = 0;
    assert!(matches!(
        ledger.attempt_return(b, |_| {
            calls += 1;
            Ok(1)
        }),
        Err(Error::Busy)
    ));
    assert_eq!(calls, 0);
    assert_eq!(ledger.active_packet(active).unwrap().bytes(), [1]);
    ledger.finish(active, ResultKind::Accepted).unwrap();
    let mut other = Ledger::new(1, 16).unwrap();
    let foreign = other.receive(Packet::new(vec![9], 1)).unwrap();
    assert!(matches!(
        ledger.attempt_return(foreign, |_| {
            calls += 1;
            Ok(1)
        }),
        Err(Error::BadToken)
    ));
    assert!(ledger.snapshot().fault);
    assert!(matches!(
        ledger.attempt_return(b, |_| {
            calls += 1;
            Ok(1)
        }),
        Err(Error::Closed)
    ));
    assert_eq!(calls, 0);
    assert_eq!(ledger.held(b).unwrap().bytes(), [2]);
}

#[test]
fn return_attempt_can_safely_reuse_capacity_after_a_successful_receipt() {
    use umbranet_dpi::capture::original_ledger::ReturnAttempt;
    let mut ledger = Ledger::new(1, 64).unwrap();
    let first = ledger.receive(Packet::new(vec![1, 2], 101)).unwrap();
    assert!(matches!(
        ledger
            .attempt_return(first, |p| Ok(p.bytes().len()))
            .unwrap(),
        ReturnAttempt::Accepted
    ));
    assert_eq!(ledger.snapshot().buffer_capacity, 0);
    let second = ledger.receive(Packet::new(vec![8], 102)).unwrap();
    assert_ne!(first, second);
    assert!(matches!(
        ledger
            .attempt_return(second, |p| Ok(p.bytes().len()))
            .unwrap(),
        ReturnAttempt::Accepted
    ));
    ledger.request_stop();
    ledger.source_end().unwrap();
    assert!(ledger.accounted());
}

#[test]
fn return_attempt_marks_unknown_before_unwind_payload_drop_can_panic() {
    struct PanicOnDrop;
    impl Drop for PanicOnDrop {
        fn drop(&mut self) {
            panic!("panic from synthetic panic payload drop");
        }
    }
    let mut ledger = Ledger::new(1, 64).unwrap();
    let token = ledger.receive(Packet::new(vec![1, 2], 9)).unwrap();
    let outer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = ledger.attempt_return(token, |_| std::panic::panic_any(PanicOnDrop));
    }));
    assert!(outer.is_err()); // второй unwind выходит вызывающему
    let snapshot = ledger.snapshot();
    assert_eq!((snapshot.returning, snapshot.uncertain), (0, 1));
    assert!(snapshot.fault);
    assert!(matches!(
        ledger.attempt_return(token, |_| Ok(2)),
        Err(Error::Closed)
    ));
}
