//! Учебный стенд контракта вычитывания после stop. Только условные метки;
//! он не подключён к каналу, драйверу, обработчику Uz1 или сети.
//! Здесь моделируется исключительно возврат известных оригиналов до начала
//! действий с ними. Начатая пачка требует отдельного контракта; утверждения
//! о её отмене, порядке, e1 и доставке не делаются. Blocked только исключает
//! чистый успех: аварийное освобождение ресурсов здесь не моделируется и
//! не запрещается в реальном коде. Индексы — только локальные метки стенда,
//! не межсессионные квитанции и не интерфейс для production.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Record {
    Held,
    Returning,
    Accepted,
    Uncertain,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shutdown {
    NotRequested,
    Pending,
    Confirmed,
    Uncertain,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResultKind {
    Accepted,
    Error,
    Partial,
    Unknown,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ErrKind {
    Closed,
    Capacity,
    Busy,
    Invalid,
    Duplicate,
}

/// Только успешное mock-подтверждение, а не факт доставки.
struct Drain {
    records: Vec<(u16, Record)>,
    limit: usize,
    shutdown: Shutdown,
    end_seen: bool,
    in_flight: Option<usize>,
    joined: bool,
    closed: bool,
    blocked: bool,
    unrecorded: bool,
}
impl Drain {
    fn new(limit: usize) -> Self {
        assert!(limit > 0);
        Self {
            records: vec![],
            limit,
            shutdown: Shutdown::NotRequested,
            end_seen: false,
            in_flight: None,
            joined: false,
            closed: false,
            blocked: false,
            unrecorded: false,
        }
    }
    // До stop — удержанный оригинал; после stop — только вновь вычитанный
    // из источника оригинал. Успешная запись не подтверждает отправку.
    fn receive(&mut self, label: u16) -> Result<usize, ErrKind> {
        if self.blocked || self.closed || self.end_seen || self.joined {
            return Err(ErrKind::Closed);
        }
        if self.records.len() == self.limit {
            self.unrecorded = true;
            self.blocked = true;
            return Err(ErrKind::Capacity);
        }
        let index = self.records.len();
        self.records.push((label, Record::Held));
        Ok(index)
    }
    fn stop(&mut self) {
        if !self.blocked && self.shutdown == Shutdown::NotRequested {
            self.shutdown = Shutdown::Pending;
        }
    }
    fn shutdown_result(&mut self, success: bool) -> Result<(), ErrKind> {
        if self.shutdown != Shutdown::Pending || self.blocked {
            return Err(ErrKind::Invalid);
        }
        self.shutdown = if success {
            Shutdown::Confirmed
        } else {
            Shutdown::Uncertain
        };
        if !success {
            self.blocked = true;
        }
        Ok(())
    }
    // ERROR_NO_DATA в модели — отдельное событие источника после stop.
    // Оно не подтверждает само по себе успех Shutdown или закрытие handle.
    fn end(&mut self) -> Result<(), ErrKind> {
        if self.blocked || self.shutdown == Shutdown::NotRequested || self.end_seen {
            return Err(ErrKind::Invalid);
        }
        self.end_seen = true;
        Ok(())
    }
    fn begin_return(&mut self, index: usize) -> Result<u16, ErrKind> {
        if self.blocked || self.shutdown == Shutdown::NotRequested || self.joined || self.closed {
            return Err(ErrKind::Closed);
        }
        let Some((label, state)) = self.records.get_mut(index) else {
            self.blocked = true;
            return Err(ErrKind::Invalid);
        };
        if *state != Record::Held {
            return Err(ErrKind::Duplicate);
        }
        if self.in_flight.is_some() {
            return Err(ErrKind::Busy);
        }
        *state = Record::Returning;
        self.in_flight = Some(index);
        Ok(*label)
    }
    fn finish_return(&mut self, index: usize, result: ResultKind) -> Result<(), ErrKind> {
        if self.in_flight != Some(index) {
            self.blocked = true;
            return Err(ErrKind::Invalid);
        }
        self.in_flight = None;
        self.records[index].1 = if result == ResultKind::Accepted {
            Record::Accepted
        } else {
            Record::Uncertain
        };
        if result != ResultKind::Accepted {
            self.blocked = true;
        }
        Ok(())
    }
    // Здесь join означает только успешное завершение mock worker. На практике
    // необходимо отдельно наблюдать результат потока и результат Shutdown.
    fn join(&mut self) -> Result<(), ErrKind> {
        if self.blocked
            || !self.end_seen
            || self.joined
            || self.in_flight.is_some()
            || self
                .records
                .iter()
                .any(|(_, state)| *state != Record::Accepted)
        {
            return Err(ErrKind::Invalid);
        }
        self.joined = true;
        Ok(())
    }
    fn close(&mut self, success: bool) -> Result<(), ErrKind> {
        if self.blocked || self.closed || !self.joined || self.shutdown != Shutdown::Confirmed {
            return Err(ErrKind::Invalid);
        }
        if success {
            self.closed = true;
        } else {
            self.blocked = true;
        }
        Ok(())
    }
    fn complete(&self) -> bool {
        !self.blocked
            && !self.unrecorded
            && self.shutdown == Shutdown::Confirmed
            && self.end_seen
            && self.in_flight.is_none()
            && self.joined
            && self.closed
            && self
                .records
                .iter()
                .all(|(_, state)| *state == Record::Accepted)
    }
}

#[test]
fn originals_held_before_and_received_after_stop_are_explicitly_accounted() {
    let mut d = Drain::new(4);
    let held = d.receive(11).unwrap();
    d.stop();
    let late = d.receive(22).unwrap();
    d.shutdown_result(true).unwrap();
    assert_eq!(d.begin_return(held), Ok(11));
    d.finish_return(held, ResultKind::Accepted).unwrap();
    assert_eq!(d.begin_return(late), Ok(22));
    d.finish_return(late, ResultKind::Accepted).unwrap();
    assert!(!d.complete());
    d.end().unwrap();
    d.join().unwrap();
    assert!(!d.complete());
    d.close(true).unwrap();
    assert!(d.complete());
}

#[test]
fn end_may_precede_shutdown_ack_but_does_not_prove_it() {
    let mut d = Drain::new(2);
    d.stop();
    d.end().unwrap();
    d.join().unwrap();
    assert_eq!(d.close(true), Err(ErrKind::Invalid));
    assert!(!d.complete());
    d.shutdown_result(true).unwrap();
    d.close(true).unwrap();
    assert!(d.complete());
}

#[test]
fn confirmed_shutdown_without_end_does_not_prove_drain() {
    let mut d = Drain::new(2);
    d.stop();
    d.shutdown_result(true).unwrap();
    assert_eq!(d.join(), Err(ErrKind::Invalid));
    assert_eq!(d.close(true), Err(ErrKind::Invalid));
    let late = d.receive(5).unwrap();
    assert_eq!(d.begin_return(late), Ok(5));
    d.finish_return(late, ResultKind::Accepted).unwrap();
    d.end().unwrap();
    d.join().unwrap();
    d.close(true).unwrap();
    assert!(d.complete());
}

#[test]
fn already_issued_return_remains_outstanding_when_stop_or_end_happens() {
    let mut d = Drain::new(2);
    let id = d.receive(10).unwrap();
    d.stop();
    d.begin_return(id).unwrap();
    d.stop();
    d.end().unwrap();
    d.shutdown_result(true).unwrap();
    assert_eq!(d.join(), Err(ErrKind::Invalid));
    assert_eq!(d.begin_return(id), Err(ErrKind::Duplicate));
    d.finish_return(id, ResultKind::Accepted).unwrap();
    d.join().unwrap();
    d.close(true).unwrap();
    assert!(d.complete());
}

#[test]
fn bad_return_result_blocks_other_returns_without_automatic_retry() {
    for result in [ResultKind::Error, ResultKind::Partial, ResultKind::Unknown] {
        let mut d = Drain::new(2);
        let first = d.receive(1).unwrap();
        let second = d.receive(2).unwrap();
        d.stop();
        d.begin_return(first).unwrap();
        d.finish_return(first, result).unwrap();
        assert_eq!(d.records[first].1, Record::Uncertain);
        assert_eq!(d.begin_return(first), Err(ErrKind::Closed));
        assert_eq!(d.begin_return(second), Err(ErrKind::Closed));
        assert!(!d.complete());
    }
}

#[test]
fn failed_shutdown_or_close_never_becomes_clean_completion() {
    let mut a = Drain::new(2);
    a.stop();
    a.end().unwrap();
    a.join().unwrap();
    a.shutdown_result(false).unwrap();
    assert_eq!(a.shutdown_result(true), Err(ErrKind::Invalid));
    assert_eq!(a.close(true), Err(ErrKind::Invalid));
    assert!(!a.complete());
    let mut b = Drain::new(2);
    b.stop();
    b.shutdown_result(true).unwrap();
    b.end().unwrap();
    b.join().unwrap();
    b.close(false).unwrap();
    assert_eq!(b.close(true), Err(ErrKind::Invalid));
    assert!(!b.complete());
}

#[test]
fn full_accounting_capacity_blocks_instead_of_forgetting_a_late_record() {
    let mut d = Drain::new(1);
    let id = d.receive(1).unwrap();
    d.stop();
    d.begin_return(id).unwrap();
    d.finish_return(id, ResultKind::Accepted).unwrap();
    assert_eq!(d.receive(2), Err(ErrKind::Capacity));
    assert!(d.unrecorded);
    assert!(!d.complete());
    assert_eq!(d.end(), Err(ErrKind::Invalid));
}

#[test]
fn event_order_and_duplicate_receipts_cannot_create_clean_result() {
    let mut d = Drain::new(2);
    assert_eq!(d.end(), Err(ErrKind::Invalid));
    let id = d.receive(1).unwrap();
    d.stop();
    d.shutdown_result(true).unwrap();
    d.end().unwrap();
    assert_eq!(d.receive(2), Err(ErrKind::Closed));
    d.begin_return(id).unwrap();
    d.finish_return(id, ResultKind::Accepted).unwrap();
    assert_eq!(
        d.finish_return(id, ResultKind::Accepted),
        Err(ErrKind::Invalid)
    );
    assert_eq!(d.join(), Err(ErrKind::Invalid));
    assert!(!d.complete());
}

#[test]
fn wrong_receipt_keeps_real_one_pending_and_late_ack_does_not_unblock() {
    let mut d = Drain::new(2);
    let a = d.receive(1).unwrap();
    let b = d.receive(2).unwrap();
    d.stop();
    d.begin_return(a).unwrap();
    assert_eq!(d.begin_return(b), Err(ErrKind::Busy));
    assert_eq!(
        d.finish_return(b, ResultKind::Accepted),
        Err(ErrKind::Invalid)
    );
    assert_eq!(d.in_flight, Some(a));
    d.finish_return(a, ResultKind::Accepted).unwrap();
    assert!(d.blocked);
    assert_eq!(d.begin_return(b), Err(ErrKind::Closed));
    assert!(!d.complete());
}
