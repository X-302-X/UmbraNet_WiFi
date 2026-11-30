//! Только тестовая последовательная модель, без драйвера, сокетов и send.
//! Метки не являются пакетами; mock-результат не подтверждает доставку.
//! Проверяем возможный контракт: до начала пачки stop оставляет оригинал для
//! явного возврата; после начала mock-пачка продолжается как в packet_loop.
//! Порядок и содержание действий задаёт тест, а не Uz1/e1. Failed блокирует
//! заявление о чистом завершении, но НЕ моделирует аварийный cleanup handle.
//! Ошибка Shutdown не отменяет начатую пачку. После неё стенд не моделирует
//! дальнейшее чтение и аварийную очистку: реальный worker может ещё работать.
//! Локальные индексы не являются защищёнными квитанциями для production.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Original {
    Held,
    Batch,
    BatchFinished,
    Returning,
    Returned,
    Uncertain,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shutdown {
    NotRequested,
    Pending,
    Confirmed,
    Failed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ack {
    Accepted,
    Error,
    Partial,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Error {
    Closed,
    Busy,
    BadState,
    Invalid,
    Capacity,
}

struct Batch {
    original: usize,
    actions: Vec<u16>,
    next: usize,
    waiting: bool,
}
struct Model {
    originals: Vec<(u16, Original)>,
    limit: usize,
    shutdown: Shutdown,
    batch: Option<Batch>,
    returning: Option<usize>,
    end: bool,
    joined: bool,
    closed: bool,
    blocked: bool,
    unrecorded: bool,
}
impl Model {
    fn new(limit: usize) -> Self {
        assert!(limit > 0);
        Self {
            originals: vec![],
            limit,
            shutdown: Shutdown::NotRequested,
            batch: None,
            returning: None,
            end: false,
            joined: false,
            closed: false,
            blocked: false,
            unrecorded: false,
        }
    }
    // Однопоточная модель: при выполняющейся пачке/возврате новый receive
    // не происходит. После stop поступивший оригинал можно только учитывать.
    fn receive(&mut self, label: u16) -> Result<usize, Error> {
        if self.blocked || self.shutdown == Shutdown::Failed || self.end || self.closed {
            return Err(Error::Closed);
        }
        if self.batch.is_some() || self.returning.is_some() {
            return Err(Error::Busy);
        }
        if self.originals.len() == self.limit {
            self.unrecorded = true;
            self.blocked = true;
            return Err(Error::Capacity);
        }
        let id = self.originals.len();
        self.originals.push((label, Original::Held));
        Ok(id)
    }
    fn stop(&mut self) {
        if !self.blocked && self.shutdown == Shutdown::NotRequested {
            self.shutdown = Shutdown::Pending;
        }
    }
    fn shutdown_result(&mut self, success: bool) -> Result<(), Error> {
        if self.blocked || self.shutdown != Shutdown::Pending {
            return Err(Error::Invalid);
        }
        self.shutdown = if success {
            Shutdown::Confirmed
        } else {
            Shutdown::Failed
        };
        // Сбой Shutdown сам по себе не останавливает уже начатую пачку.
        // Не заявляем чистый результат и не моделируем дальнейшее чтение.
        Ok(())
    }
    fn start_batch(&mut self, id: usize, actions: &[u16]) -> Result<(), Error> {
        if self.blocked || self.shutdown != Shutdown::NotRequested {
            return Err(Error::Closed);
        }
        if self.batch.is_some() || self.returning.is_some() {
            return Err(Error::Busy);
        }
        if actions.is_empty() {
            return Err(Error::Invalid);
        }
        let Some((_, state)) = self.originals.get_mut(id) else {
            self.blocked = true;
            return Err(Error::Invalid);
        };
        if *state != Original::Held {
            return Err(Error::BadState);
        }
        *state = Original::Batch;
        self.batch = Some(Batch {
            original: id,
            actions: actions.to_vec(),
            next: 0,
            waiting: false,
        });
        Ok(())
    }
    // Уже начатая пачка продолжается даже после stop: это отражает текущий
    // синхронный цикл, а не отмену или заданный порядок пакетов Uz1.
    fn next_action(&mut self) -> Result<u16, Error> {
        if self.blocked {
            return Err(Error::Closed);
        }
        let batch = self.batch.as_mut().ok_or(Error::BadState)?;
        if batch.waiting {
            return Err(Error::Busy);
        }
        let label = batch.actions[batch.next];
        batch.waiting = true;
        Ok(label)
    }
    fn action_result(&mut self, ack: Ack) -> Result<(), Error> {
        let Some(batch) = self.batch.as_mut() else {
            self.blocked = true;
            return Err(Error::Invalid);
        };
        if !batch.waiting {
            self.blocked = true;
            return Err(Error::Invalid);
        }
        batch.waiting = false;
        if ack != Ack::Accepted {
            self.originals[batch.original].1 = Original::Uncertain;
            self.blocked = true;
            return Ok(());
        }
        batch.next += 1;
        if batch.next == batch.actions.len() {
            self.originals[batch.original].1 = Original::BatchFinished;
            self.batch = None;
        }
        Ok(())
    }
    fn begin_return(&mut self, id: usize) -> Result<u16, Error> {
        if self.blocked
            || matches!(self.shutdown, Shutdown::NotRequested | Shutdown::Failed)
            || self.joined
            || self.closed
        {
            return Err(Error::Closed);
        }
        if self.batch.is_some() || self.returning.is_some() {
            return Err(Error::Busy);
        }
        let Some((label, state)) = self.originals.get_mut(id) else {
            self.blocked = true;
            return Err(Error::Invalid);
        };
        if *state != Original::Held {
            return Err(Error::BadState);
        }
        *state = Original::Returning;
        self.returning = Some(id);
        Ok(*label)
    }
    fn return_result(&mut self, id: usize, ack: Ack) -> Result<(), Error> {
        if self.returning != Some(id) {
            self.blocked = true;
            return Err(Error::Invalid);
        }
        self.returning = None;
        self.originals[id].1 = if ack == Ack::Accepted {
            Original::Returned
        } else {
            Original::Uncertain
        };
        if ack != Ack::Accepted {
            self.blocked = true;
        }
        Ok(())
    }
    fn source_end(&mut self) -> Result<(), Error> {
        if self.blocked
            || matches!(self.shutdown, Shutdown::NotRequested | Shutdown::Failed)
            || self.end
        {
            return Err(Error::Invalid);
        }
        if self.batch.is_some() || self.returning.is_some() {
            return Err(Error::Busy);
        }
        self.end = true;
        Ok(())
    }
    fn join(&mut self) -> Result<(), Error> {
        if self.blocked
            || self.shutdown == Shutdown::Failed
            || self.joined
            || !self.end
            || self.batch.is_some()
            || self.returning.is_some()
            || self
                .originals
                .iter()
                .any(|(_, s)| !matches!(s, Original::Returned | Original::BatchFinished))
        {
            return Err(Error::Invalid);
        }
        self.joined = true;
        Ok(())
    }
    fn close(&mut self, success: bool) -> Result<(), Error> {
        if self.blocked || self.closed || !self.joined || self.shutdown != Shutdown::Confirmed {
            return Err(Error::Invalid);
        }
        if success {
            self.closed = true;
        } else {
            self.blocked = true;
        }
        Ok(())
    }
    fn clean(&self) -> bool {
        !self.blocked
            && !self.unrecorded
            && self.shutdown == Shutdown::Confirmed
            && self.end
            && self.joined
            && self.closed
            && self.batch.is_none()
            && self.returning.is_none()
            && self
                .originals
                .iter()
                .all(|(_, s)| matches!(s, Original::Returned | Original::BatchFinished))
    }
}

#[test]
fn stop_during_batch_finishes_it_then_drains_new_originals() {
    let mut m = Model::new(4);
    let original = m.receive(1).unwrap();
    m.start_batch(original, &[91, 92, 93]).unwrap();
    assert_eq!(m.next_action(), Ok(91));
    m.stop();
    m.shutdown_result(true).unwrap();
    assert_eq!(m.receive(2), Err(Error::Busy));
    assert_eq!(m.source_end(), Err(Error::Busy));
    m.action_result(Ack::Accepted).unwrap();
    for action in [92, 93] {
        assert_eq!(m.next_action(), Ok(action));
        m.action_result(Ack::Accepted).unwrap();
    }
    assert_eq!(m.originals[original].1, Original::BatchFinished);
    assert_eq!(m.begin_return(original), Err(Error::BadState));
    let late = m.receive(2).unwrap();
    assert_eq!(m.start_batch(late, &[99]), Err(Error::Closed));
    assert_eq!(m.begin_return(late), Ok(2));
    m.return_result(late, Ack::Accepted).unwrap();
    m.source_end().unwrap();
    m.join().unwrap();
    m.close(true).unwrap();
    assert!(m.clean());
}

#[test]
fn stop_before_batch_retains_original_for_explicit_return() {
    let mut m = Model::new(2);
    let id = m.receive(5).unwrap();
    m.stop();
    assert_eq!(m.start_batch(id, &[9]), Err(Error::Closed));
    assert_eq!(m.begin_return(id), Ok(5));
    m.return_result(id, Ack::Accepted).unwrap();
    m.source_end().unwrap();
    m.join().unwrap();
    assert!(!m.clean());
    m.shutdown_result(true).unwrap();
    m.close(true).unwrap();
    assert!(m.clean());
}

#[test]
fn stop_between_mock_sends_does_not_discard_rest_of_started_batch() {
    let mut m = Model::new(2);
    let id = m.receive(1).unwrap();
    m.start_batch(id, &[7, 8]).unwrap();
    m.next_action().unwrap();
    m.action_result(Ack::Accepted).unwrap();
    m.stop();
    m.stop();
    assert_eq!(m.next_action(), Ok(8));
    m.action_result(Ack::Accepted).unwrap();
    assert_eq!(m.originals[id].1, Original::BatchFinished);
    assert_eq!(m.begin_return(id), Err(Error::BadState));
}

#[test]
fn error_partial_or_unknown_at_every_action_never_causes_original_retry() {
    for position in 0..4 {
        for failure in [Ack::Error, Ack::Partial, Ack::Unknown] {
            let mut m = Model::new(3);
            let id = m.receive(1).unwrap();
            m.start_batch(id, &[11, 12, 13, 14]).unwrap();
            for _ in 0..position {
                m.next_action().unwrap();
                m.action_result(Ack::Accepted).unwrap();
            }
            m.next_action().unwrap();
            m.stop();
            m.action_result(failure).unwrap();
            assert_eq!(m.originals[id].1, Original::Uncertain);
            assert_eq!(m.next_action(), Err(Error::Closed));
            assert_eq!(m.begin_return(id), Err(Error::Closed));
            assert_eq!(m.receive(2), Err(Error::Closed));
            assert!(!m.clean());
        }
    }
}

#[test]
fn missing_action_ack_prevents_drain_and_does_not_trigger_retry() {
    let mut m = Model::new(2);
    let id = m.receive(1).unwrap();
    m.start_batch(id, &[10, 20]).unwrap();
    m.next_action().unwrap();
    m.stop();
    m.shutdown_result(true).unwrap();
    assert_eq!(m.next_action(), Err(Error::Busy));
    assert_eq!(m.begin_return(id), Err(Error::Busy));
    assert_eq!(m.source_end(), Err(Error::Busy));
    assert!(!m.clean());
    m.action_result(Ack::Accepted).unwrap();
    assert_eq!(m.next_action(), Ok(20));
    m.action_result(Ack::Accepted).unwrap();
    m.source_end().unwrap();
    m.join().unwrap();
    m.close(true).unwrap();
    assert!(m.clean());
}

#[test]
fn failed_original_return_during_drain_blocks_clean_success() {
    for failure in [Ack::Error, Ack::Partial, Ack::Unknown] {
        let mut m = Model::new(2);
        let id = m.receive(1).unwrap();
        m.stop();
        m.begin_return(id).unwrap();
        m.return_result(id, failure).unwrap();
        assert_eq!(m.originals[id].1, Original::Uncertain);
        assert_eq!(m.begin_return(id), Err(Error::Closed));
        assert_eq!(m.source_end(), Err(Error::Invalid));
        assert!(!m.clean());
    }
}

#[test]
fn malformed_empty_batch_is_rejected_before_any_mock_action() {
    let mut m = Model::new(1);
    let id = m.receive(1).unwrap();
    assert_eq!(m.start_batch(id, &[]), Err(Error::Invalid));
    assert_eq!(m.originals[id].1, Original::Held);
    m.stop();
    assert_eq!(m.begin_return(id), Ok(1));
}

#[test]
fn failed_shutdown_during_action_does_not_turn_unknown_work_into_cancelled_work() {
    let mut m = Model::new(1);
    let id = m.receive(1).unwrap();
    m.start_batch(id, &[9, 8]).unwrap();
    m.next_action().unwrap();
    m.stop();
    m.shutdown_result(false).unwrap();
    assert_eq!(m.originals[id].1, Original::Batch);
    assert!(m.batch.as_ref().unwrap().waiting);
    // Результат первой отправки может поступить после ошибки Shutdown.
    m.action_result(Ack::Accepted).unwrap();
    assert_eq!(m.next_action(), Ok(8));
    m.action_result(Ack::Accepted).unwrap();
    assert_eq!(m.originals[id].1, Original::BatchFinished);
    assert_eq!(m.shutdown, Shutdown::Failed);
    assert_eq!(m.begin_return(id), Err(Error::Closed));
    assert_eq!(m.receive(2), Err(Error::Closed));
    assert!(!m.clean());
}

#[test]
fn source_end_and_close_are_not_the_same_as_successful_shutdown() {
    let mut m = Model::new(1);
    m.stop();
    m.source_end().unwrap();
    m.join().unwrap();
    assert_eq!(m.close(true), Err(Error::Invalid));
    assert!(!m.clean());
    m.shutdown_result(false).unwrap();
    assert!(!m.clean());
}

#[test]
fn capacity_exhaustion_after_batch_never_silently_loses_late_original() {
    let mut m = Model::new(1);
    let id = m.receive(1).unwrap();
    m.start_batch(id, &[10]).unwrap();
    m.next_action().unwrap();
    m.stop();
    m.action_result(Ack::Accepted).unwrap();
    assert_eq!(m.receive(2), Err(Error::Capacity));
    assert!(m.unrecorded);
    assert!(!m.clean());
}

#[test]
fn action_failure_after_shutdown_failure_stops_batch_without_original_retry() {
    for failure in [Ack::Error, Ack::Partial, Ack::Unknown] {
        let mut m = Model::new(2);
        let id = m.receive(1).unwrap();
        m.start_batch(id, &[10, 20, 30]).unwrap();
        m.next_action().unwrap();
        m.stop();
        m.shutdown_result(false).unwrap();
        m.action_result(Ack::Accepted).unwrap();
        assert_eq!(m.next_action(), Ok(20));
        m.action_result(failure).unwrap();
        assert_eq!(m.originals[id].1, Original::Uncertain);
        assert_eq!(m.next_action(), Err(Error::Closed));
        assert_eq!(m.begin_return(id), Err(Error::Closed));
        assert_eq!(m.shutdown_result(true), Err(Error::Invalid));
        assert!(!m.clean());
    }
}
