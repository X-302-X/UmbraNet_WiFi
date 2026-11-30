//! Только последовательная учебная state machine с условными числами.
//! Не содержит сетевых пакетов, драйвера, сокетов, потоков или фонового таймера.
//! Она НЕ подключена к DPI, не описывает порядок Uz1/e1 и не доказывает отмену
//! или завершение реального I/O. Подтверждения здесь задаются тестом вручную.
use std::{
    collections::VecDeque,
    sync::atomic::{AtomicU64, Ordering},
};

const MAX_ACTIONS: usize = 256;
static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ready,
    Waiting,
    StopWaiting,
    FailedWaiting,
    Completed,
    Stopped,
    Failed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Capacity,
    SessionExhausted,
    Busy,
    Closed,
    BadTicket,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    session: u64,
    serial: u16,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Work {
    pub ticket: Ticket,
    pub label: u16,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockResult {
    Applied,
    Failed,
}
/// Только счётчики условных операций в памяти, без адресов, доменов и пакетов.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Snapshot {
    pub status: Status,
    pub total: usize,
    pub queued: usize,
    pub waiting: usize,
    pub applied: usize,
    pub failed: usize,
    pub discarded: usize,
}

pub struct Queue {
    session: u64,
    queued: VecDeque<u16>,
    current: Option<Work>,
    status: Status,
    total: usize,
    serial: u16,
    applied: usize,
    failed: usize,
    discarded: usize,
}
impl Queue {
    /// Метки не имеют семантики отправки; список полностью задан тестом.
    pub fn new(labels: &[u16]) -> Result<Self, Error> {
        if labels.len() > MAX_ACTIONS {
            return Err(Error::Capacity);
        }
        let mut session = NEXT_SESSION.load(Ordering::Relaxed);
        loop {
            let Some(next) = session.checked_add(1) else {
                return Err(Error::SessionExhausted);
            };
            match NEXT_SESSION.compare_exchange_weak(
                session,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => session = observed,
            }
        }
        Ok(Self {
            session,
            queued: labels.iter().copied().collect(),
            current: None,
            status: if labels.is_empty() {
                Status::Completed
            } else {
                Status::Ready
            },
            total: labels.len(),
            serial: 0,
            applied: 0,
            failed: 0,
            discarded: 0,
        })
    }
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            status: self.status,
            total: self.total,
            queued: self.queued.len(),
            waiting: usize::from(self.current.is_some()),
            applied: self.applied,
            failed: self.failed,
            discarded: self.discarded,
        }
    }
    fn discard_pending(&mut self) {
        self.discarded += self.queued.len();
        self.queued.clear();
    }
    fn mark_failed(&mut self) {
        self.discard_pending();
        self.status = if self.current.is_some() {
            Status::FailedWaiting
        } else {
            Status::Failed
        };
    }
    /// Разрешена не более одной неподтверждённой условной операции.
    pub fn begin(&mut self) -> Result<Option<Work>, Error> {
        match self.status {
            Status::Completed => Ok(None),
            Status::Waiting => Err(Error::Busy),
            Status::Ready => {
                let Some(label) = self.queued.pop_front() else {
                    self.mark_failed();
                    return Err(Error::Closed);
                };
                // Не больше 256 действий, поэтому serial никогда не переполнится.
                let work = Work {
                    ticket: Ticket {
                        session: self.session,
                        serial: self.serial,
                    },
                    label,
                };
                self.serial += 1;
                self.current = Some(work);
                self.status = Status::Waiting;
                Ok(Some(work))
            }
            _ => Err(Error::Closed),
        }
    }
    /// Запрос stop запрещает новые действия и отбрасывает только ожидающие.
    /// Если действие уже выдано, StopWaiting остаётся до его подтверждения;
    /// повтор stop не делает вид, что действие отменилось.
    pub fn stop(&mut self) -> Snapshot {
        match self.status {
            Status::Ready => {
                self.discard_pending();
                self.status = Status::Stopped;
            }
            Status::Waiting => {
                self.discard_pending();
                self.status = Status::StopWaiting;
            }
            _ => {}
        }
        self.snapshot()
    }
    /// Искусственное сообщение о потере подтверждения/сбое. Ожидающаяся
    /// операция остаётся неопределённой до явного корректного подтверждения.
    pub fn fail_unknown(&mut self) -> Result<Snapshot, Error> {
        match self.status {
            Status::Ready | Status::Waiting | Status::StopWaiting | Status::FailedWaiting => {
                self.mark_failed();
                Ok(self.snapshot())
            }
            _ => Err(Error::Closed),
        }
    }
    /// Только имитация подтверждения; ticket должен принадлежать именно
    /// текущей операции этой очереди. Неверный ticket не снимает ожидание.
    pub fn finish(&mut self, ticket: Ticket, result: MockResult) -> Result<Snapshot, Error> {
        match self.status {
            Status::Ready | Status::Waiting | Status::StopWaiting | Status::FailedWaiting => {}
            _ => return Err(Error::Closed),
        }
        if self.current.is_none_or(|work| work.ticket != ticket) {
            self.mark_failed();
            return Err(Error::BadTicket);
        }
        let previous = self.status;
        self.current = None;
        match result {
            MockResult::Failed => {
                self.failed += 1;
                self.mark_failed();
            }
            MockResult::Applied => {
                self.applied += 1;
                self.status = match previous {
                    Status::StopWaiting => Status::Stopped,
                    Status::FailedWaiting => Status::Failed,
                    Status::Waiting if self.queued.is_empty() => Status::Completed,
                    Status::Waiting => Status::Ready,
                    _ => {
                        self.mark_failed();
                        return Err(Error::BadTicket);
                    }
                };
            }
        }
        Ok(self.snapshot())
    }
}
