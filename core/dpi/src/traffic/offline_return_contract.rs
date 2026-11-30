//! Только учебная модель учёта условных оригиналов. НЕ содержит packet bytes,
//! метаданных WinDivert, сокетов, драйвера, потоков или реальной отправки.
//! Не подключена к активному packet_loop, QUIC-буферу или Uz1.
//!
//! Token — учётная запись теста, не доказательство принадлежности/доставки и
//! не право на обработку трафика. Подтверждения вручную задаются тестом.
//! Здесь не определяется порядок fake/original, работа e1 или порядок пакетов
//! между потоками. Состояние Stopped относится только к известным этой модели
//! меткам и НЕ подтверждает shutdown, пустую очередь драйвера или закрытие OS.
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_RECORDS: usize = 256;
static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Running,
    Draining,
    Stopped,
    Blocked,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidLimit,
    SessionExhausted,
    Capacity,
    Closed,
    Busy,
    BadToken,
    BadState,
    Duplicate,
    BadReceipt,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token {
    session: u64,
    index: u16,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    session: u64,
    index: u16,
}
/// Ошибка/частичный/неизвестный результат не доказывают, что ничего не принято.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockResult {
    Accepted,
    Error,
    Partial,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Received,
    Held,
    Returning,
    Accepted,
    Uncertain,
}
#[derive(Debug, Clone, Copy)]
struct Item {
    label: u16,
    state: State,
}
/// Счётчики лишь по учтённым синтетическим меткам, без адресов и содержимого.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Snapshot {
    pub phase: Phase,
    pub received: usize,
    pub held: usize,
    pub returning: usize,
    pub mock_accepted: usize,
    pub uncertain: usize,
    /// Новая метка не уместилась; это не число реально потерянных пакетов.
    pub capacity_event_unrecorded: bool,
}

pub struct Contract {
    session: u64,
    limit: usize,
    items: Vec<Item>,
    in_flight: Option<u16>,
    phase: Phase,
    unrecorded: bool,
}
impl Contract {
    /// Лимит охватывает ВСЕ записи сессии, включая уже принятые mock-ом:
    /// удалять их и незаметно переиспользовать token здесь нельзя.
    pub fn new(limit: usize) -> Result<Self, Error> {
        if limit == 0 || limit > MAX_RECORDS {
            return Err(Error::InvalidLimit);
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
            limit,
            items: Vec::new(),
            in_flight: None,
            phase: Phase::Running,
            unrecorded: false,
        })
    }
    pub fn snapshot(&self) -> Snapshot {
        let mut s = Snapshot {
            phase: self.phase,
            received: 0,
            held: 0,
            returning: 0,
            mock_accepted: 0,
            uncertain: 0,
            capacity_event_unrecorded: self.unrecorded,
        };
        for item in &self.items {
            match item.state {
                State::Received => s.received += 1,
                State::Held => s.held += 1,
                State::Returning => s.returning += 1,
                State::Accepted => s.mock_accepted += 1,
                State::Uncertain => s.uncertain += 1,
            }
        }
        s
    }
    fn index(&mut self, token: Token) -> Result<usize, Error> {
        let n = usize::from(token.index);
        if token.session != self.session || n >= self.items.len() {
            self.phase = Phase::Blocked;
            return Err(Error::BadToken);
        }
        Ok(n)
    }
    fn terminal(&self) -> bool {
        matches!(self.phase, Phase::Stopped | Phase::Blocked)
    }
    fn maybe_stopped(&mut self) {
        if self.phase == Phase::Draining && self.items.iter().all(|i| i.state == State::Accepted) {
            self.phase = Phase::Stopped;
        }
    }
    /// Каждое событие создаёт новую запись, даже при одинаковых метках.
    /// При переполнении модель блокируется; непоместившаяся метка не учтена.
    pub fn receive(&mut self, label: u16) -> Result<Token, Error> {
        if self.phase != Phase::Running {
            return Err(Error::Closed);
        }
        if self.items.len() >= self.limit {
            self.unrecorded = true;
            self.phase = Phase::Blocked;
            return Err(Error::Capacity);
        }
        let index = self.items.len() as u16;
        self.items.push(Item {
            label,
            state: State::Received,
        });
        Ok(Token {
            session: self.session,
            index,
        })
    }
    /// Явное ожидание — не пустая пачка и не возврат. Повтор hold безопасен.
    pub fn hold(&mut self, token: Token) -> Result<(), Error> {
        if self.phase != Phase::Running {
            return Err(Error::Closed);
        }
        let i = self.index(token)?;
        match self.items[i].state {
            State::Received | State::Held => {
                self.items[i].state = State::Held;
                Ok(())
            }
            State::Returning | State::Accepted | State::Uncertain => Err(Error::BadState),
        }
    }
    /// Только условная заявка на ОДИН возврат данной записи. Не выбирает её
    /// содержимое, порядок или фейки и не вызывает send. После stop разрешены
    /// заявки только для уже известных оригиналов в Phase::Draining.
    pub fn begin_return(&mut self, token: Token) -> Result<(Receipt, u16), Error> {
        if self.terminal() {
            return Err(Error::Closed);
        }
        let i = self.index(token)?;
        match self.items[i].state {
            State::Returning | State::Accepted | State::Uncertain => return Err(Error::Duplicate),
            State::Received | State::Held => {}
        }
        if self.in_flight.is_some() {
            return Err(Error::Busy);
        }
        self.items[i].state = State::Returning;
        self.in_flight = Some(token.index);
        Ok((
            Receipt {
                session: self.session,
                index: token.index,
            },
            self.items[i].label,
        ))
    }
    /// Только подтверждение mock. Неверная квитанция блокирует модель, но не
    /// уничтожает состояние настоящей ожидающей квитанции. Позднее корректное
    /// подтверждение может уточнить счётчики, но не разблокирует сессию.
    pub fn finish_return(
        &mut self,
        receipt: Receipt,
        result: MockResult,
    ) -> Result<Snapshot, Error> {
        if self.phase == Phase::Stopped {
            return Err(Error::Closed);
        }
        if receipt.session != self.session || self.in_flight != Some(receipt.index) {
            self.phase = Phase::Blocked;
            return Err(Error::BadReceipt);
        }
        let i = usize::from(receipt.index);
        if self
            .items
            .get(i)
            .is_none_or(|item| item.state != State::Returning)
        {
            self.phase = Phase::Blocked;
            return Err(Error::BadReceipt);
        }
        self.in_flight = None;
        self.items[i].state = if result == MockResult::Accepted {
            State::Accepted
        } else {
            State::Uncertain
        };
        if result != MockResult::Accepted {
            self.phase = Phase::Blocked;
        } else {
            self.maybe_stopped();
        }
        Ok(self.snapshot())
    }
    /// Прекратить приём и новые hold; уже выданный возврат не считается
    /// отменённым. Далее можно вручную обработать известные записи в Draining.
    /// Модель не устанавливает, что источник больше не выдаст пакеты.
    pub fn stop(&mut self) -> Snapshot {
        if self.phase == Phase::Running {
            self.phase = Phase::Draining;
            self.maybe_stopped();
        }
        self.snapshot()
    }
    /// Сообщение о потере события/неопределённости. Повторных попыток нет,
    /// ранее выданная квитанция остаётся ожидающей, а сессия заблокирована.
    pub fn loss(&mut self) -> Snapshot {
        // Даже поздняя информация о пропуске отменяет прежнее модельное
        // завершение; это не попытка восстановить потерянные события.
        self.phase = Phase::Blocked;
        self.snapshot()
    }
}
