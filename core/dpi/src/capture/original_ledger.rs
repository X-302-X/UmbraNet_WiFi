//! Учёт реальных байтов и переданных вызывающим метаданных в памяти.
//! НЕ подключён к packet_loop или WinDivert, не открывает драйвер, не подтверждает
//! подлинность, доставку, Shutdown, join или close. Переданный пользователем
//! callback может выполнять I/O: безопасность, привязка к драйверу и отсутствие
//! побочных эффектов вне учёта не обеспечены. Это заготовка, не готовый
//! безопасный live-путь: вызывающий обязан сопоставлять каждый результат с
//! правильной записью и не делать дополнительные копии/отправки за её спиной.
//! Drop просто освобождает память и НЕ возвращает пакет в сеть. При ошибке
//! или незавершённой записи нельзя считать этот компонент безопасным cleanup.
use std::{
    collections::BTreeMap,
    io,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::atomic::{AtomicU64, Ordering},
};

const MAX_PACKETS: usize = 1024;
const MAX_BUFFER_CAPACITY: usize = 16 * 1024 * 1024;
static NEXT_LEDGER: AtomicU64 = AtomicU64::new(1);

/// Владеет исходными байтами и метаданными. Метаданные не проверяются.
#[derive(Debug)]
pub struct Packet<M> {
    bytes: Vec<u8>,
    metadata: M,
}
impl<M> Packet<M> {
    pub fn new(bytes: Vec<u8>, metadata: M) -> Self {
        Self { bytes, metadata }
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn metadata(&self) -> &M {
        &self.metadata
    }
    pub fn into_parts(self) -> (Vec<u8>, M) {
        (self.bytes, self.metadata)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidLimit,
    SessionExhausted,
    SerialExhausted,
    Empty,
    Capacity,
    Closed,
    Busy,
    Unresolved,
    BadToken,
    BadState,
    BadTicket,
    InvalidGroup,
}
/// При отказе во включении учёт НЕ забирает пакет у вызывающего.
#[derive(Debug)]
pub struct Rejected<M> {
    pub error: Error,
    pub packet: Packet<M>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Token {
    session: u64,
    serial: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    session: u64,
    serial: u64,
    kind: Kind,
}
/// Квитанция группы, не доказательство действия или доставки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupTicket {
    session: u64,
    serial: u64,
}
struct ActiveGroup {
    ticket: GroupTicket,
    serials: Vec<u64>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Return,
    Batch,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Held,
    Returning,
    Batch,
    Uncertain,
}
/// Только результат, сообщённый вызывающим. Accepted не означает доставки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultKind {
    Accepted,
    Error,
    Partial,
    Unknown,
}
/// Только результат, сообщённый callback; не подтверждает сетевую доставку.
#[derive(Debug)]
pub enum ReturnAttempt {
    /// Callback сообщил точную длину исходного пакета.
    Accepted,
    /// Любая длина, не равная исходной, включая больше исходной.
    Partial { expected: usize, reported: usize },
    /// Побочный эффект неизвестен даже при ошибке I/O.
    Error(io::Error),
    /// Unwind callback: побочный эффект неизвестен.
    Unwind,
}
#[derive(Debug)]
struct Entry<M> {
    packet: Packet<M>,
    state: State,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Snapshot {
    pub held: usize,
    pub returning: usize,
    pub batch: usize,
    pub uncertain: usize,
    /// Только capacity Vec записей; не включает metadata, таблицу и другие копии.
    pub buffer_capacity: usize,
    pub stop_requested: bool,
    pub source_ended: bool,
    pub fault: bool,
    /// Поступивший пакет не был принят в учёт и возвращён вызывающему.
    pub rejected_input: bool,
    /// Хотя бы один пакет передан внешнему владельцу без результата отправки.
    pub released_for_review: bool,
}

pub struct Ledger<M> {
    session: u64,
    next: u64,
    entries: BTreeMap<u64, Entry<M>>,
    limit_packets: usize,
    limit_capacity: usize,
    capacity: usize,
    active: Option<Ticket>,
    group: Option<ActiveGroup>,
    next_group: u64,
    stop_requested: bool,
    source_ended: bool,
    fault: bool,
    rejected_input: bool,
    released_for_review: bool,
}
impl<M> Ledger<M> {
    /// Ограничиваем количество записей и сумму выделенных capacity их Vec;
    /// metadata, внутренние структуры и копии в других компонентах не входят.
    pub fn new(limit_packets: usize, limit_capacity: usize) -> Result<Self, Error> {
        if limit_packets == 0
            || limit_packets > MAX_PACKETS
            || limit_capacity == 0
            || limit_capacity > MAX_BUFFER_CAPACITY
        {
            return Err(Error::InvalidLimit);
        }
        let mut n = NEXT_LEDGER.load(Ordering::Relaxed);
        loop {
            let Some(next) = n.checked_add(1) else {
                return Err(Error::SessionExhausted);
            };
            match NEXT_LEDGER.compare_exchange_weak(n, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(actual) => n = actual,
            }
        }
        Ok(Self {
            session: n,
            next: 0,
            entries: BTreeMap::new(),
            limit_packets,
            limit_capacity,
            capacity: 0,
            active: None,
            group: None,
            next_group: 0,
            stop_requested: false,
            source_ended: false,
            fault: false,
            rejected_input: false,
            released_for_review: false,
        })
    }
    pub fn snapshot(&self) -> Snapshot {
        let mut result = Snapshot {
            held: 0,
            returning: 0,
            batch: 0,
            uncertain: 0,
            buffer_capacity: self.capacity,
            stop_requested: self.stop_requested,
            source_ended: self.source_ended,
            fault: self.fault,
            rejected_input: self.rejected_input,
            released_for_review: self.released_for_review,
        };
        for item in self.entries.values() {
            match item.state {
                State::Held => result.held += 1,
                State::Returning => result.returning += 1,
                State::Batch => result.batch += 1,
                State::Uncertain => result.uncertain += 1,
            }
        }
        result
    }
    /// При любом отказе пакет возвращается вызывающему без изменения. Факт
    /// отказа блокирует чистый итог: обработка этого пакета вне учёта неизвестна.
    pub fn receive(&mut self, packet: Packet<M>) -> Result<Token, Rejected<M>> {
        let error = if self.fault || self.source_ended {
            Some(Error::Closed)
        } else if packet.bytes.is_empty() {
            Some(Error::Empty)
        } else if self.entries.len() >= self.limit_packets
            || self
                .capacity
                .checked_add(packet.bytes.capacity())
                .is_none_or(|n| n > self.limit_capacity)
        {
            Some(Error::Capacity)
        } else if self.next == u64::MAX {
            Some(Error::SerialExhausted)
        } else {
            None
        };
        if let Some(error) = error {
            self.fault = true;
            self.rejected_input = true;
            return Err(Rejected { error, packet });
        }
        let serial = self.next;
        self.next += 1;
        self.capacity += packet.bytes.capacity();
        self.entries.insert(
            serial,
            Entry {
                packet,
                state: State::Held,
            },
        );
        Ok(Token {
            session: self.session,
            serial,
        })
    }
    /// Просмотр данных до начала I/O; не является разрешением на отправку.
    pub fn held(&self, token: Token) -> Result<&Packet<M>, Error> {
        if token.session != self.session {
            return Err(Error::BadToken);
        }
        let entry = self.entries.get(&token.serial).ok_or(Error::BadToken)?;
        if entry.state != State::Held {
            return Err(Error::BadState);
        }
        Ok(&entry.packet)
    }
    /// Идентификаторы только записей Held, без выполняющихся и неопределённых.
    /// Порядок здесь не является сетевым порядком или планом отправки.
    pub fn held_tokens(&self) -> Vec<Token> {
        self.entries
            .iter()
            .filter_map(|(&serial, entry)| {
                (entry.state == State::Held).then_some(Token {
                    session: self.session,
                    serial,
                })
            })
            .collect()
    }

    /// Явная передача владения для разбора/очистки в вызывающем коде, не send.
    /// Только после запроса stop, когда нет выполняющихся или неопределённых
    /// операций во всём учёте. Даже Held не доказывает отсутствия побочных
    /// эффектов вне этого учёта и не разрешает повторную отправку. После
    /// передачи локальный учёт навсегда остаётся с fault и не заявляет успех.
    /// Если владелец затем уронит Packet, байты будут просто освобождены.
    pub fn take_held_for_review(&mut self, token: Token) -> Result<Packet<M>, Error> {
        if !self.stop_requested {
            return Err(Error::BadState);
        }
        if self.active.is_some() || self.group.is_some() {
            return Err(Error::Busy);
        }
        if self
            .entries
            .values()
            .any(|entry| entry.state == State::Uncertain)
        {
            return Err(Error::Unresolved);
        }
        if token.session != self.session {
            return Err(Error::BadToken);
        }
        let Some(entry) = self.entries.get(&token.serial) else {
            return Err(Error::BadToken);
        };
        if entry.state != State::Held {
            return Err(Error::BadState);
        }
        let entry = self.entries.remove(&token.serial).expect("проверено выше");
        self.capacity -= entry.packet.bytes.capacity();
        self.released_for_review = true;
        self.fault = true;
        Ok(entry.packet)
    }

    pub fn request_stop(&mut self) {
        self.stop_requested = true;
    }
    /// Событие источника; само по себе не подтверждает Shutdown/close.
    pub fn source_end(&mut self) -> Result<(), Error> {
        if !self.stop_requested || self.source_ended {
            return Err(Error::BadState);
        }
        self.source_ended = true;
        Ok(())
    }
    /// Явная потеря события делает любые автоматические новые попытки запрещёнными.
    pub fn note_loss(&mut self) {
        self.fault = true;
    }
    fn begin(&mut self, token: Token, kind: Kind) -> Result<Ticket, Error> {
        if self.fault {
            return Err(Error::Closed);
        }
        if self.active.is_some() || self.group.is_some() {
            return Err(Error::Busy);
        }
        if token.session != self.session {
            self.fault = true;
            return Err(Error::BadToken);
        }
        let Some(entry) = self.entries.get_mut(&token.serial) else {
            self.fault = true;
            return Err(Error::BadToken);
        };
        if entry.state != State::Held {
            return Err(Error::BadState);
        }
        entry.state = match kind {
            Kind::Return => State::Returning,
            Kind::Batch => State::Batch,
        };
        let ticket = Ticket {
            session: self.session,
            serial: token.serial,
            kind,
        };
        self.active = Some(ticket);
        Ok(ticket)
    }
    /// Одна попытка возврата оригинала; никаких сетевых операций здесь нет.
    pub fn begin_return(&mut self, token: Token) -> Result<Ticket, Error> {
        self.begin(token, Kind::Return)
    }
    /// Одна синхронная попытка с фиксацией результата той же квитанцией.
    /// Callback видит исходные байты и метаданные; до его вызова запись уже
    /// Returning. Только точная длина означает условный Accepted. Ошибка,
    /// другая длина или unwind callback сохраняют оригинал Uncertain и fault,
    /// без автоматического повтора. При отказе begin callback не вызывается.
    ///
    /// Callback МОЖЕТ выполнять I/O, но этот метод сам не открывает драйвер и
    /// не проверяет достоверность результата, метаданные, offload, доставку,
    /// stop/shutdown или задержки. Panic=abort, потеря процесса, зависание,
    /// внутренний panic вне callback и отдельные действия вне учёта не решены.
    /// До отдельной проверки его нельзя подключать к живому перехвату.
    pub fn attempt_return(
        &mut self,
        token: Token,
        send: impl FnOnce(&Packet<M>) -> io::Result<usize>,
    ) -> Result<ReturnAttempt, Error> {
        let ticket = self.begin_return(token)?;
        let operation = match self.active_packet(ticket) {
            Ok(packet) => {
                let expected = packet.bytes().len();
                let result = catch_unwind(AssertUnwindSafe(|| send(packet)));
                (expected, result)
            }
            Err(error) => {
                self.note_loss();
                return Err(error);
            }
        };
        let (expected, callback_result) = operation;
        let (kind, outcome) = match callback_result {
            Ok(Ok(reported)) if reported == expected => {
                (ResultKind::Accepted, ReturnAttempt::Accepted)
            }
            Ok(Ok(reported)) => (
                ResultKind::Partial,
                ReturnAttempt::Partial { expected, reported },
            ),
            Ok(Err(error)) => (ResultKind::Error, ReturnAttempt::Error(error)),
            Err(payload) => {
                // Зафиксировать неопределённость до уничтожения payload: его
                // пользовательский Drop тоже может вызвать panic.
                self.finish(ticket, ResultKind::Unknown)?;
                drop(payload);
                return Ok(ReturnAttempt::Unwind);
            }
        };
        self.finish(ticket, kind)?;
        Ok(outcome)
    }
    /// Помечается ДО возможного эффекта пачки; исходник больше нельзя вернуть
    /// автоматически, даже если дальнейший результат операции неясен.
    pub fn begin_batch(&mut self, token: Token) -> Result<Ticket, Error> {
        if self.stop_requested {
            return Err(Error::Closed);
        }
        self.begin(token, Kind::Batch)
    }
    /// Атомарно помечает ВСЕ записи группы до любого возможного эффекта.
    /// Здесь нет выбора действий или отправки; незавершённая группа остаётся
    /// активной после stop. Список обязан быть непустым и без повторов.
    pub fn begin_group(&mut self, tokens: &[Token]) -> Result<GroupTicket, Error> {
        if self.fault || self.stop_requested {
            return Err(Error::Closed);
        }
        if self.active.is_some() || self.group.is_some() {
            return Err(Error::Busy);
        }
        if tokens.is_empty() || tokens.len() > self.entries.len() {
            return Err(Error::InvalidGroup);
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut serials = Vec::with_capacity(tokens.len());
        for token in tokens {
            if token.session != self.session {
                self.fault = true;
                return Err(Error::BadToken);
            }
            if !seen.insert(token.serial) {
                return Err(Error::InvalidGroup);
            }
            let Some(entry) = self.entries.get(&token.serial) else {
                self.fault = true;
                return Err(Error::BadToken);
            };
            if entry.state != State::Held {
                return Err(Error::BadState);
            }
            serials.push(token.serial);
        }
        let Some(next) = self.next_group.checked_add(1) else {
            self.fault = true;
            return Err(Error::SerialExhausted);
        };
        let ticket = GroupTicket {
            session: self.session,
            serial: self.next_group,
        };
        self.next_group = next;
        // Все проверки уже выполнены, частичного перехода нет.
        for serial in &serials {
            self.entries.get_mut(serial).expect("проверено выше").state = State::Batch;
        }
        self.group = Some(ActiveGroup { ticket, serials });
        Ok(ticket)
    }
    /// Только просмотр исходных данных группы для offline-проверки.
    pub fn group_packet(&self, ticket: GroupTicket, token: Token) -> Result<&Packet<M>, Error> {
        let Some(group) = self.group.as_ref().filter(|g| g.ticket == ticket) else {
            return Err(Error::BadTicket);
        };
        if token.session != self.session || !group.serials.contains(&token.serial) {
            return Err(Error::BadToken);
        }
        self.entries
            .get(&token.serial)
            .map(|e| &e.packet)
            .ok_or(Error::BadToken)
    }
    /// Условное подтверждение ВСЕЙ группы, включая все связанные оригиналы.
    /// Error/Partial/Unknown делают ВСЕ записи неопределёнными. Неверная
    /// квитанция не отменяет ожидающую группу; поздний правильный результат
    /// может обновить её состояние, но fault при этом остаётся.
    pub fn finish_group(&mut self, ticket: GroupTicket, result: ResultKind) -> Result<(), Error> {
        let Some(group) = self.group.as_ref().filter(|g| g.ticket == ticket) else {
            self.fault = true;
            return Err(Error::BadTicket);
        };
        if group.serials.iter().any(|serial| {
            self.entries
                .get(serial)
                .is_none_or(|entry| entry.state != State::Batch)
        }) {
            self.fault = true;
            return Err(Error::BadTicket);
        }
        let group = self.group.take().expect("проверено выше");
        for serial in group.serials {
            if result == ResultKind::Accepted {
                let entry = self.entries.remove(&serial).expect("проверено выше");
                self.capacity -= entry.packet.bytes.capacity();
            } else {
                self.entries.get_mut(&serial).expect("проверено выше").state = State::Uncertain;
            }
        }
        if result != ResultKind::Accepted {
            self.fault = true;
        }
        Ok(())
    }
    /// Исходный пакет, связанный именно с ожидаемой операцией.
    pub fn active_packet(&self, ticket: Ticket) -> Result<&Packet<M>, Error> {
        if self.active != Some(ticket) {
            return Err(Error::BadTicket);
        }
        self.entries
            .get(&ticket.serial)
            .map(|e| &e.packet)
            .ok_or(Error::BadTicket)
    }
    /// Accepted означает только, что вызывающий сообщил о полном принятии API;
    /// в случае пачки — что он сообщил об успехе всех её действий. При ошибке,
    /// частичном/неизвестном результате запись сохраняется неопределённой,
    /// повтор не предлагается. Неверный ticket блокирует новые операции, но
    /// настоящий in-flight ticket остаётся и его можно позднее завершить.
    pub fn finish(&mut self, ticket: Ticket, result: ResultKind) -> Result<(), Error> {
        if self.active != Some(ticket) {
            self.fault = true;
            return Err(Error::BadTicket);
        }
        let Some(entry) = self.entries.get_mut(&ticket.serial) else {
            self.fault = true;
            return Err(Error::BadTicket);
        };
        let expected = match ticket.kind {
            Kind::Return => State::Returning,
            Kind::Batch => State::Batch,
        };
        if entry.state != expected {
            self.fault = true;
            return Err(Error::BadTicket);
        }
        self.active = None;
        if result == ResultKind::Accepted {
            let entry = self.entries.remove(&ticket.serial).expect("проверено выше");
            self.capacity -= entry.packet.bytes.capacity();
        } else {
            entry.state = State::Uncertain;
            self.fault = true;
        }
        Ok(())
    }
    /// Только локальный итог учёта. Не означает доставку или закрытый канал.
    pub fn accounted(&self) -> bool {
        self.stop_requested
            && self.source_ended
            && !self.fault
            && !self.rejected_input
            && self.active.is_none()
            && self.group.is_none()
            && self.entries.is_empty()
    }
}
