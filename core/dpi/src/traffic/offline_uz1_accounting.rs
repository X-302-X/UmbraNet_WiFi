//! Единая ОФЛАЙН-связка существующего QUIC-буфера и учёта оригиналов.
//! Ни сети, ни драйвера, ни send; не подключена к packet_loop. Не является
//! планом отправки, авторизацией цели или воспроизведением e1. Метаданные
//! принадлежат вызывающему и не проверяются. Initial/SNI не удостоверяют
//! процесс или отправителя. Drop НЕ возвращает удержанные пакеты в сеть.
//!
//! Один общий конфигурационный предел ограничивает сумму capacity оригиналов
//! в учёте и внутренних ожидающих копий буфера между вызовами. Он НЕ включает
//! метаданные, накладные расходы, QUIC-состояние, временные аллокации, готовый
//! кандидат и любые переданные вызывающему результаты; это не лимит RSS/пика.
//! Синхронный &mut API не является моделью асинхронного драйвера.
use super::{
    offline_quic_router::Direction,
    offline_quic_udp,
    offline_uz1_buffer::{self as buffer, Limits, Outcome as BufferOutcome},
    quic_connections::Config,
    synthetic_uz1_udp::{Candidate, Part},
};
use crate::{
    capture::original_ledger::{self as ledger, GroupTicket, Ledger, Packet, Ticket, Token},
    flow::tracker::FlowKey,
    session_plan::SessionPlan,
    uz1_plan::Asset,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupError {
    Ledger(ledger::Error),
    Buffer(buffer::Error),
    /// Сумма двух локальных пределов не помещается в общий предел.
    CombinedPacketCapacity,
}
/// Только capacity удерживаемых внутри связки массивов байтов пакетов.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketCapacity {
    pub ledger: usize,
    pub buffered: usize,
    pub total: usize,
    pub limit: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Buffer(buffer::Error),
    InvalidLedger(ledger::Error),
    Inconsistent,
    PendingOriginal,
    /// Нет ожидающей группы с данным первым token.
    PendingNotFound,
    Unavailable,
    CandidateChanged,
    BadBatch,
    Busy,
    InvalidPlan,
    /// Кандидат устарел; его оригиналы остаются Held без автоматического возврата.
    CandidateStale,
    /// Более ранний Held вне группы препятствует её началу. Это ограничение
    /// только данной офлайн-модели, не правило порядка e1 или доставки.
    EarlierHeld {
        token: Token,
    },
}
/// При Reject владение неучтённым пакетом возвращается вызывающему. При
/// Processing пакет уже в учёте; token даёт возможность проверить его запись.
#[derive(Debug)]
pub enum InputError<M> {
    Reject(ledger::Rejected<M>),
    Processing { token: Token, error: Error },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Ignored {
        current: Token,
    },
    Pending {
        current: Token,
    },
    Selected {
        current: Token,
        originals: Vec<Token>,
        batch: BatchId,
        current_candidate: Candidate,
    },
    Rejected {
        current: Token,
        originals: Vec<Token>,
    },
    /// Входящий ответ не включается в originals и остаётся отдельной записью current.
    Aborted {
        current: Token,
        originals: Vec<Token>,
    },
    /// После stop новые пакеты учтены, но не разбираются и не модифицируются.
    Draining {
        current: Token,
    },
}
/// Идентификатор исключительно подготовленного offline-кандидата.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BatchId {
    anchor: Token,
}
struct Prepared {
    originals: Vec<Token>,
    current: Token,
    digest: [u8; 32],
    selection: buffer::Selection,
    later_same_flow: bool,
}

// Сверка полученного вызывающим кандидатa при начале условной группы. Не
// ограничивает его последующее копирование/изменение и не удостоверяет e1.
fn fingerprint(candidate: &Candidate) -> Option<[u8; 32]> {
    if candidate.asset != Asset::GoogleQuic {
        return None;
    }
    let mut h = Sha256::new();
    h.update(b"umbra-offline-batch-v1");
    h.update(u64::try_from(candidate.section_index).ok()?.to_be_bytes());
    h.update(u64::try_from(candidate.parts.len()).ok()?.to_be_bytes());
    for part in &candidate.parts {
        let (tag, bytes) = match part {
            Part::Fake(b) => (0u8, b),
            Part::Original(b) => (1u8, b),
        };
        h.update([tag]);
        h.update(u64::try_from(bytes.len()).ok()?.to_be_bytes());
        h.update(bytes);
    }
    Some(h.finalize().into())
}

// Один атомарный порядок для резервирования пачки и запроса остановки.
// ACTIVE — резервирование уже выиграло, STOP — остановка необратима.
const GATE_ACTIVE: u8 = 1;
const GATE_STOP: u8 = 2;

/// Управление только конкретной TCP или UDP офлайн-связкой. Запрос стопа
/// мгновенно запрещает новые резервирования, но НЕ вызывает stop у владельца,
/// не прерывает callback и не закрывает драйвер. Владелец должен продолжить
/// обработку/вызвать stop. Это не API остановки production packet_loop.
#[derive(Clone, Debug)]
pub struct MockStopHandle(Arc<AtomicU8>);
impl MockStopHandle {
    pub(super) fn new() -> Self {
        Self(Arc::new(AtomicU8::new(0)))
    }
    /// Возвращает true, если при атомарном запросе пачка уже зарезервирована.
    /// Повторные запросы разрешены; сигнал нельзя сбросить.
    pub fn request_stop(&self) -> bool {
        self.0.fetch_or(GATE_STOP, Ordering::SeqCst) & GATE_ACTIVE != 0
    }
    pub fn is_stop_requested(&self) -> bool {
        self.0.load(Ordering::SeqCst) & GATE_STOP != 0
    }
    pub(super) fn reserve(&self) -> Result<MockReservation, Error> {
        match self
            .0
            .compare_exchange(0, GATE_ACTIVE, Ordering::SeqCst, Ordering::SeqCst)
        {
            Ok(_) => Ok(MockReservation(self.0.clone())),
            Err(state) if state & GATE_STOP != 0 => Err(Error::Unavailable),
            Err(_) => Err(Error::Busy),
        }
    }
}
pub(super) struct MockReservation(Arc<AtomicU8>);
impl Drop for MockReservation {
    fn drop(&mut self) {
        // При конкурирующем запросе стопа бит STOP не теряется.
        self.0.fetch_and(GATE_STOP, Ordering::SeqCst);
    }
}

/// Искусственный порядок задаётся вызывающим, а не профилем Uz1/e1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockAction {
    Fake(usize),
    Original(Token),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockStepResult {
    Applied,
    Error,
    Partial,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockFailure {
    Error,
    Partial,
    Unknown,
    Panic,
    Internal,
}
/// Видимая заглушке копия данных. Никакие сетевые операции не выполняются этим
/// кодом; callback также обязан быть полностью офлайн. Метаданные fake здесь
/// условно берутся у текущего оригинала, это не проверенная семантика e1.
pub struct MockView<'a, M> {
    pub action: MockAction,
    pub bytes: &'a [u8],
    pub metadata: &'a M,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MockBatchReport {
    pub attempted: usize,
    pub applied: usize,
    pub failure: Option<(usize, MockFailure)>,
    pub stop_observed: bool,
}
#[derive(Debug)]
pub struct StopReport {
    pub buffer: buffer::StopReport,
    /// Идентификаторы удержанных до stop пакетов, сгруппированные по потокам.
    /// Порядок внутри группы — порядок наблюдения; между группами не задан.
    /// Это НЕ заявка на возврат и не подтверждение очистки.
    pub pending_groups: Vec<Vec<Token>>,
}

pub struct Pipeline<M> {
    ledger: Ledger<M>,
    buffer: buffer::Model,
    pending: BTreeMap<FlowKey, Vec<Token>>,
    prepared: BTreeMap<BatchId, Prepared>,
    active_batch: Option<(BatchId, GroupTicket)>,
    mock_stop: MockStopHandle,
    active_reservation: Option<MockReservation>,
    packet_capacity_limit: usize,
    stopped: bool,
    failed: bool,
}
impl<M> Pipeline<M> {
    pub fn new(
        plan: SessionPlan,
        config: Config,
        limits: Limits,
        asset: &[u8],
        max_packets: usize,
        max_capacity: usize,
        max_retained_packet_capacity: usize,
    ) -> Result<Self, SetupError> {
        // Жёсткая статическая сумма локальных пределов консервативна: даже
        // свободное место одного компонента нельзя занимать другим сверх его
        // собственной квоты. Переполнение usize отвергается до выделений.
        if max_retained_packet_capacity == 0
            || max_capacity
                .checked_add(limits.packet_capacity_limit())
                .is_none_or(|sum| sum > max_retained_packet_capacity)
        {
            return Err(SetupError::CombinedPacketCapacity);
        }
        let ledger = Ledger::new(max_packets, max_capacity).map_err(SetupError::Ledger)?;
        let buffer = buffer::Model::new(plan, config, limits, asset).map_err(SetupError::Buffer)?;
        Ok(Self {
            ledger,
            buffer,
            pending: BTreeMap::new(),
            prepared: BTreeMap::new(),
            active_batch: None,
            mock_stop: MockStopHandle::new(),
            active_reservation: None,
            packet_capacity_limit: max_retained_packet_capacity,
            stopped: false,
            failed: false,
        })
    }
    fn fail(&mut self) {
        self.failed = true;
        self.ledger.note_loss();
        self.buffer.invalidate();
    }
    fn consistent(&self, ids: &[Token], copies: &[Vec<u8>]) -> bool {
        ids.len() == copies.len()
            && ids
                .iter()
                .zip(copies)
                .all(|(id, bytes)| self.ledger.held(*id).is_ok_and(|p| p.bytes() == bytes))
    }
    /// Каждый вызов принимает уникальный пакет во владение. Пакеты с одинаковыми
    /// байтами получают разные token; идентичность не выводится из хэша/байтов.
    pub fn observe(
        &mut self,
        packet: Packet<M>,
        direction: Direction,
        now: u64,
    ) -> Result<Outcome, InputError<M>> {
        let token = match self.ledger.receive(packet) {
            Ok(t) => t,
            Err(e) => {
                self.fail();
                return Err(InputError::Reject(e));
            }
        };
        if self.failed {
            return Err(InputError::Processing {
                token,
                error: Error::Unavailable,
            });
        }
        if self.stopped {
            return Ok(Outcome::Draining { current: token });
        }
        // Извлекаем ключ и результат до изменения таблицы идентификаторов.
        let (key, result) = {
            let packet = match self.ledger.held(token) {
                Ok(p) => p,
                Err(e) => {
                    self.fail();
                    return Err(InputError::Processing {
                        token,
                        error: Error::InvalidLedger(e),
                    });
                }
            };
            match offline_quic_udp::decode(packet.bytes(), direction == Direction::Outbound) {
                Ok((key, _)) => {
                    // Позднее событие той же пятёрки отзывает актуальность
                    // всех неначатых кандидатов этого потока. Уже начатая
                    // mock-группа завершается по своей квитанции.
                    for prepared in self.prepared.values_mut() {
                        if prepared.selection.handle.key() == &key {
                            prepared.later_same_flow = true;
                        }
                    }
                    (key, self.buffer.observe(packet.bytes(), direction, now))
                }
                Err(e) => {
                    self.fail();
                    return Err(InputError::Processing {
                        token,
                        error: Error::Buffer(buffer::Error::Packet(e)),
                    });
                }
            }
        };
        let result = match result {
            Ok(result) => result,
            Err(e) => {
                self.fail();
                return Err(InputError::Processing {
                    token,
                    error: Error::Buffer(e),
                });
            }
        };
        let outcome = match result {
            BufferOutcome::Ignored => Outcome::Ignored { current: token },
            BufferOutcome::Pending => {
                if direction != Direction::Outbound {
                    self.fail();
                    return Err(InputError::Processing {
                        token,
                        error: Error::Inconsistent,
                    });
                }
                self.pending.entry(key).or_default().push(token);
                Outcome::Pending { current: token }
            }
            BufferOutcome::Selected {
                originals,
                current_candidate,
                selection,
            } => {
                let mut ids = self.pending.get(&key).cloned().unwrap_or_default();
                ids.push(token);
                if direction != Direction::Outbound || !self.consistent(&ids, &originals) {
                    self.fail();
                    return Err(InputError::Processing {
                        token,
                        error: Error::Inconsistent,
                    });
                }
                let Some(digest) = fingerprint(&current_candidate) else {
                    self.fail();
                    return Err(InputError::Processing {
                        token,
                        error: Error::CandidateChanged,
                    });
                };
                let batch = BatchId { anchor: ids[0] };
                if self.prepared.contains_key(&batch) {
                    self.fail();
                    return Err(InputError::Processing {
                        token,
                        error: Error::Inconsistent,
                    });
                }
                self.pending.remove(&key);
                self.prepared.insert(
                    batch,
                    Prepared {
                        originals: ids.clone(),
                        current: token,
                        digest,
                        selection,
                        later_same_flow: false,
                    },
                );
                Outcome::Selected {
                    current: token,
                    originals: ids,
                    batch,
                    current_candidate,
                }
            }
            BufferOutcome::Rejected { originals } => {
                let mut ids = self.pending.get(&key).cloned().unwrap_or_default();
                ids.push(token);
                if direction != Direction::Outbound || !self.consistent(&ids, &originals) {
                    self.fail();
                    return Err(InputError::Processing {
                        token,
                        error: Error::Inconsistent,
                    });
                }
                self.pending.remove(&key);
                Outcome::Rejected {
                    current: token,
                    originals: ids,
                }
            }
            BufferOutcome::Aborted { originals } => {
                let ids = self.pending.get(&key).cloned().unwrap_or_default();
                if direction != Direction::Inbound
                    || ids.is_empty()
                    || !self.consistent(&ids, &originals)
                {
                    self.fail();
                    return Err(InputError::Processing {
                        token,
                        error: Error::Inconsistent,
                    });
                }
                self.pending.remove(&key);
                Outcome::Aborted {
                    current: token,
                    originals: ids,
                }
            }
        };
        Ok(outcome)
    }
    /// Фоновый таймер отсутствует. Ошибка времени/буфера блокирует учёт.
    pub fn tick(&mut self, now: u64) -> Result<(), Error> {
        if self.stopped || self.failed {
            return Err(Error::Unavailable);
        }
        if let Err(error) = self.buffer.tick(now) {
            self.fail();
            return Err(Error::Buffer(error));
        }
        Ok(())
    }
    pub fn note_loss(&mut self) {
        self.fail();
    }
    /// Явно отказаться от незавершённого QUIC-префикса по первому token группы.
    /// Сначала сверяются все ожидающие копии с Held-оригиналами; затем копии
    /// отбрасываются, а пятёрка подавляется на всю оставшуюся жизнь модели.
    /// Возвращаются только token: пакеты и metadata остаются в ledger. Никаких
    /// send, авто-возврата, доказательства закрытия/доставки или свойства e1.
    /// Квота подавленных пятёрок равна limits.flows и не вытесняет старые;
    /// при её заполнении отказ не меняет pending, вызывающий решает, что делать.
    /// Времена задаёт вызывающий; проверка производится только при вызовах.
    /// Stop может прийти во время операции: он обрабатывается после неё. Это
    /// не атомарная отмена и не синхронизация с живым драйвером.
    pub fn abandon_pending(&mut self, anchor: Token, now: u64) -> Result<Vec<Token>, Error> {
        if self.mock_stop.is_stop_requested() && !self.stopped {
            self.stop();
        }
        if self.stopped || self.failed {
            return Err(Error::Unavailable);
        }
        let snapshot = self.ledger.snapshot();
        if snapshot.returning != 0 || snapshot.batch != 0 {
            return Err(Error::Busy);
        }
        let Some((key, ids)) = self
            .pending
            .iter()
            .find(|(_, ids)| ids.first() == Some(&anchor))
            .map(|(key, ids)| (key.clone(), ids.clone()))
        else {
            return Err(Error::PendingNotFound);
        };
        let Some(copies) = self.buffer.pending_packets(&key) else {
            self.fail();
            return Err(Error::Inconsistent);
        };
        if !self.consistent(&ids, copies) {
            self.fail();
            return Err(Error::Inconsistent);
        }
        match self.buffer.abandon_pending(&key, now) {
            Ok(()) => {}
            Err(buffer::Error::SuppressionCapacity) => {
                if self.mock_stop.is_stop_requested() && !self.stopped {
                    self.stop();
                }
                return Err(Error::Buffer(buffer::Error::SuppressionCapacity));
            }
            Err(error) => {
                self.fail();
                if self.mock_stop.is_stop_requested() && !self.stopped {
                    self.stop();
                }
                return Err(Error::Buffer(error));
            }
        }
        self.pending.remove(&key);
        if self.mock_stop.is_stop_requested() && !self.stopped {
            self.stop();
        }
        Ok(ids)
    }
    /// Клон относится только к этой связке; stop сам по себе не выполняет drain.
    pub fn mock_stop_handle(&self) -> MockStopHandle {
        self.mock_stop.clone()
    }
    pub fn stop(&mut self) -> StopReport {
        self.mock_stop.request_stop();
        self.stopped = true;
        self.ledger.request_stop();
        // Не начатые кандидаты отзываются. Уже начатая группа остаётся до
        // подтверждения, как в текущем синхронном рабочем цикле.
        let active = self.active_batch.map(|(id, _)| id);
        self.prepared.retain(|id, _| Some(*id) == active);
        let pending_groups = self
            .pending
            .values()
            .map(|ids| {
                ids.iter()
                    .copied()
                    .filter(|id| self.ledger.held(*id).is_ok())
                    .collect::<Vec<_>>()
            })
            .filter(|ids| !ids.is_empty())
            .collect();
        StopReport {
            buffer: self.buffer.stop(),
            pending_groups,
        }
    }
    pub fn source_end(&mut self) -> Result<(), ledger::Error> {
        self.ledger.source_end()
    }
    pub fn held(&self, token: Token) -> Result<&Packet<M>, ledger::Error> {
        self.ledger.held(token)
    }
    /// Только записи Held; не список разрешённых к отправке пакетов.
    pub fn held_tokens(&self) -> Vec<Token> {
        self.ledger.held_tokens()
    }
    /// После явного stop передаёт ещё не начатую запись вызывающему для
    /// разбора; не выполняет send и не определяет безопасный fallback.
    /// Не работает при выполняющемся I/O или неопределённом результате.
    pub fn take_held_for_review(&mut self, token: Token) -> Result<Packet<M>, ledger::Error> {
        if !self.stopped {
            return Err(ledger::Error::BadState);
        }
        let packet = self.ledger.take_held_for_review(token)?;
        self.fail();
        Ok(packet)
    }
    pub fn snapshot(&self) -> ledger::Snapshot {
        self.ledger.snapshot()
    }
    /// Долгоживущие копии внутри связки; не память процесса и не пик.
    pub fn packet_capacity(&self) -> PacketCapacity {
        let ledger = self.ledger.snapshot().buffer_capacity;
        let buffered = self.buffer.buffered_capacity();
        PacketCapacity {
            ledger,
            buffered,
            // Сумма ограничена проверенными при создании локальными квотами.
            total: ledger + buffered,
            limit: self.packet_capacity_limit,
        }
    }
    pub fn accounted(&self) -> bool {
        self.ledger.accounted()
    }
    /// До stop ожидающий пакет нельзя вернуть, пока его копия ещё нужна буферу.
    /// В этой офлайн-связке НЕТ начала пачки, реального send или авто-fallback.
    pub fn begin_return(&mut self, token: Token) -> Result<Ticket, Error> {
        if self.failed {
            return Err(Error::Unavailable);
        }
        if !self.stopped
            && (self.pending.values().any(|group| group.contains(&token))
                || self
                    .prepared
                    .values()
                    .any(|prepared| prepared.originals.contains(&token)))
        {
            return Err(Error::PendingOriginal);
        }
        let result = self
            .ledger
            .begin_return(token)
            .map_err(Error::InvalidLedger);
        if self.ledger.snapshot().fault {
            self.fail();
        }
        result
    }
    /// Отклонить кандидат до начала и оставить оригиналы в Held. Никакого send.
    pub fn decline_batch(&mut self, batch: BatchId) -> Result<(), Error> {
        if self.stopped || self.failed {
            return Err(Error::Unavailable);
        }
        if self.active_batch.is_some_and(|(id, _)| id == batch) {
            return Err(Error::Busy);
        }
        self.prepared.remove(&batch).ok_or(Error::BadBatch)?;
        Ok(())
    }
    /// Проверяет fingerprint, возраст первого оригинала, отсутствие нового
    /// события той же пятёрки, токен потока и цель на переданном времени.
    /// При устаревании отзывает только этот кандидат, оставляя Held оригиналы.
    /// Консервативно не начинает, если среди Held есть посторонний оригинал,
    /// принятый раньше последнего оригинала группы, даже из другого потока.
    /// Ошибка EarlierHeld не удаляет кандидат и не выполняет никаких действий.
    /// Маркирует ВСЕ оригиналы до mock, без определения порядка и без I/O.
    /// Время, полнота источника и его подлинность зависят от вызывающего;
    /// после проверки candidate можно скопировать/изменить. Не live API.
    pub fn begin_batch(
        &mut self,
        batch: BatchId,
        candidate: &Candidate,
        now: u64,
    ) -> Result<GroupTicket, Error> {
        if self.mock_stop.is_stop_requested() && !self.stopped {
            self.stop();
        }
        if self.failed || self.stopped {
            return Err(Error::Unavailable);
        }
        if self.active_batch.is_some() {
            return Err(Error::Busy);
        }
        let Some(prepared) = self.prepared.get(&batch) else {
            return Err(Error::BadBatch);
        };
        if fingerprint(candidate) != Some(prepared.digest) {
            self.fail();
            return Err(Error::CandidateChanged);
        }
        let selection = prepared.selection.clone();
        let later_same_flow = prepared.later_same_flow;
        let originals = prepared.originals.clone();
        let fresh = match self.buffer.recheck_selection(&selection, now) {
            Ok(fresh) => fresh,
            Err(error) => {
                self.fail();
                return Err(Error::Buffer(error));
            }
        };
        if !fresh || later_same_flow {
            self.prepared.remove(&batch);
            if self.mock_stop.is_stop_requested() && !self.stopped {
                self.stop();
            }
            return Err(Error::CandidateStale);
        }
        // Токены принадлежат одному ledger и выдаются в порядке приёма.
        // Группа не может перескочить посторонний Held внутри или до неё.
        // Это НЕ глобальная FIFO отправки, не порядок e1 и не подтверждение
        // доставки: begin_return и план mock могут иметь другой порядок.
        let members: BTreeSet<_> = originals.iter().copied().collect();
        let Some(last) = originals.iter().max().copied() else {
            self.fail();
            return Err(Error::Inconsistent);
        };
        if let Some(token) = self
            .ledger
            .held_tokens()
            .into_iter()
            .find(|id| *id < last && !members.contains(id))
        {
            if self.mock_stop.is_stop_requested() && !self.stopped {
                self.stop();
            }
            return Err(Error::EarlierHeld { token });
        }
        // Линеаризационная точка начала: если stop победил CAS, ledger и
        // callback не трогаем. Если CAS победил, пачка считается начатой,
        // даже если stop приходит до begin_group или первого callback.
        let reservation = match self.mock_stop.reserve() {
            Ok(reservation) => reservation,
            Err(error) => {
                if self.mock_stop.is_stop_requested() {
                    self.stop();
                }
                return Err(error);
            }
        };
        let result = self
            .ledger
            .begin_group(&originals)
            .map_err(Error::InvalidLedger);
        if self.ledger.snapshot().fault {
            self.fail();
        }
        let ticket = match result {
            Ok(ticket) => ticket,
            Err(error) => {
                drop(reservation);
                if self.mock_stop.is_stop_requested() && !self.stopped {
                    self.stop();
                }
                return Err(error);
            }
        };
        self.active_reservation = Some(reservation);
        self.active_batch = Some((batch, ticket));
        Ok(ticket)
    }
    pub fn batch_original(
        &self,
        ticket: GroupTicket,
        token: Token,
    ) -> Result<&Packet<M>, ledger::Error> {
        self.ledger.group_packet(ticket, token)
    }
    /// Mock-подтверждение всей группы, включая все оригиналы; не доставка.
    /// Неверная квитанция блокирует дальнейшие действия, но настоящий ticket
    /// остаётся активным для позднего уточнения результата.
    pub fn finish_batch(
        &mut self,
        batch: BatchId,
        ticket: GroupTicket,
        result: ledger::ResultKind,
    ) -> Result<(), Error> {
        if self.active_batch != Some((batch, ticket)) {
            self.fail();
            return Err(Error::BadBatch);
        }
        let outcome = self
            .ledger
            .finish_group(ticket, result)
            .map_err(Error::InvalidLedger);
        if outcome.is_ok() {
            self.active_batch = None;
            self.prepared.remove(&batch);
            self.active_reservation = None;
        }
        if self.ledger.snapshot().fault {
            self.fail();
        }
        if self.mock_stop.is_stop_requested() && !self.stopped {
            self.stop();
        }
        outcome
    }
    /// Пошаговое исполнение ТОЛЬКО заглушкой с явно заданным порядком. План
    /// обязан содержать каждый fake-кандидат и каждый оригинал ровно один раз;
    /// это учебное ограничение, не утверждение о поведении e1. Проверяем весь
    /// план до первого callback. Оригинал из Candidate заменяется конкретными
    /// оригиналами группы, иначе последний можно было бы посчитать дважды.
    /// Stop после начала не обрывает пачку; ошибка или panic (только unwind)
    /// делает всю группу неопределённой и не запускает повтор. Внешний callback
    /// обязан быть офлайн: эта функция не препятствует ему нарушить условие.
    pub fn run_mock_batch(
        &mut self,
        batch: BatchId,
        candidate: &Candidate,
        plan: &[MockAction],
        now: u64,
        mut mock: impl FnMut(MockView<'_, M>) -> MockStepResult,
    ) -> Result<MockBatchReport, Error> {
        if self.failed || self.stopped {
            return Err(Error::Unavailable);
        }
        if self.mock_stop.is_stop_requested() {
            self.stop();
            return Err(Error::Unavailable);
        }
        let Some(prepared) = self.prepared.get(&batch) else {
            return Err(Error::BadBatch);
        };
        if fingerprint(candidate) != Some(prepared.digest) {
            self.fail();
            return Err(Error::CandidateChanged);
        }
        let current = prepared.current;
        let expected: BTreeSet<_> = prepared.originals.iter().copied().collect();
        let expected_fake: BTreeSet<_> = candidate
            .parts
            .iter()
            .enumerate()
            .filter_map(|(i, p)| matches!(p, Part::Fake(_)).then_some(i))
            .collect();
        let mut candidate_originals = candidate.parts.iter().filter_map(|p| match p {
            Part::Original(b) => Some(b),
            _ => None,
        });
        let Some(candidate_original) = candidate_originals.next() else {
            return Err(Error::InvalidPlan);
        };
        if candidate_originals.next().is_some()
            || self
                .ledger
                .held(current)
                .map_err(Error::InvalidLedger)?
                .bytes()
                != candidate_original
        {
            return Err(Error::InvalidPlan);
        }
        if plan.len()
            != expected
                .len()
                .checked_add(expected_fake.len())
                .ok_or(Error::InvalidPlan)?
        {
            return Err(Error::InvalidPlan);
        }
        let mut originals = BTreeSet::new();
        let mut fakes = BTreeSet::new();
        for action in plan {
            match *action {
                MockAction::Original(id) if expected.contains(&id) && originals.insert(id) => {}
                MockAction::Fake(index)
                    if expected_fake.contains(&index) && fakes.insert(index) => {}
                _ => return Err(Error::InvalidPlan),
            }
        }
        if originals != expected || fakes != expected_fake {
            return Err(Error::InvalidPlan);
        }
        // begin_batch атомарно разрешает гонку stop и резервирования.
        let ticket = self.begin_batch(batch, candidate, now)?;
        let mut report = MockBatchReport {
            attempted: 0,
            applied: 0,
            failure: None,
            stop_observed: false,
        };
        for (index, action) in plan.iter().copied().enumerate() {
            report.attempted += 1;
            let evaluated = match action {
                MockAction::Original(id) => self.batch_original(ticket, id).map(|p| {
                    catch_unwind(AssertUnwindSafe(|| {
                        mock(MockView {
                            action,
                            bytes: p.bytes(),
                            metadata: p.metadata(),
                        })
                    }))
                }),
                MockAction::Fake(i) => self.batch_original(ticket, current).map(|p| {
                    let Part::Fake(bytes) = &candidate.parts[i] else {
                        unreachable!("план проверен")
                    };
                    catch_unwind(AssertUnwindSafe(|| {
                        mock(MockView {
                            action,
                            bytes,
                            metadata: p.metadata(),
                        })
                    }))
                }),
            };
            let failure = match evaluated {
                Ok(Ok(MockStepResult::Applied)) => {
                    report.applied += 1;
                    None
                }
                Ok(Ok(MockStepResult::Error)) => Some(MockFailure::Error),
                Ok(Ok(MockStepResult::Partial)) => Some(MockFailure::Partial),
                Ok(Ok(MockStepResult::Unknown)) => Some(MockFailure::Unknown),
                Ok(Err(_)) => Some(MockFailure::Panic),
                Err(_) => Some(MockFailure::Internal),
            };
            if self.mock_stop.is_stop_requested() && !self.stopped {
                self.stop();
                report.stop_observed = true;
            }
            if let Some(failure) = failure {
                report.failure = Some((index, failure));
                let result = match failure {
                    MockFailure::Error => ledger::ResultKind::Error,
                    MockFailure::Partial => ledger::ResultKind::Partial,
                    _ => ledger::ResultKind::Unknown,
                };
                self.finish_batch(batch, ticket, result)?;
                report.stop_observed |= self.stopped;
                return Ok(report);
            }
        }
        self.finish_batch(batch, ticket, ledger::ResultKind::Accepted)?;
        report.stop_observed |= self.stopped;
        Ok(report)
    }
    pub fn active_packet(&self, ticket: Ticket) -> Result<&Packet<M>, ledger::Error> {
        self.ledger.active_packet(ticket)
    }
    /// Только внешний mock-результат для изолированной проверки, не доставка.
    pub fn finish_return(
        &mut self,
        ticket: Ticket,
        result: ledger::ResultKind,
    ) -> Result<(), ledger::Error> {
        let result = self.ledger.finish(ticket, result);
        if self.ledger.snapshot().fault {
            self.fail();
        }
        result
    }
}

#[cfg(test)]
mod mock_gate_tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;

    #[test]
    fn gate_stop_and_reservation_have_one_winner_under_concurrency() {
        // Резервирование удерживается до обоих результатов, поэтому stop
        // обязан сообщить ACTIVE тогда и только тогда, когда CAS победил.
        for _ in 0..250 {
            let gate = MockStopHandle::new();
            let start = Arc::new(Barrier::new(2));
            let done = Arc::new(Barrier::new(2));
            thread::scope(|scope| {
                let worker_gate = gate.clone();
                let worker_start = start.clone();
                let worker_done = done.clone();
                let worker = scope.spawn(move || {
                    worker_start.wait();
                    let reservation = worker_gate.reserve();
                    worker_done.wait();
                    reservation.is_ok()
                });
                start.wait();
                let active_when_stopped = gate.request_stop();
                done.wait();
                assert_eq!(worker.join().unwrap(), active_when_stopped);
            });
            assert!(gate.is_stop_requested());
            assert!(matches!(gate.reserve(), Err(Error::Unavailable)));
            assert!(!gate.request_stop());
        }
    }

    #[test]
    fn gate_reservation_release_never_clears_stop() {
        let gate = MockStopHandle::new();
        let reservation = gate.reserve().unwrap();
        assert!(matches!(gate.reserve(), Err(Error::Busy)));
        assert!(gate.clone().request_stop());
        assert!(gate.request_stop());
        drop(reservation);
        assert!(gate.is_stop_requested());
        assert!(!gate.request_stop());
        assert!(matches!(gate.reserve(), Err(Error::Unavailable)));
    }
}
