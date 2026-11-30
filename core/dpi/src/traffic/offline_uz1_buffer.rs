//! Ограниченный буфер ТОЛЬКО синтетических UDP-пакетов в памяти.
//! НЕ подключён к сети, WinDivert или отправке. Порядок сохраняется внутри
//! одного потока; глобальный порядок между потоками не моделируется.
//! Полученные итоги не являются разрешением передавать или изменять пакеты.
//! Мы не знаем, как старый e1 поступал с разделённым ClientHello: никакого
//! соответствия e1 или плана отправки буферизованных пакетов здесь нет.
//! Источник обязан задавать направление/монотонное время и сообщать о потере.
use super::{
    application::Evidence,
    classifier::Match,
    offline_quic_router::{Direction, Error as RouterError, Observation, Router},
    offline_quic_udp::{self as udp, Handle},
    offline_uz1_quic::{self, Error as SetupError},
    quic_connections::Config,
    synthetic_uz1_udp::{self, Candidate, Error as CandidateError},
};
use crate::{
    flow::tracker::FlowKey,
    session_plan::SessionPlan,
    uz1_plan::{Asset, Uz1Plan},
};
use std::collections::{BTreeMap, BTreeSet};

const MAX_FLOWS: usize = 128;
const MAX_PACKETS_PER_FLOW: usize = 32;
const MAX_BUFFER_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    flows: usize,
    packets: usize,
    bytes: usize,
    age: u64,
}
impl Limits {
    /// Лимит bytes охватывает и длину, и выделенную capacity ожидающих копий.
    /// Не включает таблицу QUIC, накладные расходы, временные выделения и
    /// возвращённые результаты. Временная аллокация копии может произойти до
    /// проверки её фактической capacity. age — в единицах Config таблицы.
    pub fn new(flows: usize, packets: usize, bytes: usize, age: u64) -> Result<Self, Error> {
        if flows == 0
            || flows > MAX_FLOWS
            || packets == 0
            || packets > MAX_PACKETS_PER_FLOW
            || bytes == 0
            || bytes > MAX_BUFFER_BYTES
            || age == 0
        {
            return Err(Error::InvalidLimits);
        }
        Ok(Self {
            flows,
            packets,
            bytes,
            age,
        })
    }
    pub(super) fn packet_capacity_limit(&self) -> usize {
        self.bytes
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidLimits,
    Setup(SetupError),
    Unavailable,
    ClockWentBackwards,
    Expired,
    Capacity,
    /// Нельзя больше отключать потоки: исчерпан ограниченный набор запретов.
    SuppressionCapacity,
    FlowChanged,
    Packet(udp::Error),
    Router(RouterError),
    Candidate(CandidateError),
    UnexpectedMatch,
}
/// Только агрегаты ожидавших синтетических данных, без адресов и содержимого.
/// already_stopped=true означает, что экземпляр уже был остановлен или
/// инвалидирован (например, ошибкой); причина этой структурой не уточняется.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopReport {
    pub already_stopped: bool,
    pub discarded_flows: usize,
    pub discarded_packets: usize,
    pub discarded_bytes: usize,
}
/// Непрозрачная ссылка для повторной офлайн-проверки внутри связки учёта.
/// Не удостоверяет источник, отправителя, процесс или доставку.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    pub(super) handle: Handle,
    started: u64,
    domain: String,
}

/// Итог — только учебные копии. Его нельзя использовать для живой отправки;
/// уже возвращённые байты невозможно отозвать, даже если позже случится ошибка.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Ignored,
    Pending,
    /// Оригиналы в порядке наблюдения внутри потока; модель fake построена
    /// отдельно на текущем последнем пакете. Порядок fake и originals НЕ задан.
    Selected {
        originals: Vec<Vec<u8>>,
        current_candidate: Candidate,
        selection: Selection,
    },
    /// Имя не выбрано или обнаружен ECH. Пакеты не разрешаются к отправке.
    Rejected {
        originals: Vec<Vec<u8>>,
    },
    /// Пришёл ответ, пока имя не определено. Ответ сам здесь не разбирается.
    Aborted {
        originals: Vec<Vec<u8>>,
    },
}
struct Pending {
    handle: Handle,
    started: u64,
    originals: Vec<Vec<u8>>,
    bytes: usize,
    capacity: usize,
}
pub struct Model {
    plan: SessionPlan,
    uz1: Uz1Plan,
    section: usize,
    asset: Vec<u8>,
    router: Router,
    limits: Limits,
    pending: BTreeMap<FlowKey, Pending>,
    // Отказанные пятёрки остаются подавлены на всю жизнь этой модели; это
    // не доказательство завершения соединения или безопасности переоткрытия.
    suppressed: BTreeSet<FlowKey>,
    bytes: usize,
    capacity: usize,
    last_time: Option<u64>,
    unavailable: bool,
}
impl Model {
    pub fn new(
        plan: SessionPlan,
        config: Config,
        limits: Limits,
        google_quic: &[u8],
    ) -> Result<Self, Error> {
        if !config.accepts_buffer(limits.flows, limits.age) {
            return Err(Error::InvalidLimits);
        }
        let (uz1, section) =
            offline_uz1_quic::validate_setup(&plan, google_quic).map_err(Error::Setup)?;
        Ok(Self {
            plan,
            uz1,
            section,
            asset: google_quic.to_vec(),
            router: Router::new(config),
            limits,
            pending: BTreeMap::new(),
            suppressed: BTreeSet::new(),
            bytes: 0,
            capacity: 0,
            last_time: None,
            unavailable: false,
        })
    }
    /// Сбрасывает ожидающие копии внутри модели и блокирует экземпляр. Это не
    /// безопасное затирание памяти и не отзыв уже переданных вызывающему копий.
    /// Истечение времени проверяется при observe/tick; фонового таймера нет.
    pub fn invalidate(&mut self) {
        self.pending.clear();
        self.suppressed.clear();
        self.bytes = 0;
        self.capacity = 0;
        self.unavailable = true;
        self.router.invalidate();
    }
    /// Останавливает только эту офлайн-модель. Не взаимодействует с сетью,
    /// WinDivert или процессами. Идемпотентно и синхронно: &mut исключает
    /// одновременный observe в безопасном Rust, но это не отмена уже
    /// выполнявшегося вызова и не синхронизация внешних работников.
    /// Возвращённые ранее Outcome не отзываются; память не затирается.
    pub fn stop(&mut self) -> StopReport {
        let report = StopReport {
            already_stopped: self.unavailable,
            discarded_flows: self.pending.len(),
            discarded_packets: self
                .pending
                .values()
                .map(|entry| entry.originals.len())
                .sum(),
            discarded_bytes: self.bytes,
        };
        self.invalidate();
        report
    }
    fn advance(&mut self, now: u64) -> Result<(), Error> {
        if self.unavailable {
            return Err(Error::Unavailable);
        }
        if self.last_time.is_some_and(|last| now < last) {
            self.invalidate();
            return Err(Error::ClockWentBackwards);
        }
        self.last_time = Some(now);
        if self
            .pending
            .values()
            .any(|entry| now - entry.started >= self.limits.age)
        {
            self.invalidate();
            return Err(Error::Expired);
        }
        if let Err(e) = self.router.tick(now) {
            self.invalidate();
            return Err(Error::Router(e));
        }
        Ok(())
    }
    /// Явный искусственный таймер; при таймауте весь буфер отзывается.
    pub fn tick(&mut self, now: u64) -> Result<(), Error> {
        self.advance(now)
    }
    /// Проверка по тому же экземпляру, снимку и возрасту первого оригинала.
    /// Возвращает false при устаревшем выборе без отзыва других потоков.
    /// Самостоятельно не проверяет новые события потока и доверие источнику.
    pub(super) fn recheck_selection(
        &mut self,
        selection: &Selection,
        now: u64,
    ) -> Result<bool, Error> {
        self.advance(now)?;
        if now - selection.started >= self.limits.age {
            return Ok(false);
        }
        match self.router.candidate(&self.plan, &selection.handle, now) {
            Ok(Match::Domain(domain)) => Ok(domain == selection.domain),
            Ok(_) => Ok(false),
            Err(error) => {
                self.invalidate();
                Err(Error::Router(error))
            }
        }
    }
    /// Копии только для внутренней сверки с ledger до изменения состояния.
    pub(super) fn pending_packets(&self, key: &FlowKey) -> Option<&[Vec<u8>]> {
        self.pending
            .get(key)
            .map(|entry| entry.originals.as_slice())
    }
    /// Прекратить конкретное ожидание до таймаута: байты копий отбрасываются,
    /// а пятёрка остаётся подавленной до конца этой модели, без сетевого I/O.
    /// Владелец обязан предварительно сохранить и сверить оригиналы. При
    /// исчерпании квоты или неверном ключе данные не отбрасываются.
    pub(super) fn abandon_pending(&mut self, key: &FlowKey, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let Some(pending) = self.pending.get(key) else {
            return Err(Error::FlowChanged);
        };
        if self.suppressed.len() >= self.limits.flows {
            return Err(Error::SuppressionCapacity);
        }
        let handle = pending.handle.clone();
        if let Err(error) = self.router.retire_handle(&handle, now) {
            self.invalidate();
            return Err(Error::Router(error));
        }
        self.suppressed.insert(key.clone());
        self.take(key).expect("pending checked above");
        Ok(())
    }
    /// Выделенная capacity ожидающих внутренних копий пакетов. Не включает
    /// уже выданные копии, временные данные и память других компонентов.
    pub fn buffered_capacity(&self) -> usize {
        self.capacity
    }
    fn take(&mut self, key: &FlowKey) -> Option<Vec<Vec<u8>>> {
        let entry = self.pending.remove(key)?;
        self.bytes -= entry.bytes;
        self.capacity -= entry.capacity;
        Some(entry.originals)
    }
    fn push(&mut self, key: FlowKey, handle: Handle, raw: &[u8], now: u64) -> Result<(), Error> {
        if self.pending.get(&key).is_some_and(|p| p.handle != handle) {
            self.invalidate();
            return Err(Error::FlowChanged);
        }
        if (!self.pending.contains_key(&key) && self.pending.len() >= self.limits.flows)
            || self
                .pending
                .get(&key)
                .is_some_and(|p| p.originals.len() >= self.limits.packets)
            || self
                .bytes
                .checked_add(raw.len())
                .is_none_or(|n| n > self.limits.bytes)
        {
            self.invalidate();
            return Err(Error::Capacity);
        }
        // Vec может выделить больше, чем len. Контролируем фактическую
        // capacity до включения копии в долгоживущий буфер; при этом пиковую
        // временную аллокацию до проверки данный предел не ограничивает.
        let copy = raw.to_vec();
        let copy_capacity = copy.capacity();
        if self
            .capacity
            .checked_add(copy_capacity)
            .is_none_or(|n| n > self.limits.bytes)
        {
            self.invalidate();
            return Err(Error::Capacity);
        }
        let p = self.pending.entry(key).or_insert_with(|| Pending {
            handle,
            started: now,
            originals: Vec::new(),
            bytes: 0,
            capacity: 0,
        });
        p.bytes += raw.len();
        p.capacity += copy_capacity;
        self.bytes += raw.len();
        self.capacity += copy_capacity;
        p.originals.push(copy);
        Ok(())
    }
    /// Обрабатывает один полный пакет; ошибки закрывают ВСЮ модель и сбрасывают
    /// буфер. Это консервативнее маршрутизатора и намеренно не является live API.
    pub fn observe(
        &mut self,
        raw: &[u8],
        direction: Direction,
        now: u64,
    ) -> Result<Outcome, Error> {
        self.advance(now)?;
        let key = match udp::decode(raw, direction == Direction::Outbound) {
            Ok((key, _)) => key,
            Err(e) => {
                self.invalidate();
                return Err(Error::Packet(e));
            }
        };
        // Никакой новый кандидат для ранее отказанной пятёрки в этой модели,
        // даже после истечения карантина таблицы. Пакет остаётся у владельца.
        if self.suppressed.contains(&key) {
            return Ok(Outcome::Ignored);
        }
        let event = match self.router.observe(raw, direction, now) {
            Ok(event) => event,
            Err(e) => {
                self.invalidate();
                return Err(Error::Router(e));
            }
        };
        match event {
            Observation::Untracked => {
                // Потеря связанного состояния не должна превращаться в ignored.
                if self.pending.contains_key(&key) {
                    self.invalidate();
                    return Err(Error::FlowChanged);
                }
                Ok(Outcome::Ignored)
            }
            Observation::Retired => Ok(match self.take(&key) {
                Some(originals) => Outcome::Aborted { originals },
                None => Outcome::Ignored,
            }),
            Observation::Tracked { handle, evidence } => {
                if direction != Direction::Outbound || handle.key() != &key {
                    self.invalidate();
                    return Err(Error::FlowChanged);
                }
                self.push(key.clone(), handle.clone(), raw, now)?;
                let target = match self.router.candidate(&self.plan, &handle, now) {
                    Ok(target) => target,
                    Err(e) => {
                        self.invalidate();
                        return Err(Error::Router(e));
                    }
                };
                match target {
                    Match::Domain(domain) => {
                        let current_candidate = match synthetic_uz1_udp::udp_candidate(
                            &self.uz1,
                            self.section,
                            raw,
                            Asset::GoogleQuic,
                            |asset| (asset == Asset::GoogleQuic).then_some(self.asset.as_slice()),
                        ) {
                            Ok(c) => c,
                            Err(e) => {
                                self.invalidate();
                                return Err(Error::Candidate(e));
                            }
                        };
                        let started = self.pending.get(&key).expect("just inserted").started;
                        let originals = self.take(&key).expect("just inserted");
                        Ok(Outcome::Selected {
                            originals,
                            current_candidate,
                            selection: Selection {
                                handle,
                                started,
                                domain,
                            },
                        })
                    }
                    Match::Unknown if evidence == Evidence::Unknown => Ok(Outcome::Pending),
                    Match::Unknown => Ok(Outcome::Rejected {
                        originals: self.take(&key).expect("just inserted"),
                    }),
                    Match::Process(_) => {
                        self.invalidate();
                        Err(Error::UnexpectedMatch)
                    }
                }
            }
        }
    }
}
