//! Офлайн-модель отдельных QUIC Initial потоков. Не подключена к WinDivert.
//! FlowKey передаётся тестом и сам по себе не подтверждает источник, процесс,
//! корректный порядок или отсутствие потерь. QUIC Initial не аутентифицирует
//! отправителя (ключи вычисляются из общедоступного DCID).
use super::{
    application::Evidence,
    classifier::Match,
    quic_crypto::{CryptoPrefix, Error as CryptoError, MAX_CRYPTO_BYTES},
    quic_initial::{self, Error as InitialError, Initial, Version},
};
use crate::{
    flow::tracker::{FlowKey, Transport},
    selection::Snapshot,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    mem::size_of,
    sync::atomic::{AtomicU64, Ordering},
};

const MAX_SLOTS: usize = 1024;
const MAX_TOTAL_PREFIX_MEMORY: usize = 8 * 1024 * 1024;
const MAX_PACKETS: usize = 64;
static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy)]
pub struct Config {
    slots: usize,
    prefix: usize,
    idle: u64,
    lifetime: u64,
    quarantine: u64,
}
impl Config {
    /// Буфер должен истечь раньше любого срока самой таблицы и быть не шире её.
    pub(super) fn accepts_buffer(&self, flows: usize, age: u64) -> bool {
        flows <= self.slots && age < self.idle && age < self.lifetime
    }
    /// Лимит памяти относится к постоянным массивам prefix и не включает
    /// накладные расходы, временную копию и сами datagram. Времена монотонные.
    pub fn new(
        slots: usize,
        prefix: usize,
        idle: u64,
        lifetime: u64,
        quarantine: u64,
    ) -> Result<Self, Error> {
        let mem = slots
            .checked_mul(prefix)
            .and_then(|n| n.checked_mul(size_of::<Option<u8>>()));
        if slots == 0
            || slots > MAX_SLOTS
            || prefix == 0
            || prefix > MAX_CRYPTO_BYTES
            || mem.is_none_or(|n| n > MAX_TOTAL_PREFIX_MEMORY)
            || idle == 0
            || lifetime == 0
            || quarantine == 0
        {
            return Err(Error::InvalidConfig);
        }
        Ok(Self {
            slots,
            prefix,
            idle,
            lifetime,
            quarantine,
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token {
    session: u64,
    serial: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidConfig,
    InvalidProtocol,
    Unavailable,
    ClockWentBackwards,
    Capacity,
    KeyBusy,
    NotFound,
    StaleToken,
    TokenExhausted,
    Coalesced,
    EmptyConnectionId,
    ConnectionChanged,
    DuplicateNumber,
    TooManyPackets,
    Initial(InitialError),
    Crypto(CryptoError),
}
struct Active {
    token: Token,
    version: Version,
    dcid: Vec<u8>,
    scid: Vec<u8>,
    prefix: CryptoPrefix,
    /// Храним только хеши синтетических пакетов в памяти для проверки повтора;
    /// не пишем их в файл и не считаем цифровыми подписями источника.
    packets: BTreeMap<u64, [u8; 32]>,
    largest: u64,
    created: u64,
    last_activity: u64,
}
enum Slot {
    Active(Active),
    Quarantined { since: u64 },
}
pub struct Connections {
    config: Config,
    slots: BTreeMap<FlowKey, Slot>,
    last_time: Option<u64>,
    next_token: u64,
    session: u64,
    unavailable: bool,
}
impl Connections {
    pub fn new(config: Config) -> Self {
        let mut current = NEXT_SESSION.load(Ordering::Relaxed);
        let session = loop {
            let Some(next) = current.checked_add(1) else {
                break None;
            };
            match NEXT_SESSION.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break Some(current),
                Err(observed) => current = observed,
            }
        };
        Self {
            config,
            slots: BTreeMap::new(),
            last_time: None,
            next_token: 1,
            session: session.unwrap_or(0),
            unavailable: session.is_none(),
        }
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
        for slot in self.slots.values_mut() {
            if let Slot::Active(a) = slot {
                if now - a.last_activity >= self.config.idle
                    || now - a.created >= self.config.lifetime
                {
                    *slot = Slot::Quarantined { since: now };
                }
            }
        }
        self.slots.retain(|_, slot| !matches!(slot, Slot::Quarantined { since } if now - *since >= self.config.quarantine));
        Ok(())
    }
    /// Обновить монотонное время и очистить истёкшие состояния, даже без пакетов.
    pub fn sweep(&mut self, now: u64) -> Result<(), Error> {
        self.advance(now)
    }
    /// Внутренняя проверка после sweep; самостоятельно время не обновляет.
    pub(super) fn still_active(&self, key: &FlowKey, token: Token) -> bool {
        matches!(self.slots.get(key), Some(Slot::Active(a)) if a.token == token)
    }
    fn active(&mut self, key: &FlowKey, token: Token) -> Result<&mut Active, Error> {
        match self.slots.get_mut(key) {
            Some(Slot::Active(a)) if a.token == token => Ok(a),
            Some(Slot::Active(_)) => Err(Error::StaleToken),
            _ => Err(Error::NotFound),
        }
    }
    fn retire(&mut self, key: &FlowKey, now: u64) {
        self.slots
            .insert(key.clone(), Slot::Quarantined { since: now });
    }
    fn one(data: &[u8], expected: u64) -> Result<Initial, Error> {
        let p = quic_initial::open_client_initial(data, expected).map_err(Error::Initial)?;
        if p.consumed != data.len() {
            return Err(Error::Coalesced);
        }
        if p.connection_id.is_empty() {
            return Err(Error::EmptyConnectionId);
        }
        Ok(p)
    }
    /// Явное начало одного синтетического потока; первая датаграмма должна
    /// содержать один клиентский Initial. Duplicate key не заменяет старый.
    pub fn open(&mut self, key: FlowKey, data: &[u8], now: u64) -> Result<Token, Error> {
        self.advance(now)?;
        if key.protocol() != Transport::Udp {
            return Err(Error::InvalidProtocol);
        }
        if self.slots.contains_key(&key) {
            return Err(Error::KeyBusy);
        }
        if self.slots.len() >= self.config.slots {
            return Err(Error::Capacity);
        }
        let p = Self::one(data, 0)?;
        let mut prefix = CryptoPrefix::new(self.config.prefix).map_err(Error::Crypto)?;
        prefix
            .insert_plaintext(&p.plaintext)
            .map_err(Error::Crypto)?;
        let token = Token {
            session: self.session,
            serial: self.next_token,
        };
        let Some(next) = self.next_token.checked_add(1) else {
            self.invalidate();
            return Err(Error::TokenExhausted);
        };
        self.next_token = next;
        let mut packets = BTreeMap::new();
        packets.insert(p.packet_number, Sha256::digest(data).into());
        self.slots.insert(
            key,
            Slot::Active(Active {
                token,
                version: p.version,
                dcid: p.connection_id,
                scid: p.source_connection_id,
                prefix,
                packets,
                largest: p.packet_number,
                created: now,
                last_activity: now,
            }),
        );
        Ok(token)
    }
    /// Возврат ошибочного пакета ничего не сообщает об остальных потоках;
    /// ошибки и противоречия отзывают состояние только данного key/token.
    pub fn insert(
        &mut self,
        key: &FlowKey,
        token: Token,
        data: &[u8],
        now: u64,
    ) -> Result<(), Error> {
        self.advance(now)?;
        let a = self.active(key, token)?;
        let Some(expected) = a.largest.checked_add(1) else {
            self.retire(key, now);
            return Err(Error::ConnectionChanged);
        };
        let result = (|| {
            let p = Self::one(data, expected)?;
            if p.version != a.version
                || p.connection_id != a.dcid
                || p.source_connection_id != a.scid
            {
                return Err(Error::ConnectionChanged);
            }
            let hash: [u8; 32] = Sha256::digest(data).into();
            if let Some(previous) = a.packets.get(&p.packet_number) {
                if previous != &hash {
                    return Err(Error::DuplicateNumber);
                }
                a.last_activity = now;
                return Ok(());
            }
            if a.packets.len() >= MAX_PACKETS {
                return Err(Error::TooManyPackets);
            }
            a.prefix
                .insert_plaintext(&p.plaintext)
                .map_err(Error::Crypto)?;
            a.packets.insert(p.packet_number, hash);
            a.largest = a.largest.max(p.packet_number);
            a.last_activity = now;
            Ok(())
        })();
        if result.is_err() {
            self.retire(key, now);
        }
        result
    }
    pub fn evidence(&mut self, key: &FlowKey, token: Token, now: u64) -> Result<Evidence, Error> {
        self.advance(now)?;
        self.active(key, token)?
            .prefix
            .evidence()
            .map_err(Error::Crypto)
    }
    pub fn target_candidate(
        &mut self,
        key: &FlowKey,
        token: Token,
        snapshot: &Snapshot,
        now: u64,
    ) -> Result<Match, Error> {
        self.advance(now)?;
        self.active(key, token)?
            .prefix
            .target_candidate(snapshot)
            .map_err(Error::Crypto)
    }
    pub fn close(&mut self, key: &FlowKey, token: Token, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        self.active(key, token)?;
        self.retire(key, now);
        Ok(())
    }
    /// Известная потеря событий или потеря порядка делает всю таблицу недоступной.
    /// Для новой сессии создаётся новый экземпляр; прежние tokens не переносятся.
    pub fn invalidate(&mut self) {
        self.slots.clear();
        self.unavailable = true;
    }
}
