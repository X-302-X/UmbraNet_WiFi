//! Ограниченная маршрутизация заранее подготовленного синтетического потока.
//! Не подключена к драйверу или live pipeline и не открывает сокеты.
//! Направление, время, полноту и начало источника задаёт вызывающий код.
//! Обязателен вызов invalidate при известной потере/ошибке источника.
//! Пятёрка, CID и Initial AEAD не подтверждают процесс, отправителя или доставку.
//! Retry, migration, coalescing, IPv6 extensions и offload не поддерживаются.
use super::{
    application::Evidence,
    classifier::Match,
    offline_quic_udp::{self as udp, Handle},
    quic_connections::{Config, Connections, Error as ConnectionError},
};
use crate::{flow::tracker::FlowKey, session_plan::SessionPlan};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Outbound,
    Inbound,
}

/// Handle — только ссылка на ограниченное тестовое состояние, НЕ разрешение
/// на обработку. Нельзя использовать кэшированный результат после событий.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observation {
    Untracked,
    Tracked { handle: Handle, evidence: Evidence },
    Retired,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Packet(udp::Error),
    Table(ConnectionError),
}

pub struct Router {
    table: Connections,
    // Записи добавляются только после успешного table.open; потому число записей
    // ограничено конфигурацией таблицы. Дополнительная память не входит в её
    // лимит prefix. Доступ к таблице извне не предоставляется.
    handles: BTreeMap<FlowKey, Handle>,
}
impl Router {
    pub fn new(config: Config) -> Self {
        Self {
            table: Connections::new(config),
            handles: BTreeMap::new(),
        }
    }
    /// Часы проверяются даже при пустой таблице или неотслеживаемом пакете.
    fn advance(&mut self, now: u64) -> Result<(), Error> {
        if let Err(e) = self.table.sweep(now) {
            self.handles.clear();
            return Err(Error::Table(e));
        }
        // Одно sweep и один проход: не пересчитываем сроки всей таблицы для
        // каждого handle, чтобы избежать квадратичной работы на пакете.
        self.handles
            .retain(|key, handle| self.table.still_active(key, handle.token()));
        Ok(())
    }
    /// Продвинуть часы для офлайн-таймера, даже когда пакетов нет.
    pub(super) fn tick(&mut self, now: u64) -> Result<(), Error> {
        self.advance(now)
    }
    /// Вход — только полные синтетические UDP пакеты; направление задаётся
    /// источником. Остальные порты после структурной проверки не отслеживаются.
    /// На outbound/443 первый пакет пытаемся открыть как Initial; ошибка на
    /// старте инвалидирует всю сессию (включая превышение лимита). Для активного
    /// ключа неподдерживаемый пакет отзывает этот поток. Любой входящий пакет
    /// активного ключа прекращает его наблюдение, но не моделирует QUIC Retry.
    pub fn observe(
        &mut self,
        bytes: &[u8],
        direction: Direction,
        now: u64,
    ) -> Result<Observation, Error> {
        self.advance(now)?;
        let key = match udp::decode(bytes, direction == Direction::Outbound) {
            Ok((key, _)) => key,
            Err(e) => {
                self.invalidate();
                return Err(Error::Packet(e));
            }
        };
        if key.remote().port() != 443 {
            return Ok(Observation::Untracked);
        }
        let existing = self.handles.get(&key).cloned();
        match (direction, existing) {
            (Direction::Inbound, None) => Ok(Observation::Untracked),
            (Direction::Inbound, Some(h)) => {
                let result = udp::inbound(&mut self.table, &h, bytes, now);
                self.handles.remove(&key);
                if let Err(e) = result {
                    self.invalidate();
                    return Err(Error::Packet(e));
                }
                Ok(Observation::Retired)
            }
            (Direction::Outbound, None) => {
                let h = match udp::open(&mut self.table, bytes, now) {
                    Ok(h) => h,
                    Err(e) => {
                        self.invalidate();
                        return Err(Error::Packet(e));
                    }
                };
                let evidence = match udp::evidence(&mut self.table, &h, now) {
                    Ok(e) => e,
                    Err(e) => {
                        self.invalidate();
                        return Err(Error::Packet(e));
                    }
                };
                self.handles.insert(key, h.clone());
                Ok(Observation::Tracked {
                    handle: h,
                    evidence,
                })
            }
            (Direction::Outbound, Some(h)) => {
                if let Err(e) = udp::insert(&mut self.table, &h, bytes, now) {
                    // Только ошибки содержимого Initial гарантированно отзывают
                    // один поток. Остальные ошибки — нарушение инварианта сессии.
                    match e {
                        udp::Error::Connection(
                            ConnectionError::Initial(_)
                            | ConnectionError::Crypto(_)
                            | ConnectionError::Coalesced
                            | ConnectionError::EmptyConnectionId
                            | ConnectionError::ConnectionChanged
                            | ConnectionError::DuplicateNumber
                            | ConnectionError::TooManyPackets,
                        ) => {
                            self.handles.remove(&key);
                        }
                        _ => self.invalidate(),
                    }
                    return Err(Error::Packet(e));
                }
                let evidence = match udp::evidence(&mut self.table, &h, now) {
                    Ok(e) => e,
                    Err(e) => {
                        self.invalidate();
                        return Err(Error::Packet(e));
                    }
                };
                Ok(Observation::Tracked {
                    handle: h,
                    evidence,
                })
            }
        }
    }
    /// Проверяет снимок и именно тот же token заново. Старый handle после
    /// закрытия, истечения или переиспользования пятёрки даёт Unknown.
    pub fn candidate(
        &mut self,
        plan: &SessionPlan,
        handle: &Handle,
        now: u64,
    ) -> Result<Match, Error> {
        self.advance(now)?;
        if self.handles.get(handle.key()) != Some(handle) {
            return Ok(Match::Unknown);
        }
        match udp::candidate(plan, &mut self.table, handle, now) {
            Ok(result) => Ok(result),
            Err(e) => {
                self.invalidate();
                Err(Error::Packet(e))
            }
        }
    }
    /// Завершить конкретное офлайн-наблюдение, проверив точный экземпляр.
    /// Не доказывает, что сетевое соединение закрыто. Повторное использование
    /// пятёрки должен ограничить вышестоящий владелец.
    pub(super) fn retire_handle(&mut self, handle: &Handle, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        if self.handles.get(handle.key()) != Some(handle) {
            return Err(Error::Table(ConnectionError::NotFound));
        }
        self.table
            .close(handle.key(), handle.token(), now)
            .map_err(Error::Table)?;
        self.handles.remove(handle.key());
        Ok(())
    }
    /// Вызывается при известной потере, ненадёжном источнике или ошибке порядка.
    /// Для нового наблюдения необходим новый Router; reset не предусмотрен.
    pub fn invalidate(&mut self) {
        self.handles.clear();
        self.table.invalidate();
    }
}
