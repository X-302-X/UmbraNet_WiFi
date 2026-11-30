//! Явная офлайн-модель IP/UDP + QUIC Initial; НЕ подключена к захвату.
//! Только полные синтетические пакеты без offload. Направление, отсутствие
//! потерь и начало наблюдения задаёт вызывающий, этот модуль их не доказывает.
//! Не устанавливает отправителя, процесс, доставку или право менять трафик.
use std::net::SocketAddr;

use super::{
    application::Evidence,
    classifier::Match,
    packet::parse_ip,
    quic_connections::{Connections, Error as ConnectionError, Token},
    synthetic_uz1_udp::{checked_udp, Error as UdpError},
};
use crate::{
    flow::tracker::{FlowKey, Transport},
    session_plan::SessionPlan,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handle {
    key: FlowKey,
    token: Token,
}

impl Handle {
    pub(super) fn key(&self) -> &FlowKey {
        &self.key
    }
    pub(super) fn token(&self) -> Token {
        self.token
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Packet(UdpError),
    InvalidAddress,
    FlowMismatch,
    Connection(ConnectionError),
}

pub(super) fn decode(bytes: &[u8], outbound: bool) -> Result<(FlowKey, &[u8]), Error> {
    checked_udp(bytes).map_err(Error::Packet)?;
    // checked_udp уже проверил тот же буфер и протокол.
    let p = parse_ip(bytes).map_err(|e| Error::Packet(UdpError::Packet(e)))?;
    // FlowKey нормализует IPv4-mapped IPv6 к IPv4; не объединяем разные
    // семейства пакетов в одну запись на уровне офлайн-модели.
    if [p.source, p.destination]
        .iter()
        .any(|ip| matches!(ip, std::net::IpAddr::V6(v) if v.to_ipv4_mapped().is_some()))
    {
        return Err(Error::InvalidAddress);
    }
    let src = SocketAddr::new(p.source, p.source_port);
    let dst = SocketAddr::new(p.destination, p.destination_port);
    let (local, remote) = if outbound { (src, dst) } else { (dst, src) };
    let key = FlowKey::new(local, remote, Transport::Udp).ok_or(Error::InvalidAddress)?;
    Ok((key, p.payload))
}

fn checked<'a>(
    table: &mut Connections,
    handle: &Handle,
    bytes: &'a [u8],
    outbound: bool,
) -> Result<&'a [u8], Error> {
    match decode(bytes, outbound) {
        Ok((key, payload)) if key == handle.key => Ok(payload),
        Ok(_) => {
            table.invalidate();
            Err(Error::FlowMismatch)
        }
        Err(e) => {
            table.invalidate();
            Err(e)
        }
    }
}

/// Явное начало наблюдения с исходящего Initial. Ошибка исключает всю сессию:
/// по неподходящему пакету нельзя надёжно восстановить историю источника.
pub fn open(table: &mut Connections, bytes: &[u8], now: u64) -> Result<Handle, Error> {
    let (key, payload) = match decode(bytes, true) {
        Ok(v) => v,
        Err(e) => {
            table.invalidate();
            return Err(e);
        }
    };
    match table.open(key.clone(), payload, now) {
        Ok(token) => Ok(Handle { key, token }),
        Err(e) => {
            table.invalidate();
            Err(Error::Connection(e))
        }
    }
}

/// Только следующий исходящий клиентский Initial указанного потока.
/// Противоречие Initial отзывается таблицей; неверная пятёрка отзывает сессию.
pub fn insert(
    table: &mut Connections,
    handle: &Handle,
    bytes: &[u8],
    now: u64,
) -> Result<(), Error> {
    let payload = checked(table, handle, bytes, true)?;
    table
        .insert(&handle.key, handle.token, payload, now)
        .map_err(Error::Connection)
}

/// Ответ сервера здесь не разбирается: он заканчивает офлайн-наблюдение.
/// Это не обработка Retry или настоящего QUIC handshake.
pub fn inbound(
    table: &mut Connections,
    handle: &Handle,
    bytes: &[u8],
    now: u64,
) -> Result<(), Error> {
    checked(table, handle, bytes, false)?;
    table
        .close(&handle.key, handle.token, now)
        .map_err(Error::Connection)
}

/// Только предварительный результат, никакого разрешения на живой DPI.
pub fn evidence(table: &mut Connections, handle: &Handle, now: u64) -> Result<Evidence, Error> {
    table
        .evidence(&handle.key, handle.token, now)
        .map_err(Error::Connection)
}

/// Проверяет действующий token и неизменяемый снимок целей при каждом вызове.
pub fn candidate(
    plan: &SessionPlan,
    table: &mut Connections,
    handle: &Handle,
    now: u64,
) -> Result<Match, Error> {
    plan.offline_quic_candidate(table, &handle.key, handle.token, now)
        .map_err(Error::Connection)
}
