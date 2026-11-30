//! Офлайн-кандидат UDP-секции Uz1. Только синтетические данные: сеть и драйвер
//! не открываются; результат НЕ является разрешением на отправку или на DPI.
//! Порт и похожесть payload на QUIC не устанавливают выбранный домен/процесс.
use super::packet::{parse_ip, PacketError, Protocol as PacketProtocol};
use super::udp_desync::build_fake_udp;
use crate::uz1_plan::{Asset, Protocol, Uz1Plan};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Fake(Vec<u8>),
    Original(Vec<u8>),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub section_index: usize,
    pub asset: Asset,
    /// Тестовая модель: fake-сегменты с валидными суммами, затем оригинал.
    /// По одному selftest e1 не следует побайтная идентичность Uz1.
    pub parts: Vec<Part>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Section,
    AssetChoice,
    AssetMissing,
    InvalidPayload,
    Unsupported,
    Packet(PacketError),
    InvalidLength,
    Ipv4Checksum,
    UdpChecksum,
}

fn sum_words(bytes: &[u8]) -> u64 {
    bytes
        .chunks(2)
        .map(|p| ((p[0] as u64) << 8) | u64::from(*p.get(1).unwrap_or(&0)))
        .sum()
}
fn valid_sum(mut sum: u64) -> bool {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

/// Строгая проверка синтетического пакета без IP options, IPv6 extensions,
/// фрагментации, offload и checksum=0. IPv4 UDP checksum=0 бывает разрешена
/// протоколом, но этот тест намеренно её не принимает как проверенные байты.
pub(super) fn checked_udp(raw: &[u8]) -> Result<usize, Error> {
    let parsed = parse_ip(raw).map_err(Error::Packet)?;
    if parsed.protocol != PacketProtocol::Udp
        || parsed.source_port == 0
        || parsed.destination_port == 0
        || parsed.payload.is_empty()
    {
        return Err(Error::Unsupported);
    }
    let ipv6 = raw[0] >> 4 == 6;
    let ip_len = if ipv6 { 40 } else { 20 };
    if !ipv6 && (raw[0] != 0x45 || raw[6] & 0x80 != 0) {
        return Err(Error::Unsupported);
    }
    let total = if ipv6 {
        40 + u16::from_be_bytes([raw[4], raw[5]]) as usize
    } else {
        u16::from_be_bytes([raw[2], raw[3]]) as usize
    };
    let udp_len = u16::from_be_bytes([raw[ip_len + 4], raw[ip_len + 5]]) as usize;
    if total != raw.len() || udp_len != raw.len() - ip_len {
        return Err(Error::InvalidLength);
    }
    if !ipv6 && !valid_sum(sum_words(&raw[..20])) {
        return Err(Error::Ipv4Checksum);
    }
    if raw[ip_len + 6..ip_len + 8] == [0, 0] {
        return Err(Error::UdpChecksum);
    }
    let pseudo = if ipv6 {
        sum_words(&raw[8..40])
    } else {
        sum_words(&raw[12..20])
    };
    if !valid_sum(pseudo + udp_len as u64 + 17 + sum_words(&raw[ip_len..])) {
        return Err(Error::UdpChecksum);
    }
    Ok(ip_len)
}

/// Явный выбор секции и шаблона. Байтам шаблона доверяет вызывающий тест;
/// соответствие файла имени, расшифровка Initial, SNI и выбранная цель здесь
/// не проверяются. Результат не следует подключать к активному движку.
pub fn udp_candidate<'a>(
    plan: &Uz1Plan,
    section_index: usize,
    raw: &[u8],
    asset: Asset,
    assets: impl Fn(Asset) -> Option<&'a [u8]>,
) -> Result<Candidate, Error> {
    let section = plan.sections.get(section_index).ok_or(Error::Section)?;
    if section.protocol != Protocol::Udp
        || !section.selected_hostlist
        || !section.fake
        || section.multisplit
        || section.repeats == 0
        || section.repeats > 32
    {
        return Err(Error::Section);
    }
    if !section.fake_quic.contains(&asset) {
        return Err(Error::AssetChoice);
    }
    let ip_len = checked_udp(raw)?;
    let parsed = parse_ip(raw).map_err(Error::Packet)?;
    if !section.ports.contains(&parsed.destination_port) {
        return Err(Error::Section);
    }
    let payload = assets(asset).ok_or(Error::AssetMissing)?;
    let Some(udp_len) = payload.len().checked_add(8) else {
        return Err(Error::InvalidPayload);
    };
    let Some(total) = ip_len.checked_add(udp_len) else {
        return Err(Error::InvalidPayload);
    };
    if payload.is_empty()
        || udp_len > u16::MAX as usize
        || (ip_len == 20 && total > u16::MAX as usize)
    {
        return Err(Error::InvalidPayload);
    }
    // Вызов безопасен только после проверок длин, иначе старый helper
    // усекал бы размер до u16. Fooling намеренно не добавляем: отсутствует
    // в UDP-секции оригинального профиля, а live-поведение ещё не проверено.
    let fake = build_fake_udp(raw, &[], payload).map_err(|_| Error::Unsupported)?;
    checked_udp(&fake)?;
    let mut parts = Vec::with_capacity(section.repeats as usize + 1);
    parts.extend((0..section.repeats).map(|_| Part::Fake(fake.clone())));
    parts.push(Part::Original(raw.to_vec()));
    Ok(Candidate {
        section_index,
        asset,
        parts,
    })
}
