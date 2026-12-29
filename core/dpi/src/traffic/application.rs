//! Ограниченное распознавание HTTP Host и TLS ClientHello SNI без сборки потока.
//! Плюс классификация типа payload (L7) для фильтров стратегий — семантика
//! фильтра `payload=`: `all`, `known`, отрицание `~`, список через запятую.
use crate::domain::normalize_domain;

use super::udp_desync::is_quic_initial;
use super::voice::{inspect_udp, UdpEvidence};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evidence {
    HttpHost(String),
    TlsServerName(String),
    /// Наружное имя ECH не подтверждает внутреннее имя назначения.
    EncryptedClientHello,
    Unknown,
}

/// Тип L7-payload пакета для фильтров стратегий (`payload=`).
///
/// Имена вариантов в `as_str()` совпадают с эталонными именами типов:
/// `tls_client_hello`, `http_req`, `quic_initial`, `discord_ip_discovery`,
/// `stun`, `wireguard`, `unknown`, `empty`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L7Payload {
    TlsClientHello,
    HttpReq,
    QuicInitial,
    DiscordIpDiscovery,
    Stun,
    /// Любое распознанное сообщение WireGuard (zapret2, `filter-l7=wireguard`).
    WireGuard,
    /// Сообщение BitTorrent DHT (zapret2, `filter-l7=dht` / `payload=dht`).
    Dht,
    Unknown,
    Empty,
}

impl L7Payload {
    /// Имя типа (для фильтров `payload=`).
    pub fn as_str(self) -> &'static str {
        match self {
            L7Payload::TlsClientHello => "tls_client_hello",
            L7Payload::HttpReq => "http_req",
            L7Payload::QuicInitial => "quic_initial",
            L7Payload::DiscordIpDiscovery => "discord_ip_discovery",
            L7Payload::Stun => "stun",
            L7Payload::WireGuard => "wireguard",
            L7Payload::Dht => "dht",
            L7Payload::Unknown => "unknown",
            L7Payload::Empty => "empty",
        }
    }
}

/// Классифицирует TCP payload по синтаксису (без сборки потока).
///
/// Отличие от [`inspect_tcp`]: здесь важен ТИП пакета, а не имя хоста —
/// ClientHello без SNI остаётся `tls_client_hello`, даже если доказательства
/// имени нет. Серверный ServerHello не классифицируется как ClientHello.
pub fn classify_tcp_payload(payload: &[u8]) -> L7Payload {
    if payload.is_empty() {
        return L7Payload::Empty;
    }
    // TLS record: content type 22 (handshake), версия 3.x, длина записи >= 4
    // (вмещает заголовок handshake), тип handshake 1 (client_hello).
    // Запись может быть неполной (фрагмент ClientHello) — это всё ещё
    // начало ClientHello.
    if payload.len() >= 6
        && payload[0] == 22
        && payload[1] == 3
        && payload[2] <= 4
        && u16::from_be_bytes([payload[3], payload[4]]) >= 4
        && payload[5] == 1
    {
        return L7Payload::TlsClientHello;
    }
    if looks_like_http_req(payload) {
        return L7Payload::HttpReq;
    }
    L7Payload::Unknown
}

/// HTTP-запрос: известный метод + версия HTTP/1.x в первой строке.
///
/// Не требует заголовка Host: тип payload не доказывает имя хоста —
/// это делает [`inspect_tcp`].
fn looks_like_http_req(payload: &[u8]) -> bool {
    const METHODS: [&[u8]; 9] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"TRACE ",
        b"CONNECT ",
    ];
    if !METHODS.iter().any(|m| payload.starts_with(m)) {
        return false;
    }
    // " HTTP/1." — 8 байт; ограничиваем поиск, чтобы не сканировать мусор.
    payload.windows(8).take(8192).any(|w| w == b" HTTP/1.")
}

/// Классифицирует UDP payload: QUIC Initial, Discord IP Discovery, STUN.
pub fn classify_udp_payload(payload: &[u8]) -> L7Payload {
    if payload.is_empty() {
        return L7Payload::Empty;
    }
    // QUIC long header не пересекается со STUN (у STUN старший байт < 0x40).
    if is_quic_initial(payload) {
        return L7Payload::QuicInitial;
    }
    if super::wireguard::is_wireguard_message(payload) {
        return L7Payload::WireGuard;
    }
    if super::udp_desync::is_dht(payload) {
        return L7Payload::Dht;
    }
    match inspect_udp(payload) {
        UdpEvidence::DiscordIpDiscovery(_) => L7Payload::DiscordIpDiscovery,
        UdpEvidence::Stun => L7Payload::Stun,
        UdpEvidence::Unknown => L7Payload::Unknown,
    }
}

/// Проверка фильтра `payload=` по эталонному `payload_match_filter`:
/// список типов через запятую, префикс `~` или `!` отрицает весь список,
/// `all` — любой payload, `known` — любой кроме `unknown` и `empty`.
pub fn payload_matches(filter: &str, current: L7Payload) -> bool {
    let filter = filter.trim();
    let (negated, list) = if let Some(rest) = filter.strip_prefix('~') {
        (true, rest)
    } else if let Some(rest) = filter.strip_prefix('!') {
        (true, rest)
    } else {
        (false, filter)
    };
    let hit = list.split(',').any(|item| match item.trim() {
        "all" => true,
        "known" => !matches!(current, L7Payload::Unknown | L7Payload::Empty),
        name => name == current.as_str(),
    });
    hit != negated
}

/// Фильтр разрешает действие?
///
/// - Нет фильтра — действие выполняется всегда (поведение до блока 0).
/// - Есть фильтр, но тип payload неизвестен (`current = None`) — фильтр
///   не применяется: старые вызовы без классификации не меняют поведение.
///   Живой движок всегда передаёт классифицированный тип.
pub fn payload_allowed(filter: Option<&str>, current: Option<L7Payload>) -> bool {
    match (filter, current) {
        (None, _) => true,
        (Some(_), None) => true,
        (Some(f), Some(cur)) => payload_matches(f, cur),
    }
}

/// Валидация фильтра `payload=` при разборе стратегии: ранняя ошибка
/// вместо молчаливо несовпадающего типа.
pub fn validate_payload_filter(filter: &str) -> Result<(), String> {
    const KNOWN: [&str; 11] = [
        "all",
        "known",
        "empty",
        "unknown",
        "tls_client_hello",
        "http_req",
        "quic_initial",
        "discord_ip_discovery",
        "stun",
        "wireguard",
        "dht",
    ];
    let trimmed = filter.trim();
    let body = trimmed
        .strip_prefix('~')
        .or_else(|| trimmed.strip_prefix('!'))
        .unwrap_or(trimmed);
    let items: Vec<&str> = body.split(',').map(str::trim).collect();
    if items.is_empty() || items.iter().any(|item| item.is_empty()) {
        return Err("Фильтр payload пуст".into());
    }
    for item in items {
        if !KNOWN.contains(&item) {
            return Err(format!("Неизвестный тип payload в фильтре: {item}"));
        }
    }
    Ok(())
}

fn word(bytes: &[u8]) -> usize {
    u16::from_be_bytes([bytes[0], bytes[1]]) as usize
}
fn take<'a>(input: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if input.len() < n {
        return None;
    }
    let (first, rest) = input.split_at(n);
    *input = rest;
    Some(first)
}
fn u8_len(input: &mut &[u8]) -> Option<usize> {
    Some(take(input, 1)?[0] as usize)
}
fn u16_len(input: &mut &[u8]) -> Option<usize> {
    Some(word(take(input, 2)?))
}

/// `at_stream_start` должно быть подтверждено отслеживанием последовательности TCP.
/// Произвольный кусок потока сам по себе не является доказательством Host или SNI.
pub fn inspect_tcp(payload: &[u8], at_stream_start: bool) -> Evidence {
    if !at_stream_start {
        return Evidence::Unknown;
    }
    if payload.first() == Some(&22) {
        return parse_tls(payload).unwrap_or(Evidence::Unknown);
    }
    parse_http(payload).unwrap_or(Evidence::Unknown)
}

fn parse_http(bytes: &[u8]) -> Option<Evidence> {
    // Максимум размера заголовков, чтобы не тратить память на большие произвольные payload.
    let end = bytes
        .windows(4)
        .take(16_384)
        .position(|w| w == b"\r\n\r\n")?
        + 4;
    let headers = std::str::from_utf8(&bytes[..end]).ok()?;
    if !headers.is_ascii() {
        return None;
    }
    let mut lines = headers.split("\r\n");
    let request = lines.next()?;
    let parts: Vec<_> = request.split(' ').collect();
    if parts.len() != 3
        || parts[0].is_empty()
        || !parts[0].bytes().all(|c| c.is_ascii_uppercase())
        || !(parts[1].starts_with('/') || (parts[0] == "OPTIONS" && parts[1] == "*"))
        || !matches!(parts[2], "HTTP/1.1" | "HTTP/1.0")
    {
        return None;
    }
    let mut host = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        // Не поддерживаем продолжение заголовков и неоднозначный синтаксис.
        if line.starts_with([' ', '\t']) {
            return None;
        }
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("host") {
            if host.is_some() {
                return None;
            }
            let value = value.trim();
            let hostname = if let Some((name, port)) = value.rsplit_once(':') {
                if port.is_empty()
                    || !port.bytes().all(|c| c.is_ascii_digit())
                    || port.parse::<u16>().is_err()
                {
                    return None;
                }
                name
            } else {
                value
            };
            host = Some(normalize_domain(hostname).ok()?);
        }
    }
    host.map(Evidence::HttpHost)
}

fn parse_tls(bytes: &[u8]) -> Option<Evidence> {
    if bytes.len() < 5 || bytes[0] != 22 || bytes[1] != 3 {
        return None;
    }
    let rec_len = word(&bytes[3..5]);
    // Запись ClientHello больше одного сегмента (постквантовые key_share ~1.6 КБ):
    // разбираем доступный префикс, SNI почти наверняка в первой части.
    let split = bytes.len() < 5 + rec_len;
    let record_end = 5 + rec_len.min(bytes.len() - 5);
    let mut record = &bytes[5..record_end];
    let head = take(&mut record, 4)?;
    if head[0] != 1 {
        return None;
    }
    let handshake_len = ((head[1] as usize) << 16) | ((head[2] as usize) << 8) | head[3] as usize;
    let hello_len = handshake_len.min(record.len());
    let mut hello = take(&mut record, hello_len)?;
    take(&mut hello, 2 + 32)?;
    let n = u8_len(&mut hello)?;
    take(&mut hello, n)?;
    let n = u16_len(&mut hello)?;
    if n == 0 || n % 2 != 0 {
        return None;
    }
    take(&mut hello, n)?;
    let n = u8_len(&mut hello)?;
    if n == 0 {
        return None;
    }
    take(&mut hello, n)?;
    let n = u16_len(&mut hello)?;
    // Список расширений может быть обрезан сегментацией — берём доступную часть.
    let available = n.min(hello.len());
    let mut extensions = take(&mut hello, available)?;
    if !split && !hello.is_empty() {
        return None;
    }
    let mut host = None;
    let mut ech = false;
    let mut saw_sni = false;
    while extensions.len() >= 4 {
        let ty = u16_len(&mut extensions)?;
        let n = u16_len(&mut extensions)?;
        // Расширение целиком не поместилось в сегмент — дальше не разобрать;
        // то, что уже просмотрено (ech/sni), учитываем.
        let Some(mut data) = take(&mut extensions, n) else {
            break;
        };
        if ty == 0xfe0d {
            ech = true;
        }
        if ty == 0 {
            if saw_sni {
                return None;
            }
            saw_sni = true;
            let Some(n) = u16_len(&mut data) else {
                break;
            };
            let available = n.min(data.len());
            let Some(mut names) = take(&mut data, available) else {
                break;
            };
            if !split && (!data.is_empty() || names.is_empty()) {
                return None;
            }
            while names.len() >= 3 {
                let kind = take(&mut names, 1)?[0];
                let n = u16_len(&mut names)?;
                let Some(name) = take(&mut names, n) else {
                    break;
                };
                if kind == 0 {
                    if host.is_some() {
                        return None;
                    }
                    host = Some(normalize_domain(std::str::from_utf8(name).ok()?).ok()?);
                }
            }
        }
    }
    if ech {
        Some(Evidence::EncryptedClientHello)
    } else {
        host.map(Evidence::TlsServerName)
    }
}
