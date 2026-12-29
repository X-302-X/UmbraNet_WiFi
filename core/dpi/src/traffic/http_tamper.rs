//! HTTP tamper-моды zapret2 (`http_domcase`, `http_hostcase`,
//! `http_methodeol`, `http_unixeol`): правят исходящий HTTP-запрос так,
//! чтобы DPI не распознал его как валидный HTTP, а обычный сервер —
//! принял. Все моды сохраняют длину payload: меняется только содержимое
//! (регистр, перенос CRLF в начало, замена CRLF на LF с добивкой UA
//! пробелами). Семантика сверена с `zapret-antidpi.lua` zapret2.

use super::application::{classify_tcp_payload, L7Payload};
use super::desync::{find_host_range, write_checksums};
use super::packet::{parse_ip, Protocol};

/// Строка HTTP-запроса с её диапазоном в payload.
/// `content_end` — индекс байта CR/LF, завершающего строку (или конец
/// payload); `next_start` — начало следующей строки.
struct HttpLine {
    content_start: usize,
    content_end: usize,
    next_start: usize,
}

fn lines(payload: &[u8]) -> Vec<HttpLine> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < payload.len() {
        let mut end = pos;
        while end < payload.len() && payload[end] != b'\r' && payload[end] != b'\n' {
            end += 1;
        }
        let mut next = end;
        if next < payload.len() && payload[next] == b'\r' {
            next += 1;
        }
        if next < payload.len() && payload[next] == b'\n' {
            next += 1;
        }
        out.push(HttpLine {
            content_start: pos,
            content_end: end,
            next_start: next,
        });
        if next <= pos {
            break;
        }
        pos = next;
    }
    out
}

fn is_http(payload: &[u8]) -> bool {
    classify_tcp_payload(payload) == L7Payload::HttpReq
}

/// Ищет заголовок по имени (без учёта регистра) среди строк после
/// строки запроса; возвращает диапазон имени и строки.
fn find_header<'a>(
    all_lines: &'a [HttpLine],
    payload: &[u8],
    wanted: &[u8],
) -> Option<(usize, usize, &'a HttpLine)> {
    for line in all_lines.iter().skip(1) {
        if line.content_start >= line.content_end {
            break; // пустая строка — конец заголовков
        }
        let text = &payload[line.content_start..line.content_end];
        let Some(colon) = text.iter().position(|&b| b == b':') else {
            continue;
        };
        if text[..colon].eq_ignore_ascii_case(wanted) {
            return Some((line.content_start, line.content_start + colon, line));
        }
    }
    None
}

/// Начало значения заголовка: после `:` и пробелов/табов.
fn value_start(payload: &[u8], line: &HttpLine) -> usize {
    let mut i = line.content_start;
    while i < line.content_end && payload[i] != b':' {
        i += 1;
    }
    if i < line.content_end {
        i += 1;
    }
    while i < line.content_end && (payload[i] == b' ' || payload[i] == b'\t') {
        i += 1;
    }
    i
}

/// `http_domcase`: чередование регистра в имени хоста — нечётные
/// символы в верхний регистр, чётные в нижний (Lua: i%2==1 → upper).
pub fn http_domcase(payload: &[u8]) -> Option<Vec<u8>> {
    if !is_http(payload) {
        return None;
    }
    let (start, end) = find_host_range(payload)?;
    let mut out = payload.to_vec();
    for (i, byte) in out[start..end].iter_mut().enumerate() {
        if i % 2 == 0 {
            byte.make_ascii_uppercase();
        } else {
            byte.make_ascii_lowercase();
        }
    }
    Some(out)
}

/// `http_hostcase`: подменить написание имени заголовка Host
/// (`Host:` → `spell`, по умолчанию `host`). Имя и `spell` обязаны
/// быть по 4 символа — длина payload не меняется.
pub fn http_hostcase(payload: &[u8], spell: &[u8]) -> Option<Vec<u8>> {
    if !is_http(payload) || spell.len() != 4 {
        return None;
    }
    let all = lines(payload);
    let (start, end, _line) = find_header(&all, payload, b"host")?;
    if end - start != spell.len() {
        return None;
    }
    let mut out = payload.to_vec();
    out[start..end].copy_from_slice(spell);
    Some(out)
}

/// `http_methodeol`: перенести CRLF в самое начало запроса и отрезать
/// два последних байта строки User-Agent — длина сохраняется, DPI
/// видит пустую первую строку и не находит метод, а сервер пропускает
/// пустые строки перед запросом. В эталоне это последний HTTP-мод.
pub fn http_methodeol(payload: &[u8]) -> Option<Vec<u8>> {
    if !is_http(payload) {
        return None;
    }
    let all = lines(payload);
    let (_name_start, _name_end, line) = find_header(&all, payload, b"user-agent")?;
    let value_len = line.content_end - value_start(payload, line);
    // Lua: (pos_end - pos_value_start) < 2 → пропуск; это len < 3.
    if value_len < 3 {
        return None;
    }
    let cut = line.content_end - 2;
    let mut out = Vec::with_capacity(payload.len());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&payload[..cut]);
    out.extend_from_slice(&payload[line.content_end..]);
    if out.len() != payload.len() {
        return None;
    }
    Some(out)
}

/// `http_unixeol`: все CRLF в блоке заголовков → LF, освобождённые
/// байты добиваются пробелами в конец значения User-Agent. Длина
/// сохраняется; сервер принимает LF-окончания, DPI ждёт CRLF.
pub fn http_unixeol(payload: &[u8]) -> Option<Vec<u8>> {
    if !is_http(payload) {
        return None;
    }
    let all = lines(payload);
    // Блок заголовков: строка запроса + заголовки + пустая строка.
    let mut header_lines = 0usize;
    for line in &all {
        header_lines += 1;
        if line.content_start >= line.content_end {
            break;
        }
    }
    if header_lines == 0 || header_lines > all.len() {
        return None;
    }
    let body_start = all[header_lines - 1].next_start;
    let mut removed = 0usize;
    let mut out = Vec::with_capacity(payload.len());
    for line in &all[..header_lines] {
        out.extend_from_slice(&payload[line.content_start..line.content_end]);
        // Был ли CRLF (2 байта) вместо LF (1 байт)?
        if line.next_start - line.content_end == 2 {
            removed += 1;
        }
        out.push(b'\n');
    }
    out.extend_from_slice(&payload[body_start..]);
    if removed == 0 {
        // Уже LF-only: менять нечего (но запрос валиден).
        return Some(out);
    }
    // Добивка в конец User-Agent в уже преобразованном тексте.
    let new_lines = lines(&out);
    let (_s, _e, line) = find_header(&new_lines, &out, b"user-agent")?;
    let at = line.content_end;
    let tail: Vec<u8> = out.split_off(at);
    out.extend(std::iter::repeat(b' ').take(removed));
    out.extend_from_slice(&tail);
    if out.len() != payload.len() {
        return None;
    }
    Some(out)
}

/// Применяет HTTP-мод к payload и возвращает пакет целиком с
/// пересчитанной контрольной суммой. `None` — мод не применился
/// (не HTTP, заголовка нет), пакет остаётся как был.
pub fn tamper_http_packet<F>(raw: &[u8], f: F) -> Option<Vec<u8>>
where
    F: FnOnce(&[u8]) -> Option<Vec<u8>>,
{
    let packet = parse_ip(raw).ok()?;
    if packet.protocol != Protocol::Tcp || packet.payload.is_empty() {
        return None;
    }
    let altered = f(packet.payload)?;
    if altered.len() != packet.payload.len() {
        return None;
    }
    let ipv6 = raw[0] >> 4 == 6;
    let ip_len = if ipv6 {
        40
    } else {
        ((raw[0] & 0x0f) as usize) * 4
    };
    let tcp_hdr_len = (raw[ip_len + 12] >> 4) as usize * 4;
    let offset = ip_len + tcp_hdr_len;
    if offset + altered.len() > raw.len() {
        return None;
    }
    let mut out = raw.to_vec();
    out[offset..offset + altered.len()].copy_from_slice(&altered);
    write_checksums(&mut out, ipv6, ip_len);
    Some(out)
}
