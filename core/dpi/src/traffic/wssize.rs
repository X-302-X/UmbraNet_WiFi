//! Медленный режим (wssize): занижение TCP receive window и множителя
//! window scale исходящих пакетов до получения первого входящего пакета
//! с данными. Аналог `wssize` + компенсации из zapret2.
//!
//! Зачем: сервер вынужден дробить ответные сегменты, пока DPI проверяет
//! содержимое ответа. Механизм медленный по природе — применяется только
//! к потокам, адрес сервера которых уже связан с доменом из hostlist
//! (см. движок); «холодные» SYN не изменяются.
//!
//! Занижение заканчивается при первом входящем пакете с данными. После
//! первого исходящего пакета с данными (как правило ClientHello) каждый
//! исходящий сегмент дополнительно умножается на `2^(scale-1)`, пока окно
//! не достигнет 65535, — скорость восстанавливается сразу после того, как
//! критическая для DPI фаза ответа пройдена.

use crate::traffic::desync::write_checksums;

/// Состояние потока, отслеживаемое движком.
#[derive(Debug, Clone, Copy, Default)]
pub struct WsFlow {
    /// Window scale из SYN (оригинальный), если опция была и поток не подписан.
    pub syn_scale: Option<u8>,
    /// Прошёл первый исходящий пакет с данными: компенсация разрешена.
    pub past_data: bool,
    /// Прошёл первый входящий пакет с данными: занижение снято.
    pub cutoff: bool,
}

fn ip_header_len(raw: &[u8]) -> Option<usize> {
    match raw[0] >> 4 {
        4 if raw.len() >= 20 => Some(((raw[0] & 0x0f) as usize) * 4),
        6 if raw.len() >= 40 => Some(40),
        _ => None,
    }
}

fn is_tcp(raw: &[u8], ip_len: usize) -> bool {
    let proto = if ip_len == 40 { raw[6] } else { raw[9] };
    proto == 6
}

fn tcp_header_len(raw: &[u8], ip_len: usize) -> Option<usize> {
    if raw.len() < ip_len + 13 {
        return None;
    }
    let len = ((raw[ip_len + 12] >> 4) as usize) * 4;
    if len < 20 || raw.len() < ip_len + len {
        return None;
    }
    Some(len)
}

fn window_offset(ip_len: usize) -> usize {
    ip_len + 14
}

fn flags(raw: &[u8], ip_len: usize) -> u8 {
    raw[ip_len + 13]
}

fn recalc(raw: &mut [u8], ip_len: usize) {
    let ipv6 = raw[0] >> 4 == 6;
    write_checksums(raw, ipv6, ip_len);
}

/// Проходит по TCP options; возвращает позицию байта scale и признак MD5/AO.
/// При битой структуре options возвращает `None`-поля — пакет тогда не трогаем.
fn walk_options(raw: &[u8], ip_len: usize, hdr_len: usize) -> (Option<usize>, Option<u8>, bool) {
    let mut pos = ip_len + 20;
    let end = ip_len + hdr_len;
    let mut scale: Option<(usize, u8)> = None;
    let mut signed = false;
    while pos < end {
        let kind = raw[pos];
        match kind {
            0 => break,
            1 => {
                pos += 1;
                continue;
            }
            _ => {}
        }
        if pos + 2 > end {
            return (None, None, true);
        }
        let len = raw[pos + 1] as usize;
        if len < 2 || pos + len > end {
            return (None, None, true);
        }
        match kind {
            3 if len == 3 && scale.is_none() => scale = Some((pos + 2, raw[pos + 2])),
            // TCP MD5 (19) и Authentication Option (29): поток подписан.
            19 | 29 => signed = true,
            _ => {}
        }
        pos += len;
    }
    match scale {
        Some((off, value)) => (Some(off), Some(value), signed),
        None => (None, None, signed),
    }
}

/// Изменённый SYN и параметры для учёт потока.
pub struct SynClamp {
    pub packet: Vec<u8>,
    /// Оригинальный scale из SYN; `None`, если опции не было или поток подписан.
    pub syn_scale: Option<u8>,
}

/// Занижает окно и множитель scale в исходящем чистом SYN.
/// Увеличение scale блокируется, как в zapret2.
pub fn clamp_syn(raw: &[u8], wsize: u16, scale: u8) -> Option<SynClamp> {
    let ip_len = ip_header_len(raw)?;
    if !is_tcp(raw, ip_len) {
        return None;
    }
    let hdr_len = tcp_header_len(raw, ip_len)?;
    if flags(raw, ip_len) & 0x3f != 0x02 {
        return None;
    }
    let (scale_pos, orig_scale, signed) = walk_options(raw, ip_len, hdr_len);
    let win_off = window_offset(ip_len);
    let cur_win = u16::from_be_bytes([raw[win_off], raw[win_off + 1]]);
    let new_win = cur_win.min(wsize);
    let mut out = raw.to_vec();
    let mut changed = false;
    if new_win != cur_win {
        out[win_off..win_off + 2].copy_from_slice(&new_win.to_be_bytes());
        changed = true;
    }
    if let (Some(off), Some(value)) = (scale_pos, orig_scale) {
        if value > scale {
            out[off] = scale;
            changed = true;
        }
    }
    if changed {
        recalc(&mut out, ip_len);
    }
    Some(SynClamp {
        packet: out,
        // Подписанный поток компенсацию не получает.
        syn_scale: if signed { None } else { orig_scale },
    })
}

/// Занижает окно в любом исходящем TCP-пакете: `min(окно, wsize)`.
pub fn clamp_window(raw: &[u8], wsize: u16) -> Option<Vec<u8>> {
    let ip_len = ip_header_len(raw)?;
    if !is_tcp(raw, ip_len) {
        return None;
    }
    tcp_header_len(raw, ip_len)?;
    let win_off = window_offset(ip_len);
    let cur = u16::from_be_bytes([raw[win_off], raw[win_off + 1]]);
    let new = cur.min(wsize);
    if new == cur {
        return None;
    }
    let mut out = raw.to_vec();
    out[win_off..win_off + 2].copy_from_slice(&new.to_be_bytes());
    recalc(&mut out, ip_len);
    Some(out)
}

/// Компенсация после снятия занижения: окно умножается на `mult`
/// (кроме 0 и 65535) с потолком 65535. Применяется к пакетам
/// с установленным ACK и без SYN/RST, как в zapret2.
pub fn compensate_window(raw: &[u8], mult: u32) -> Option<Vec<u8>> {
    let ip_len = ip_header_len(raw)?;
    if !is_tcp(raw, ip_len) {
        return None;
    }
    tcp_header_len(raw, ip_len)?;
    if flags(raw, ip_len) & 0x13 != 0x10 {
        return None;
    }
    let win_off = window_offset(ip_len);
    let cur = u16::from_be_bytes([raw[win_off], raw[win_off + 1]]);
    if cur == 0 || cur == 65535 {
        return None;
    }
    let grown = ((cur as u32).saturating_mul(mult)).min(65535) as u16;
    if grown == cur {
        return None;
    }
    let mut out = raw.to_vec();
    out[win_off..win_off + 2].copy_from_slice(&grown.to_be_bytes());
    recalc(&mut out, ip_len);
    Some(out)
}
