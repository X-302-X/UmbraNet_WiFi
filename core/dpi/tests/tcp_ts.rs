//! `tcp_ts=N` из zapret2 (`zapret-lib.lua`, `apply_fooling`).
//!
//! Находится опция TCP kind 8 (timestamp, длина 10), к первым четырём байтам
//! её данных прибавляется N. В Flowseal 2.0.0 почти везде `tcp_ts=-600000`:
//! timestamp уезжает в прошлое, DPI считает пакет старым и пропускает.
use umbranet_dpi::traffic::desync::{apply_desync, DesyncPlan, Fooling, SplitPos};

/// IPv4+TCP с опциями: MSS(4) + NOP + NOP + Timestamp(10), всего 16 байт.
fn packet_with_timestamp(payload: &[u8], ts: u32, tsecr: u32) -> Vec<u8> {
    let opts_len = 16;
    let tcp_hdr = 20 + opts_len;
    let total = 20 + tcp_hdr + payload.len();
    let mut p = vec![0u8; total];

    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&[192, 0, 2, 1]);
    p[16..20].copy_from_slice(&[203, 0, 113, 53]);

    // TCP
    let t = 20;
    p[t..t + 2].copy_from_slice(&50000u16.to_be_bytes());
    p[t + 2..t + 4].copy_from_slice(&443u16.to_be_bytes());
    p[t + 4..t + 8].copy_from_slice(&1000u32.to_be_bytes());
    p[t + 12] = ((tcp_hdr / 4) as u8) << 4; // data offset
    p[t + 13] = 0x18;

    // Опции: MSS
    let o = 20 + 20;
    p[o] = 2;
    p[o + 1] = 4;
    p[o + 2..o + 4].copy_from_slice(&1460u16.to_be_bytes());
    // NOP, NOP
    p[o + 4] = 1;
    p[o + 5] = 1;
    // Timestamp: kind=8, len=10, ts, tsecr
    p[o + 6] = 8;
    p[o + 7] = 10;
    p[o + 8..o + 12].copy_from_slice(&ts.to_be_bytes());
    p[o + 12..o + 16].copy_from_slice(&tsecr.to_be_bytes());

    p[20 + tcp_hdr..].copy_from_slice(payload);
    p
}

fn read_timestamp(pkt: &[u8]) -> Option<(u32, u32)> {
    let ip_len = ((pkt[0] & 0x0f) as usize) * 4;
    let doff = (pkt[ip_len + 12] >> 4) as usize * 4;
    let mut i = ip_len + 20;
    let end = ip_len + doff;
    while i < end {
        let kind = pkt[i];
        if kind == 0 {
            return None;
        }
        if kind == 1 {
            i += 1;
            continue;
        }
        let len = pkt[i + 1] as usize;
        if kind == 8 && len == 10 {
            let ts = u32::from_be_bytes([pkt[i + 2], pkt[i + 3], pkt[i + 4], pkt[i + 5]]);
            let tsecr = u32::from_be_bytes([pkt[i + 6], pkt[i + 7], pkt[i + 8], pkt[i + 9]]);
            return Some((ts, tsecr));
        }
        i += len;
    }
    None
}

fn plan_with(fooling: Vec<Fooling>) -> DesyncPlan {
    DesyncPlan {
        splits: vec![SplitPos::Offset(5)],
        fake: true,
        fake_repeats: 1,
        fooling,
        ..Default::default()
    }
}

const TS: u32 = 1_000_000;
const TSECR: u32 = 555_000;
const DATA: &[u8] = b"hello world from client";

#[test]
fn negative_delta_moves_timestamp_back() {
    let raw = packet_with_timestamp(DATA, TS, TSECR);
    let out = apply_desync(&raw, &plan_with(vec![Fooling::TcpTs(-600_000)])).unwrap();
    // Первый пакет — fake.
    let (ts, tsecr) = read_timestamp(&out[0]).expect("опция timestamp сохранилась");
    assert_eq!(ts, TS.wrapping_sub(600_000), "timestamp сдвинут на -600000");
    assert_eq!(tsecr, TSECR, "echo reply не трогается");
}

#[test]
fn positive_delta_moves_timestamp_forward() {
    let raw = packet_with_timestamp(DATA, TS, TSECR);
    let out = apply_desync(&raw, &plan_with(vec![Fooling::TcpTs(5000)])).unwrap();
    let (ts, _) = read_timestamp(&out[0]).unwrap();
    assert_eq!(ts, TS + 5000);
}

#[test]
fn realistic_magnitude_does_not_underflow() {
    // В 2.0.0 timestamp — это uptime в миллисекундах. Маленькое значение
    // при -600000 обязано уйти в отрицательную область по модулю 2^32,
    // а не насытиться нулём.
    let raw = packet_with_timestamp(DATA, 1000, 0);
    let out = apply_desync(&raw, &plan_with(vec![Fooling::TcpTs(-600_000)])).unwrap();
    let (ts, _) = read_timestamp(&out[0]).unwrap();
    assert_eq!(
        ts,
        1000u32.wrapping_sub(600_000),
        "переполнение по модулю 2^32"
    );
    assert_eq!(ts, 4294967296u64.wrapping_sub(599_000) as u32);
}

#[test]
fn packet_without_timestamp_option_is_left_valid() {
    // Нет опции — нечего сдвигать. Пакет обязан остаться целым,
    // а не испортиться (в zapret просто пишется в лог).
    let payload = DATA;
    let total = 40 + payload.len();
    let mut raw = vec![0u8; total];
    raw[0] = 0x45;
    raw[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    raw[8] = 64;
    raw[9] = 6;
    raw[12..16].copy_from_slice(&[192, 0, 2, 1]);
    raw[16..20].copy_from_slice(&[203, 0, 113, 53]);
    raw[20..22].copy_from_slice(&50000u16.to_be_bytes());
    raw[22..24].copy_from_slice(&443u16.to_be_bytes());
    raw[32] = 5 << 4;
    raw[33] = 0x18;
    raw[40..].copy_from_slice(payload);

    let out = apply_desync(&raw, &plan_with(vec![Fooling::TcpTs(-600_000)])).unwrap();
    assert_eq!(out[0].len(), raw.len(), "размер не изменился");
    assert_eq!(read_timestamp(&out[0]), None, "опции по-прежнему нет");
    // Заголовок не повреждён: data offset на месте.
    assert_eq!(out[0][32] >> 4, 5);
}

#[test]
fn checksum_is_recomputed_after_the_shift() {
    // Битая сумма — это отдельный fooling (bad_sum). Обычный tcp_ts обязан
    // оставить пакет валидным, иначе сервер его отбросит.
    let raw = packet_with_timestamp(DATA, TS, TSECR);
    let out = apply_desync(&raw, &plan_with(vec![Fooling::TcpTs(-600_000)])).unwrap();
    // Сумма обязана быть верной по факту, а не просто «другой»:
    // считаем её заново по заголовку и сравниваем с полем в пакете.
    assert!(tcp_checksum_is_valid(&out[0]), "после сдвига сумма верна");
    // И она отличается от исходной, потому что данные опции изменились.
    let orig_sum = u16::from_be_bytes([raw[36], raw[37]]);
    let new_sum = u16::from_be_bytes([out[0][36], out[0][37]]);
    assert_ne!(new_sum, orig_sum, "контрольная сумма пересчитана");
}

fn ip_len(pkt: &[u8]) -> usize {
    ((pkt[0] & 0x0f) as usize) * 4
}

/// Проверяет контрольную сумму TCP по псевдозаголовку IPv4.
fn tcp_checksum_is_valid(pkt: &[u8]) -> bool {
    let ip = ip_len(pkt);
    let doff = (pkt[ip + 12] >> 4) as usize * 4;
    let total = ip + doff + (pkt.len() - ip - doff);
    let mut sum: u32 = 0;
    // Псевдозаголовок: src, dst, protocol, length
    for pair in [12usize, 16].iter() {
        sum += u16::from_be_bytes([pkt[*pair], pkt[*pair + 1]]) as u32;
        sum += u16::from_be_bytes([pkt[*pair + 2], pkt[*pair + 3]]) as u32;
    }
    sum += 6; // protocol TCP
    sum += (total - ip) as u32;
    let mut i = ip;
    while i + 1 < total {
        sum += u16::from_be_bytes([pkt[i], pkt[i + 1]]) as u32;
        i += 2;
    }
    // Нечётный хвост дополняется нулём справа, как в RFC 1071.
    if i < total {
        sum += (pkt[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16 == 0xffff
}

#[test]
fn strategy_json_parses_tcp_ts() {
    let text = r#"{
        "version": 1,
        "id": "ts-test",
        "name": "tcp_ts",
        "actions": [
            { "fake": { "repeats": 6, "fooling": [{ "ttl": 1 }, { "tcp_ts": -600000 }] } }
        ]
    }"#;
    let s = umbranet_dpi::strategy::Strategy::from_json(text).expect("стратегия разбирается");
    let p = s.to_desync_plan(None).unwrap();
    assert!(
        p.fooling.contains(&Fooling::TcpTs(-600_000)),
        "tcp_ts дошёл до плана"
    );
}
