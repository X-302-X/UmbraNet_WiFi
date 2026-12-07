//! `fakedsplit` из zapret2 (`lua/zapret-antidpi.lua`).
//!
//! Порядок пакетов: fake1 → real1 → fake1 → fake2 → real2 → fake2.
//! Подделка идёт вплотную перед каждой настоящей частью, а не только
//! перед всем пакетом — этим и отличается от обычного `fake`.
use umbranet_dpi::traffic::desync::{apply_desync, DesyncPlan, Fooling, SplitPos};

fn build_ipv4_tcp(payload: &[u8]) -> Vec<u8> {
    let total = 40 + payload.len();
    let mut p = vec![0u8; total];
    let tlen = total as u16;
    p[0] = 0x45;
    p[2..4].copy_from_slice(&tlen.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&[192, 0, 2, 1]);
    p[16..20].copy_from_slice(&[203, 0, 113, 53]);
    p[20..22].copy_from_slice(&50000u16.to_be_bytes());
    p[22..24].copy_from_slice(&443u16.to_be_bytes());
    p[24..28].copy_from_slice(&1000u32.to_be_bytes()); // seq
    p[32] = 5 << 4;
    p[33] = 0x18;
    p[40..].copy_from_slice(payload);
    p
}

fn payload_of(pkt: &[u8]) -> Vec<u8> {
    let ip_len = ((pkt[0] & 0x0f) as usize) * 4;
    let tcp_len = ((pkt[ip_len + 12] >> 4) as usize) * 4;
    let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    pkt[ip_len + tcp_len..total].to_vec()
}

fn seq_of(pkt: &[u8]) -> u32 {
    let ip_len = ((pkt[0] & 0x0f) as usize) * 4;
    u32::from_be_bytes([
        pkt[ip_len + 4],
        pkt[ip_len + 5],
        pkt[ip_len + 6],
        pkt[ip_len + 7],
    ])
}

fn plan() -> DesyncPlan {
    DesyncPlan {
        splits: vec![SplitPos::Offset(10)],
        fake_each_part: true,
        fake_repeats: 1,
        ..Default::default()
    }
}

const DATA: &[u8] = b"0123456789abcdefghij";

#[test]
fn order_is_fake_real_fake_fake_real_fake() {
    let raw = build_ipv4_tcp(DATA);
    let out = apply_desync(&raw, &plan()).unwrap();
    // fake1, real1, fake1, fake2, real2, fake2
    assert_eq!(out.len(), 6, "шесть пакетов: по три на каждую часть");

    let base = seq_of(&raw);
    // 1: fake1 — номер исходный, нули
    assert_eq!(seq_of(&out[0]), base);
    assert_eq!(payload_of(&out[0]), vec![0u8; 10]);
    // 2: real1 — настоящие данные 0..10
    assert_eq!(payload_of(&out[1]), DATA[..10].to_vec());
    // 3: fake1 снова
    assert_eq!(payload_of(&out[2]), vec![0u8; 10]);
    // 4: fake2 — нули длиной второй части
    assert_eq!(payload_of(&out[3]), vec![0u8; 10]);
    // 5: real2 — настоящие данные 10..
    assert_eq!(payload_of(&out[4]), DATA[10..].to_vec());
    // 6: fake2 снова
    assert_eq!(payload_of(&out[5]), vec![0u8; 10]);
}

#[test]
fn real_parts_cover_the_whole_payload_without_gaps() {
    let raw = build_ipv4_tcp(DATA);
    let out = apply_desync(&raw, &plan()).unwrap();
    let base = seq_of(&raw);
    // Настоящие части — индексы 1 и 4.
    assert_eq!(seq_of(&out[1]), base);
    assert_eq!(seq_of(&out[4]), base + 10);
    let mut whole = payload_of(&out[1]);
    whole.extend_from_slice(&payload_of(&out[4]));
    assert_eq!(
        whole,
        DATA.to_vec(),
        "две настоящие части дают исходный payload"
    );
}

#[test]
fn seqovl_shifts_the_first_real_part() {
    let raw = build_ipv4_tcp(DATA);
    let mut p = plan();
    p.seq_overlap = Some(4);
    p.overlap_pattern = b"XY".to_vec();
    let out = apply_desync(&raw, &p).unwrap();
    let base = seq_of(&raw);

    // real1 (индекс 1) начинается с образца и сдвинут назад на seqovl.
    let real1 = payload_of(&out[1]);
    assert_eq!(
        &real1[..4],
        b"XYXY",
        "образец в начале первой настоящей части"
    );
    assert_eq!(&real1[4..], &DATA[..10], "дальше настоящие данные");
    assert_eq!(
        seq_of(&out[1]),
        base.wrapping_sub(4),
        "номер уменьшен на seqovl"
    );

    // Вторая настоящая часть своего номера не меняет.
    assert_eq!(seq_of(&out[4]), base + 10);
}

#[test]
fn repeats_multiply_each_fake() {
    let raw = build_ipv4_tcp(DATA);
    let mut p = plan();
    p.fake_repeats = 3;
    let out = apply_desync(&raw, &p).unwrap();
    // 3 fake1 + real1 + 3 fake1 + 3 fake2 + real2 + 3 fake2
    assert_eq!(out.len(), 14, "повторы применяются к каждой подделке");
}

#[test]
fn fooling_applies_to_fakes_only() {
    let raw = build_ipv4_tcp(DATA);
    let mut p = plan();
    p.fooling = vec![Fooling::Ttl(1), Fooling::BadSum];
    let out = apply_desync(&raw, &p).unwrap();
    // Настоящие части несут исходный TTL и верную контрольную сумму:
    // иначе соединение не установится.
    let real1 = &out[1];
    assert_eq!(real1[8], 64, "у настоящей части TTL исходный");
    let fake1 = &out[0];
    assert_eq!(fake1[8], 1, "у подделки TTL подменён");
}

#[test]
fn strategy_json_with_fake_ds_builds_the_plan() {
    let text = r#"{
        "version": 1,
        "id": "fakedsplit-test",
        "name": "FakeDs",
        "actions": [
            { "fake_ds": {
                "positions": [{"offset": 10}],
                "bytes": 4,
                "repeats": 2,
                "fooling": [{"ttl": 1}, "bad_sum"]
            } }
        ]
    }"#;
    let s = umbranet_dpi::strategy::Strategy::from_json(text).expect("стратегия разбирается");
    let p = s.to_desync_plan(None).expect("план собирается");
    assert!(p.fake_each_part, "действие включает fakedsplit");
    assert_eq!(p.seq_overlap, Some(4));
    assert_eq!(p.fake_repeats, 2);
    assert_eq!(p.splits.len(), 1);
}
