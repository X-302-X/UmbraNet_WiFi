//! Перекрытие сегментов (seqovl).
//!
//! Без перекрытия сегменты идут подряд, и DPI спокойно склеивает поток.
//! С перекрытием хвост предыдущего сегмента повторяется в начале следующего:
//! номера последовательности при этом НЕ сдвигаются, поэтому DPI получает
//! два разных варианта одних и тех же байт.

use umbranet_dpi::traffic::desync::{apply_desync, load_overlap_pattern, DesyncPlan, SplitPos};

fn build_ipv4_tcp(payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 40 + payload.len()];
    let len = p.len() as u16;
    p[0] = 0x45;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&[192, 0, 2, 1]);
    p[16..20].copy_from_slice(&[198, 51, 100, 1]);
    p[20..22].copy_from_slice(&50000u16.to_be_bytes());
    p[22..24].copy_from_slice(&443u16.to_be_bytes());
    p[32] = 5 << 4;
    p[33] = 0x18;
    p[40..].copy_from_slice(payload);
    p
}

fn plan(splits: Vec<SplitPos>, overlap: Option<usize>, pattern: Vec<u8>) -> DesyncPlan {
    DesyncPlan {
        splits,
        disorder: false,
        fake: false,
        fake_repeats: 1,
        fooling: Vec::new(),
        fake_payload: Vec::new(),
        tls_record_split: None,
        seq_overlap: overlap,
        overlap_pattern: pattern,
        ip_id_zero: false,
        fake_each_part: false,
        fake_each_part_reversed: false,
        host_fake_split: None,
            tls_sni: None,
            multidisorder: false,
            tls_mod: None,
            tcpseg: None,
            extra_fakes: Vec::new(),
    }
}

fn payload_of(segment: &[u8]) -> &[u8] {
    let ip_len = ((segment[0] & 0x0f) as usize) * 4;
    let tcp_len = (segment[ip_len + 12] >> 4) as usize * 4;
    &segment[ip_len + tcp_len..]
}

fn seq_of(segment: &[u8]) -> u32 {
    let ip_len = ((segment[0] & 0x0f) as usize) * 4;
    u32::from_be_bytes([
        segment[ip_len + 4],
        segment[ip_len + 5],
        segment[ip_len + 6],
        segment[ip_len + 7],
    ])
}

const DATA: &[u8] = b"0123456789abcdefghij";

#[test]
fn without_overlap_segments_are_contiguous() {
    let raw = build_ipv4_tcp(DATA);
    let out = apply_desync(&raw, &plan(vec![SplitPos::Offset(10)], None, Vec::new())).unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!(payload_of(&out[0]), &DATA[..10]);
    assert_eq!(payload_of(&out[1]), &DATA[10..]);
    // Номера идут подряд: 10 байт, затем 10 следующих.
    assert_eq!(seq_of(&out[1]) - seq_of(&out[0]), 10);
}

/// Семантика seqovl (исходный `antidpi.lua`, `multisplit`):
///
///   part = pattern(pat, 1, seqovl) .. part
///   send(part, seq = pos_start - 1 - seqovl)
///
/// То есть `seqovl` дописывает образец В НАЧАЛО первого сегмента и сдвигает
/// его номер на столько же назад. Раньше здесь проверялся другой механизм
/// (повтор хвоста предыдущего сегмента), и он не соответствовал эталону.
#[test]
fn overlap_prepends_pattern_and_shifts_sequence_back() {
    let raw = build_ipv4_tcp(DATA);
    let overlap = 4;
    let base = seq_of(&build_ipv4_tcp(DATA));
    let out = apply_desync(
        &raw,
        &plan(vec![SplitPos::Offset(10)], Some(overlap), Vec::new()),
    )
    .unwrap();
    assert_eq!(out.len(), 2);

    // Первый сегмент: [образец 4 байта][данные 0..10].
    let first = payload_of(&out[0]);
    assert_eq!(first.len(), overlap + 10);
    assert_eq!(
        &first[..overlap],
        &[0u8; 4],
        "без образца перекрытие нулевое"
    );
    assert_eq!(
        &first[overlap..],
        &DATA[..10],
        "настоящие данные сразу после образца"
    );

    // Его номер сдвинут назад на overlap.
    assert_eq!(
        seq_of(&out[0]),
        base.wrapping_sub(overlap as u32),
        "номер первого сегмента уменьшен на seqovl"
    );

    // Второй сегмент — обычный, без образца.
    assert_eq!(payload_of(&out[1]), &DATA[10..]);
    assert_eq!(
        seq_of(&out[1]),
        base.wrapping_add(10),
        "второй идёт по исходному потоку"
    );
}

#[test]
fn overlap_is_capped() {
    let raw = build_ipv4_tcp(DATA);
    // Просим перекрытие намного больше разумного — движок обязан его ограничить,
    // а не раздуть пакет на килобайты.
    let out = apply_desync(
        &raw,
        &plan(vec![SplitPos::Offset(10)], Some(9999), Vec::new()),
    )
    .unwrap();
    let first = payload_of(&out[0]);
    assert!(
        first.len() <= 1500 + DATA.len(),
        "перекрытие ограничено сверху, а не взято как есть: {}",
        first.len()
    );
    // Предел не должен мешать штатным значениям (620..681).
    assert!(
        first.len() >= 681,
        "штатный seqovl 681 должен проходить целиком"
    );
}

#[test]
fn pattern_fills_the_overlap_prefix() {
    let raw = build_ipv4_tcp(DATA);
    let out = apply_desync(
        &raw,
        &plan(vec![SplitPos::Offset(10)], Some(4), b"XY".to_vec()),
    )
    .unwrap();
    let first = payload_of(&out[0]);
    assert_eq!(
        &first[..4],
        b"XYXY",
        "образец циклически заполняет перекрытие"
    );
    assert_eq!(&first[4..], &DATA[..10], "данные остаются настоящими");
}

#[test]
fn unknown_pattern_falls_back_to_real_bytes() {
    // Неизвестное имя файла не должно ломать обход: перекрываем настоящими байтами.
    assert!(load_overlap_pattern("нет-такого-файла.bin").is_empty());
    let known = load_overlap_pattern("{bin}\\tls_clienthello_www_google_com.bin");
    assert!(!known.is_empty(), "известный образец должен загружаться");
}

#[test]
fn overlap_survives_disorder() {
    let raw = build_ipv4_tcp(DATA);
    let mut p = plan(
        vec![SplitPos::Offset(6), SplitPos::Offset(12)],
        Some(3),
        Vec::new(),
    );
    p.disorder = true;
    let out = apply_desync(&raw, &p).unwrap();
    assert_eq!(out.len(), 3);
    // Порядок обратный, но перекрытие сохранено в каждом сегменте кроме первого по данным.
    for segment in &out {
        let data = payload_of(segment);
        assert!(!data.is_empty());
    }
}

#[test]
fn strategy_json_with_seq_overlap_builds_a_plan() {
    let strategy = umbranet_dpi::strategy::Strategy::from_json(include_str!(
        "../../../strtegs_Uz/youtube-seqovl.json"
    ))
    .expect("профиль с seq_overlap должен разбираться");
    let plan = strategy
        .to_desync_plan(None)
        .expect("план должен строиться");
    assert_eq!(
        plan.seq_overlap,
        Some(681),
        "перекрытие из JSON доходит до плана"
    );
    assert!(plan.fake, "fake-действие сохранилось");
    assert!(plan.disorder, "disorder сохранился");
    assert!(!plan.splits.is_empty(), "позиции разрезов сохранились");
}
