//! Uz1 в живом цикле.
//!
//! Раньше профиль uz1 отвергался целиком: его аргументы (эталонный формат) умела
//! разбирать только офлайн-модель. Теперь секции Uz1 конвертируются в живой
//! `DesyncPlan` по порту, и обход для него реально применяется.

use umbranet_dpi::{
    engine::Engine,
    strategy::Strategy,
    traffic::filter::{HostList, IpSet},
};

const UZ1: &str = include_str!("../../../strtegs_Uz/uz1.json");

fn tcp_to(dst: [u8; 4], port: u16, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 40 + payload.len()];
    let len = p.len() as u16;
    p[0] = 0x45;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&[192, 0, 2, 1]);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&50000u16.to_be_bytes());
    p[22..24].copy_from_slice(&port.to_be_bytes());
    p[32] = 5 << 4;
    p[33] = 0x18;
    p[40..].copy_from_slice(payload);
    p
}

fn client_hello(host: &str) -> Vec<u8> {
    let name = host.as_bytes();
    let mut sni = Vec::new();
    sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    sni.push(0);
    sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni.extend_from_slice(name);
    let mut ext = Vec::new();
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    ext.extend_from_slice(&sni);
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut hs = vec![0x01];
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

fn uz1() -> Strategy {
    Strategy::from_profile_json(UZ1).expect("профиль uz1 должен разбираться")
}

#[test]
fn uz1_parses_into_a_live_plan_for_443() {
    let strategy = uz1();
    let plan = strategy
        .to_desync_plan_for_port(None, 443)
        .expect("для 443 у uz1 есть TCP-действия");
    assert!(plan.fake, "fake из профиля должен сохраниться");
    assert!(
        plan.seq_overlap.is_some(),
        "seqovl 681 должен дойти до плана"
    );
    assert_eq!(plan.seq_overlap, Some(681));
    assert!(
        !plan.splits.is_empty(),
        "split-pos должен стать позицией разреза"
    );
    assert!(
        !plan.overlap_pattern.is_empty(),
        "образец перекрытия загружен"
    );
}

#[test]
fn uz1_ports_differ_between_sections() {
    let strategy = uz1();
    let p443 = strategy.to_desync_plan_for_port(None, 443).unwrap();
    let p80 = strategy.to_desync_plan_for_port(None, 80).unwrap();
    assert_eq!(p443.seq_overlap, Some(681), "у 443 своё перекрытие");
    assert_eq!(p80.seq_overlap, Some(664), "у 80 своё перекрытие");
}

#[test]
fn uz1_port_outside_the_profile_has_no_plan() {
    let strategy = uz1();
    assert!(
        strategy.to_desync_plan_for_port(None, 8080).is_err(),
        "порт вне профиля не должен получать план"
    );
    assert!(!strategy.wants_tcp_port(8080));
    assert!(strategy.wants_tcp_port(443));
}

#[test]
fn uz1_actually_modifies_traffic_in_the_live_engine() {
    let mut engine = Engine::new(
        uz1(),
        HostList::from_lines(["youtube.com"]),
        IpSet::default(),
    );
    let raw = tcp_to([203, 0, 113, 53], 443, &client_hello("www.youtube.com"));
    let out = engine.process_packet(&raw, true);

    assert!(out.len() > 1, "uz1 обязан разбивать пакет на несколько");
    assert!(
        out.iter().any(|p| p != &raw),
        "должны появиться изменённые пакеты"
    );
    assert!(engine.stats().packets_changed > 0, "счётчик изменений");
}

#[test]
fn uz1_leaves_foreign_domains_alone() {
    let mut engine = Engine::new(
        uz1(),
        HostList::from_lines(["youtube.com"]),
        IpSet::default(),
    );
    let raw = tcp_to([203, 0, 113, 53], 443, &client_hello("example.org"));
    assert_eq!(
        engine.process_packet(&raw, true),
        vec![raw],
        "чужой домен не трогаем"
    );
}

#[test]
fn uz1_produces_overlapping_segments() {
    let strategy = uz1();
    let plan = strategy.to_desync_plan_for_port(None, 443).unwrap();
    // Собираем пакеты и проверяем, что среди них есть перекрытие по данным.
    let raw = tcp_to([203, 0, 113, 53], 443, &client_hello("www.youtube.com"));
    let out = umbranet_dpi::traffic::desync::apply_desync(&raw, &plan).unwrap();

    let payloads: Vec<&[u8]> = out
        .iter()
        .filter(|p| p.len() > 40)
        .map(|p| {
            let ip_len = ((p[0] & 0x0f) as usize) * 4;
            let tcp_len = (p[ip_len + 12] >> 4) as usize * 4;
            &p[ip_len + tcp_len..]
        })
        .collect();
    assert!(payloads.len() >= 2, "сегментов должно быть несколько");

    // Хотя бы в одном сегменте данные короче заголовка TLS-записи, но с повтором:
    // проверяем, что суммарная длина payload больше исходной (перекрытие).
    let total: usize = payloads.iter().map(|p| p.len()).sum();
    let original = client_hello("www.youtube.com").len();
    assert!(
        total > original,
        "перекрытие добавляет байты: {total} > {original}"
    );
}
