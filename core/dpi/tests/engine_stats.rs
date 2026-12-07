//! Счётчики движка: то, что видно в журнале после «Стоп».
//!
//! Проверяем не только числа, но и то, что список доменов не разрастается
//! дублями, а «изменено пакетов» отражает реальные изменения.

use umbranet_dpi::{
    engine::Engine,
    strategy::Strategy,
    traffic::filter::{HostList, IpSet},
};

fn tcp(payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 40 + payload.len()];
    let len = p.len() as u16;
    p[0] = 0x45;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&[192, 0, 2, 1]);
    p[16..20].copy_from_slice(&[203, 0, 113, 53]);
    p[20..22].copy_from_slice(&50000u16.to_be_bytes());
    p[22..24].copy_from_slice(&443u16.to_be_bytes());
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

fn engine(strategy_json: &str, domains: &[&str]) -> Engine {
    let strategy = Strategy::from_json(strategy_json).unwrap();
    Engine::new(
        strategy,
        HostList::from_lines(domains.iter().copied()),
        IpSet::default(),
    )
}

#[test]
fn counters_reflect_real_work() {
    let mut e = engine(
        include_str!("../../../strtegs_Uz/youtube-discord-ultra.json"),
        &["youtube.com"],
    );
    assert_eq!(e.stats().seen, 0);
    assert!(e.stats().hosts.is_empty());

    let _ = e.process_packet(&tcp(&client_hello("www.youtube.com")), true);
    let s = e.stats();
    assert_eq!(s.seen, 1);
    assert_eq!(s.hosts_matched, 1);
    assert_eq!(s.hosts, vec!["www.youtube.com"]);
    assert!(
        s.packets_changed > 0,
        "ожидались изменённые пакеты, получено 0"
    );
    assert!(s.udp_bindings >= 1);

    // Повторный пакет не дублирует домен в списке.
    let _ = e.process_packet(&tcp(&client_hello("www.youtube.com")), true);
    let s2 = e.stats();
    assert_eq!(s2.hosts_matched, 2);
    assert_eq!(s2.hosts.len(), 1);
}

#[test]
fn foreign_domain_does_not_inflate_counters() {
    let mut e = engine(
        include_str!("../../../strtegs_Uz/youtube-discord-ultra.json"),
        &["youtube.com"],
    );
    let _ = e.process_packet(&tcp(&client_hello("example.com")), true);
    let s = e.stats();
    assert_eq!(s.seen, 1, "пакет всё равно посчитан");
    assert_eq!(s.hosts_matched, 0, "чужой домен не совпал");
    assert_eq!(s.packets_changed, 0, "чужой пакет не меняется");
    assert!(s.hosts.is_empty());
}

#[test]
fn pass_through_never_changes_packets() {
    let mut e = engine(
        include_str!("../../../strtegs_Uz/pass-through.json"),
        &["youtube.com"],
    );
    let raw = tcp(&client_hello("www.youtube.com"));
    assert_eq!(e.process_packet(&raw, true), vec![raw]);
    assert_eq!(e.stats().packets_changed, 0);
}
