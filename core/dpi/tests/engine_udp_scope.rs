//! UDP трогаем только после того, как на этот адрес ушёл домен из hostlist.
//!
//! Раньше UDP не обрабатывался никогда (глобальный запрет). Теперь право на
//! обработку даёт привязка по TCP-сессии: адрес, на который браузер отправил
//! ClientHello нужного домена, считается «своим» для QUIC.
//!
//! Исключение — голосовой handshake Discord (IP Discovery / STUN): он
//! однозначен по сигнатуре и не требует привязки (адрес голосового сервера
//! SNI не несёт). Фейк по сигнатуре включён в движок явно.

use umbranet_dpi::{
    engine::Engine,
    strategy::Strategy,
    traffic::filter::{HostList, IpSet},
};

fn udp(payload: &[u8], port: u16) -> Vec<u8> {
    let mut p = vec![0; 28 + payload.len()];
    let len = p.len() as u16;
    p[0] = 0x45;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[192, 0, 2, 1]);
    p[16..20].copy_from_slice(&[203, 0, 113, 53]);
    p[20..22].copy_from_slice(&50000u16.to_be_bytes());
    p[22..24].copy_from_slice(&port.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    p
}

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

/// Минимальный TLS ClientHello с заданным SNI.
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

fn quic_initial() -> Vec<u8> {
    let mut quic = [0u8; 12];
    quic[..5].copy_from_slice(&[0xc0, 0, 0, 0, 1]);
    quic.to_vec()
}

fn stun() -> Vec<u8> {
    let mut stun = [0u8; 20];
    stun[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
    stun.to_vec()
}

fn engine(list: &[&str], set: IpSet) -> Engine {
    let strategy = Strategy::from_json(include_str!("../../../strtegs_Uz/quic-bypass.json"))
        .expect("стратегия quic-bypass должна разбираться");
    Engine::new(strategy, HostList::from_lines(list.iter().copied()), set)
}

#[test]
fn udp_is_untouched_without_a_tcp_binding() {
    let mut engine = engine(&["youtube.com"], IpSet::from_lines(["203.0.113.53"]));
    // QUIC и не-голосовой мусор на голосовых портах: без привязки не трогаем.
    for raw in [
        udp(&quic_initial(), 443),
        udp(&[0x10; 16], 50001),
    ] {
        assert_eq!(
            engine.process_packet(&raw, true),
            vec![raw.clone()],
            "без привязки UDP обязан проходить без изменений"
        );
    }
    assert_eq!(engine.stats().udp_desynced, 0);
}

#[test]
fn voice_signature_is_faked_without_a_tcp_binding() {
    let mut engine = engine(&["youtube.com"], IpSet::from_lines(["203.0.113.53"]));
    // Голосовой handshake Discord (STUN): фейкается по сигнатуре, привязка
    // не требуется — адрес голосового сервера SNI не несёт.
    let raw = udp(&stun(), 50001);
    let out = engine.process_packet(&raw, true);
    assert!(
        out.len() > 1,
        "голосовой handshake должен быть фейкнут по сигнатуре, получено {} пакетов",
        out.len()
    );
    assert_eq!(out.last(), Some(&raw), "оригинал идёт последним неизменным");
    assert_eq!(engine.stats().udp_desynced, 1);
}

#[test]
fn udp_is_processed_after_a_matching_tcp_session() {
    let mut engine = engine(&["youtube.com"], IpSet::from_lines(["203.0.113.53"]));
    // TCP-сессия с нужным доменом на этот же адрес — появляется привязка.
    let hello = tcp(&client_hello("www.youtube.com"));
    assert_eq!(
        engine.process_packet(&hello, true),
        vec![hello.clone()],
        "QUIC-стратегия не должна ломать TCP ClientHello"
    );
    assert_eq!(engine.stats().udp_bindings, 1);

    let datagram = udp(&quic_initial(), 443);
    let out = engine.process_packet(&datagram, true);
    assert!(
        out.len() > 1 || out.first() != Some(&datagram),
        "после привязки QUIC должен обрабатываться"
    );
    assert_eq!(engine.stats().udp_desynced, 1);
}

#[test]
fn binding_requires_the_domain_to_match() {
    let mut engine = engine(&["youtube.com"], IpSet::from_lines(["203.0.113.53"]));
    // Другой домен на тот же адрес привязки не создаёт.
    let hello = tcp(&client_hello("example.com"));
    let _ = engine.process_packet(&hello, true);
    assert_eq!(engine.stats().udp_bindings, 0);

    let datagram = udp(&quic_initial(), 443);
    assert_eq!(engine.process_packet(&datagram, true), vec![datagram]);
}

#[test]
fn ipset_still_limits_udp_after_binding() {
    // Привязка есть, но адрес не входит в разрешённый IpSet — UDP не трогаем.
    let mut engine = engine(&["youtube.com"], IpSet::from_lines(["198.51.100.7"]));
    let hello = tcp(&client_hello("www.youtube.com"));
    let _ = engine.process_packet(&hello, true);
    assert_eq!(engine.stats().udp_bindings, 1);

    let datagram = udp(&quic_initial(), 443);
    assert_eq!(engine.process_packet(&datagram, true), vec![datagram]);
    assert_eq!(engine.stats().udp_desynced, 0);
}
