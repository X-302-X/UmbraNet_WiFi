//! Пакеты без SNI к уже известному серверу.
//!
//! Браузер переиспользует соединение и не присылает ClientHello повторно —
//! поэтому статика и картинки (аватарки YouTube) шли без обхода: движок видел
//! пакет без имени домена и молча пропускал его.
//!
//! Теперь адрес, на который ушёл домен из hostlist, даёт право трогать
//! последующие TCP-пакеты к нему. Здесь проверяется именно это, а также то,
//! что чужие адреса по-прежнему не трогаются.

use umbranet_dpi::{
    engine::Engine,
    strategy::Strategy,
    traffic::filter::{HostList, IpSet},
};

fn tcp_to(dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 40 + payload.len()];
    let len = p.len() as u16;
    p[0] = 0x45;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&[192, 0, 2, 1]);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&50000u16.to_be_bytes());
    p[22..24].copy_from_slice(&443u16.to_be_bytes());
    p[32] = 5 << 4;
    p[33] = 0x18;
    p[40..].copy_from_slice(payload);
    p
}

/// TLS ClientHello с заданным SNI.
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

fn engine() -> Engine {
    let strategy = Strategy::from_json(include_str!(
        "../../../strtegs_Uz/youtube-discord-ultra.json"
    ))
    .expect("стратегия youtube-discord-ultra должна разбираться");
    Engine::new(
        strategy,
        HostList::from_lines(["youtube.com", "i.ytimg.com"]),
        IpSet::default(),
    )
}

#[test]
fn packet_without_sni_to_unknown_address_is_untouched() {
    let mut engine = engine();
    let raw = tcp_to(
        [203, 0, 113, 99],
        &[0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5],
    );
    assert_eq!(
        engine.process_packet(&raw, true),
        vec![raw],
        "адрес без привязки трогать нельзя"
    );
    assert_eq!(engine.stats().tcp_no_host, 1, "пропуск должен быть учтён");
}

#[test]
fn packet_without_sni_to_bound_address_is_processed() {
    let mut engine = engine();
    let addr = [203, 0, 113, 53];

    // 1. КлиентHello нужного домена — адрес становится «своим».
    let hello = tcp_to(addr, &client_hello("www.youtube.com"));
    engine.process_packet(&hello, true);
    assert_eq!(engine.stats().hosts_matched, 1);

    // 2. Следующий пакет без SNI к тому же адресу — аватарка/статика.
    //    Раньше он уходил без обхода, теперь должен обрабатываться.
    let plain = tcp_to(addr, &[0x17, 0x03, 0x03, 0x00, 0x05, 9, 8, 7, 6, 5]);
    let before_changed = engine.stats().packets_changed;
    let out = engine.process_packet(&plain, true);

    assert_eq!(
        engine.stats().tcp_by_address,
        1,
        "пакет должен быть опознан по адресу, а не отброшен"
    );
    assert_eq!(engine.stats().tcp_no_host, 0, "пропусков быть не должно");
    assert!(
        out.len() > 1 || out.first() != Some(&plain),
        "к привязанному адресу десинхронизация обязана применяться"
    );
    assert!(
        engine.stats().packets_changed > before_changed,
        "изменённые пакеты должны попасть в счётчик"
    );
}

#[test]
fn foreign_domain_is_counted_separately() {
    let mut engine = engine();
    let raw = tcp_to([203, 0, 113, 53], &client_hello("example.org"));
    assert_eq!(engine.process_packet(&raw, true), vec![raw]);
    assert_eq!(engine.stats().tcp_host_miss, 1);
    assert_eq!(engine.stats().hosts_matched, 0);
}

#[test]
fn discord_voice_ports_are_in_the_voice_capture_filter() {
    // Голосовые порты живут в отдельном фильтре и открываются только при
    // явном выборе сервиса Discord. Базовый фильтр их не содержит: иначе
    // широкий UDP 50000-65535 захватывал чужой трафик у всех.
    let base = umbranet_dpi::capture::ACTIVE_TCP_WEB;
    assert!(
        !base.contains("19294") && !base.contains("50000"),
        "базовый фильтр не должен содержать голосовых UDP-диапазонов"
    );
    let filter = umbranet_dpi::capture::ACTIVE_TCP_WEB_VOICE;

    // Правило разбито на исходящую и входящую части. Голос Discord — только
    // исходящий: приём идёт на ephemeral-порт, и расширять входящую часть
    // значит захватывать посторонний UDP (ровно это и сломало фильтр).
    let (outbound, inbound) = filter
        .split_once("(outbound and ")
        .expect("в фильтре должна быть исходящая часть")
        .1
        .split_once(" or (inbound and ")
        .expect("в фильтре должна быть входящая часть");

    assert!(
        outbound.contains("udp.DstPort >= 19294 and udp.DstPort <= 19344"),
        "исходящий голос Discord (19294-19344) должен перехватываться"
    );
    assert!(
        outbound.contains("udp.DstPort >= 50000 and udp.DstPort <= 65535"),
        "исходящий голос Discord (50000-65535) должен перехватываться"
    );
    assert!(
        !inbound.contains("19294") && !inbound.contains("50000"),
        "во входящей части диапазонов голоса быть не должно"
    );
    assert!(
        inbound.contains("udp.SrcPort == 443"),
        "входящий QUIC на 443 должен остаться"
    );
    assert!(
        outbound.contains("tcp.DstPort == 443") && inbound.contains("tcp.SrcPort == 443"),
        "обычный HTTPS должен остаться в обе стороны"
    );
}
