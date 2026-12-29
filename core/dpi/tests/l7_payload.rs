//! Блок 0: L7-классификация payload и фильтры `payload=` стратегий.
//!
//! Семантика `payload=`: список типов через запятую, `all`,
//! `known`, отрицание `~`/`!`. Классы: `tls_client_hello`, `http_req`,
//! `quic_initial`, `discord_ip_discovery`, `stun`, `unknown`, `empty`.

use umbranet_dpi::engine::Engine;
use umbranet_dpi::strategy::Strategy;
use umbranet_dpi::traffic::application::{
    classify_tcp_payload, classify_udp_payload, payload_allowed, payload_matches,
    validate_payload_filter, L7Payload,
};
use umbranet_dpi::traffic::filter::{HostList, IpSet};

const TLS_CH: &[u8] = include_bytes!("fixtures/uz1/tls_clienthello_www_google_com.bin");
const QUIC: &[u8] = include_bytes!("fixtures/uz1/quic_initial_www_google_com.bin");
const STUN: &[u8] = include_bytes!("fixtures/uz1/stun.bin");

// --- классификация TCP ---

#[test]
fn tcp_clienthello_fixture_is_tls_client_hello() {
    assert_eq!(classify_tcp_payload(TLS_CH), L7Payload::TlsClientHello);
}

#[test]
fn tcp_truncated_clienthello_is_still_classified() {
    // Обрыв записи (первые 6 байт: тип, версия, длина, тип handshake).
    assert_eq!(
        classify_tcp_payload(&TLS_CH[..6]),
        L7Payload::TlsClientHello
    );
}

#[test]
fn tcp_server_hello_is_not_client_hello() {
    // TLS handshake record, тип handshake = 2 (server_hello).
    let server_hello = [0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
    assert_eq!(classify_tcp_payload(&server_hello), L7Payload::Unknown);
}

#[test]
fn tcp_tls_application_data_is_unknown() {
    let app_data = [0x17, 0x03, 0x03, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05];
    assert_eq!(classify_tcp_payload(&app_data), L7Payload::Unknown);
}

#[test]
fn tcp_http_methods_are_http_req() {
    for req in [
        &b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
        &b"POST /x HTTP/1.0\r\n\r\n"[..],
        &b"HEAD / HTTP/1.1\r\n\r\n"[..],
        &b"CONNECT example.com:443 HTTP/1.1\r\n\r\n"[..],
    ] {
        assert_eq!(classify_tcp_payload(req), L7Payload::HttpReq, "{req:?}");
    }
}

#[test]
fn tcp_unknown_method_and_garbage_are_unknown() {
    assert_eq!(
        classify_tcp_payload(b"FOO / HTTP/1.1\r\n\r\n"),
        L7Payload::Unknown
    );
    assert_eq!(
        classify_tcp_payload(&[0xde, 0xad, 0xbe, 0xef]),
        L7Payload::Unknown
    );
    assert_eq!(classify_tcp_payload(&[]), L7Payload::Empty);
}

// --- классификация UDP ---

#[test]
fn udp_quic_fixture_is_quic_initial() {
    assert_eq!(classify_udp_payload(QUIC), L7Payload::QuicInitial);
    assert_eq!(
        classify_udp_payload(include_bytes!(
            "fixtures/uz1/quic_rfc9001_client_initial.bin"
        )),
        L7Payload::QuicInitial
    );
}

#[test]
fn udp_stun_fixture_is_stun() {
    assert_eq!(classify_udp_payload(STUN), L7Payload::Stun);
}

#[test]
fn udp_discord_discovery_request_and_response() {
    let mut req = vec![0u8; 74];
    req[0..2].copy_from_slice(&1u16.to_be_bytes());
    req[2..4].copy_from_slice(&70u16.to_be_bytes());
    req[4..8].copy_from_slice(&[1, 2, 3, 4]);
    assert_eq!(classify_udp_payload(&req), L7Payload::DiscordIpDiscovery);
    req[0..2].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(classify_udp_payload(&req), L7Payload::DiscordIpDiscovery);
}

#[test]
fn udp_wireguard_message_is_wireguard() {
    let mut init = vec![0u8; 148];
    init[0] = 1;
    assert_eq!(classify_udp_payload(&init), L7Payload::WireGuard);
    let mut data = vec![0u8; 100];
    data[0] = 4;
    assert_eq!(classify_udp_payload(&data), L7Payload::WireGuard);
    assert!(payload_matches("known", L7Payload::WireGuard));
    assert!(payload_matches("wireguard", L7Payload::WireGuard));
}

#[test]
fn udp_garbage_and_empty_are_classified() {
    assert_eq!(
        classify_udp_payload(&[0x30, 0x31, 0x32]),
        L7Payload::Unknown
    );
    assert_eq!(classify_udp_payload(&[]), L7Payload::Empty);
}

// --- semantics фильтра ---

#[test]
fn filter_all_matches_everything() {
    for t in [
        L7Payload::TlsClientHello,
        L7Payload::HttpReq,
        L7Payload::QuicInitial,
        L7Payload::Stun,
        L7Payload::Unknown,
        L7Payload::Empty,
    ] {
        assert!(payload_matches("all", t), "{t:?}");
    }
}

#[test]
fn filter_known_excludes_unknown_and_empty() {
    assert!(payload_matches("known", L7Payload::TlsClientHello));
    assert!(payload_matches("known", L7Payload::Stun));
    assert!(!payload_matches("known", L7Payload::Unknown));
    assert!(!payload_matches("known", L7Payload::Empty));
}

#[test]
fn filter_exact_type_and_comma_list() {
    assert!(payload_matches(
        "tls_client_hello",
        L7Payload::TlsClientHello
    ));
    assert!(!payload_matches("tls_client_hello", L7Payload::HttpReq));
    assert!(payload_matches(
        "tls_client_hello,http_req",
        L7Payload::HttpReq
    ));
    assert!(!payload_matches(
        "tls_client_hello,http_req",
        L7Payload::Stun
    ));
}

#[test]
fn filter_negation_with_tilde_and_bang() {
    assert!(!payload_matches(
        "~tls_client_hello",
        L7Payload::TlsClientHello
    ));
    assert!(payload_matches("~tls_client_hello", L7Payload::HttpReq));
    // `!` — альтернативный префикс (совместимость с альтернативным написанием).
    assert!(!payload_matches(
        "!tls_client_hello",
        L7Payload::TlsClientHello
    ));
    assert!(payload_matches("!known", L7Payload::Unknown));
    assert!(!payload_matches("!known", L7Payload::QuicInitial));
}

#[test]
fn filter_is_trimmed() {
    assert!(payload_matches("  stun  ", L7Payload::Stun));
}

#[test]
fn payload_allowed_without_class_does_not_filter() {
    assert!(payload_allowed(None, Some(L7Payload::Stun)));
    // Нет класса payload (старые вызовы) — фильтр не применяется.
    assert!(payload_allowed(Some("stun"), None));
    assert!(payload_allowed(Some("stun"), Some(L7Payload::Stun)));
    assert!(!payload_allowed(Some("stun"), Some(L7Payload::QuicInitial)));
}

// --- валидация при разборе стратегии ---

#[test]
fn validate_filter_accepts_known_syntax() {
    for ok in [
        "all",
        "known",
        "~known",
        "!stun",
        "tls_client_hello,http_req",
        " tls_client_hello ",
    ] {
        assert!(validate_payload_filter(ok).is_ok(), "{ok}");
    }
}

#[test]
fn validate_filter_rejects_unknown_type_and_empty() {
    assert!(validate_payload_filter("").is_err());
    assert!(validate_payload_filter("bogus_type").is_err());
    assert!(validate_payload_filter("tls_client_hello,bogus").is_err());
}

#[test]
fn strategy_json_parses_payload_filter_and_rejects_bad_one() {
    let good = r#"{
        "version": 1, "id": "t", "name": "T",
        "actions": [{"fake": {"repeats": 2,
                                  "fooling": [{"ttl": 1}],
                                  "payload": "http_req"}}]
    }"#;
    let s = Strategy::from_json(good).expect("валидный фильтр");
    assert_eq!(s.actions[0].payload_filter(), Some("http_req"));

    let bad = r#"{
        "version": 1, "id": "t", "name": "T",
        "actions": [{"fake": {"repeats": 2,
                     "fooling": [{"ttl": 1}],
                     "payload": "no_such_type"}}]
    }"#;
    assert!(Strategy::from_json(bad).is_err());
}

// --- план с фильтрами ---

fn two_action_strategy() -> Strategy {
    Strategy::from_json(
        r#"{
        "version": 1, "id": "t", "name": "T",
        "actions": [
            {"fake": {"repeats": 2,
             "fooling": [{"ttl": 1}],
             "payload": "http_req"}},
            {"split": {"positions": [{"offset": 3}],
                                "payload": "tls_client_hello"}}
        ]
    }"#,
    )
    .expect("валидная стратегия")
}

#[test]
fn plan_keeps_only_actions_matching_payload_class() {
    let s = two_action_strategy();

    let http = s
        .to_desync_plan_with_payload(None, L7Payload::HttpReq)
        .unwrap();
    assert!(http.fake, "fake с фильтром http_req должен остаться");
    assert!(
        http.splits.is_empty(),
        "split с фильтром tls_client_hello отсеян"
    );

    let tls = s
        .to_desync_plan_with_payload(None, L7Payload::TlsClientHello)
        .unwrap();
    assert!(!tls.fake, "fake с фильтром http_req отсеян");
    assert!(
        !tls.splits.is_empty(),
        "split с фильтром tls_client_hello остаётся"
    );

    let unknown = s
        .to_desync_plan_with_payload(None, L7Payload::Unknown)
        .unwrap();
    assert!(!unknown.fake);
    assert!(
        unknown.splits.is_empty(),
        "фильтр tls_client_hello не проходит для unknown"
    );
}

// --- интеграция с движком ---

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

fn udp(payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 28 + payload.len()];
    let len = p.len() as u16;
    p[0] = 0x45;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[192, 0, 2, 1]);
    p[16..20].copy_from_slice(&[203, 0, 113, 53]);
    p[20..22].copy_from_slice(&50000u16.to_be_bytes());
    p[22..24].copy_from_slice(&443u16.to_be_bytes());
    let ulen = (8 + payload.len()) as u16;
    p[24..26].copy_from_slice(&ulen.to_be_bytes());
    p[28..].copy_from_slice(payload);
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

const FAKE_HTTP_ONLY: &str = r#"{
    "version": 1, "id": "t", "name": "T",
    "actions": [{"fake": {"repeats": 2,
                                  "fooling": [{"ttl": 1}],
                                  "payload": "http_req"}}]
}"#;

#[test]
fn engine_skips_filtered_action_for_mismatched_tcp_payload() {
    let mut e = engine(FAKE_HTTP_ONLY, &["youtube.com"]);
    let raw = tcp(&client_hello("www.youtube.com"));
    let out = e.process_packet(&raw, true);
    let s = e.stats();
    assert_eq!(s.hosts_matched, 1, "хост распознан, фильтр не мешает");
    assert_eq!(s.payload_filtered, 1, "действие отсеяно фильтром payload");
    assert_eq!(s.packets_changed, 0, "пакет не должен меняться");
    assert_eq!(out, vec![raw]);
}

#[test]
fn engine_applies_action_when_payload_class_matches() {
    let mut e = engine(FAKE_HTTP_ONLY, &["youtube.com"]);
    let req = b"GET / HTTP/1.1\r\nHost: www.youtube.com\r\n\r\n";
    let raw = tcp(req);
    let out = e.process_packet(&raw, true);
    let s = e.stats();
    assert_eq!(s.hosts_matched, 1);
    assert_eq!(s.payload_filtered, 0, "фильтр совпал — не считаем");
    assert!(s.packets_changed > 0, "fake должен примениться к HTTP");
    assert!(out.len() > 1 || out[0] != raw);
}

#[test]
fn engine_counts_filtered_split_on_http() {
    let strat = r#"{
        "version": 1, "id": "t", "name": "T",
        "actions": [{"split": {"positions": [{"offset": 3}],
                                "payload": "tls_client_hello"}}]
    }"#;
    let mut e = engine(strat, &["youtube.com"]);
    let raw = tcp(b"GET / HTTP/1.1\r\nHost: www.youtube.com\r\n\r\n");
    let out = e.process_packet(&raw, true);
    let s = e.stats();
    assert_eq!(s.payload_filtered, 1);
    assert_eq!(s.packets_changed, 0);
    assert_eq!(out, vec![raw]);
}

#[test]
fn engine_udp_filter_skips_stun_when_filter_is_quic() {
    let strat = r#"{
        "version": 1, "id": "t", "name": "T",
        "actions": [{"udp_fake": {"repeats": 6,
                                    "fooling": [{"ttl": 1}],
                                    "payload": "quic_initial"}}]
    }"#;
    let mut e = engine(strat, &["youtube.com"]);
    // Биндинг адреса: TCP ClientHello к тому же серверу.
    let _ = e.process_packet(&tcp(&client_hello("www.youtube.com")), true);
    assert!(e.stats().udp_bindings >= 1);

    // QUIC Initial проходит фильтр — udp-fake применяется.
    let _ = e.process_packet(&udp(QUIC), true);
    let s = e.stats();
    assert!(
        s.udp_desynced >= 1,
        "QUIC должен пройти фильтр quic_initial"
    );
    assert_eq!(s.payload_filtered, 0);

    // STUN не проходит фильтр quic_initial — пакет не трогаем.
    let before = e.stats().udp_desynced;
    let _ = e.process_packet(&udp(STUN), true);
    let s = e.stats();
    assert_eq!(s.payload_filtered, 1, "STUN отсеян фильтром");
    assert_eq!(s.udp_desynced, before, "udp_desynced не вырос");
}

#[test]
fn engine_udp_without_filter_processes_stun() {
    // Стратегия без payload-фильтра не меняет поведение UDP-пути.
    let strat = r#"{
        "version": 1, "id": "t", "name": "T",
        "actions": [{"udp_fake": {"repeats": 6,
                                    "fooling": [{"ttl": 1}]}}]
    }"#;
    let mut e = engine(strat, &["youtube.com"]);
    let _ = e.process_packet(&tcp(&client_hello("www.youtube.com")), true);
    let _ = e.process_packet(&udp(STUN), true);
    let s = e.stats();
    assert!(
        s.udp_desynced >= 1,
        "без фильтра STUN обрабатывается как раньше"
    );
    assert_eq!(s.payload_filtered, 0);
}
