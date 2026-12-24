//! wssize (медленный режим) и подмена SNI во фальшивом TLS.
//!
//! wssize применяется движком только к потокам, адрес сервера которых уже
//! связан с доменом из hostlist (та же привязка, что для UDP). «Холодный»
//! SYN не изменяется: занижать окно посторонних соединений нельзя.

use umbranet_dpi::{
    engine::Engine,
    strategy::Strategy,
    traffic::desync::{apply_desync, find_host_range, replace_tls_sni, DesyncPlan},
    traffic::filter::{HostList, IpSet},
    traffic::packet::parse_ip,
    traffic::wssize::{clamp_syn, clamp_window, compensate_window},
};

const CLIENT: [u8; 4] = [192, 0, 2, 1];
const SERVER: [u8; 4] = [203, 0, 113, 53];
const SPORT: u16 = 50000;

fn syn_packet() -> Vec<u8> {
    // IPv4 + TCP, SYN, окно 5840, опция window scale = 7 (MSS не обязателен).
    let opts = [0x03u8, 0x03, 0x07, 0x01]; // WS + NOP-паддинг
    let tcp_len = 20 + opts.len();
    let total = 20 + tcp_len;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&CLIENT);
    p[16..20].copy_from_slice(&SERVER);
    p[20..22].copy_from_slice(&SPORT.to_be_bytes());
    p[22..24].copy_from_slice(&443u16.to_be_bytes());
    p[20 + 12] = ((tcp_len / 4) as u8) << 4;
    p[20 + 13] = 0x02; // SYN
    p[20 + 14..20 + 16].copy_from_slice(&5840u16.to_be_bytes());
    p[20 + 20..].copy_from_slice(&opts);
    p
}

fn tcp_from(
    payload: &[u8],
    flags: u8,
    window: u16,
    src: [u8; 4],
    sport: u16,
    dst: [u8; 4],
    dport: u16,
) -> Vec<u8> {
    let mut p = vec![0u8; 40 + payload.len()];
    let len = p.len() as u16;
    p[0] = 0x45;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[32] = 5 << 4;
    p[33] = flags;
    p[34..36].copy_from_slice(&window.to_be_bytes());
    p[40..].copy_from_slice(payload);
    p
}

fn tcp_out(payload: &[u8], flags: u8, window: u16) -> Vec<u8> {
    tcp_from(payload, flags, window, CLIENT, SPORT, SERVER, 443)
}

fn tcp_in(payload: &[u8], flags: u8, window: u16) -> Vec<u8> {
    tcp_from(payload, flags, window, SERVER, 443, CLIENT, SPORT)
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

fn strategy_json(actions: &str) -> Strategy {
    Strategy::from_json(&format!(
        r#"{{"version":1,"id":"t","name":"t","actions":[{actions}]}}"#
    ))
    .unwrap()
}

fn engine_with(actions: &str) -> Engine {
    Engine::new(
        strategy_json(actions),
        HostList::from_lines(["youtube.com", "googlevideo.com"]),
        IpSet::default(),
    )
}

fn bind_address(engine: &mut Engine) {
    let hello = tcp_out(&client_hello("www.youtube.com"), 0x18, 5840);
    let _ = engine.process_packet(&hello, true);
    assert_eq!(engine.stats().udp_bindings, 1);
}

fn be16(raw: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([raw[off], raw[off + 1]])
}

fn ip_header_checksum_ok(raw: &[u8]) -> bool {
    let ihl = ((raw[0] & 0x0f) as usize) * 4;
    let mut sum = 0u32;
    for i in (0..ihl).step_by(2) {
        sum += be16(raw, i) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

fn tcp_checksum_ok(raw: &[u8]) -> bool {
    let ihl = ((raw[0] & 0x0f) as usize) * 4;
    let mut sum = 0u32;
    for i in (12..20).step_by(2) {
        sum += be16(raw, i) as u32;
    }
    sum += 6u32 + (raw.len() - ihl) as u32;
    for i in (ihl..raw.len()).step_by(2) {
        if i + 1 < raw.len() {
            sum += be16(raw, i) as u32;
        } else {
            sum += (raw[i] as u32) << 8;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

#[test]
fn wssize_defaults_parse() {
    let s = strategy_json(r#"{"wssize":{}}"#);
    assert_eq!(s.wssize_config(), Some((1, 1)));
}

#[test]
fn wssize_explicit_values_parse() {
    let s = strategy_json(r#"{"wssize":{"wsize":512,"scale":3}}"#);
    assert_eq!(s.wssize_config(), Some((512, 3)));
}

#[test]
fn wssize_rejects_invalid() {
    assert!(Strategy::from_json(
        r#"{"version":1,"id":"t","name":"t","actions":[{"wssize":{"wsize":0}}]}"#
    )
    .is_err());
    assert!(Strategy::from_json(
        r#"{"version":1,"id":"t","name":"t","actions":[{"wssize":{"scale":15}}]}"#
    )
    .is_err());
    // 65536 не влезает в u16 — тоже ошибка разбора.
    assert!(Strategy::from_json(
        r#"{"version":1,"id":"t","name":"t","actions":[{"wssize":{"wsize":65536}}]}"#
    )
    .is_err());
}

#[test]
fn fake_sni_parses_and_validates() {
    let s = strategy_json(r#"{"fake":{"repeats":1,"fooling":[],"sni":"cdn.example.com"}}"#);
    match s.actions.first() {
        Some(umbranet_dpi::strategy::Action::Fake { sni, .. }) => {
            assert_eq!(sni.as_deref(), Some("cdn.example.com"));
        }
        other => panic!("не то действие: {other:?}"),
    }
    for bad in ["", "a..b.com", "exa mple.com", "-bad.com", "bad-.com", &"x".repeat(254)] {
        let json = format!(
            r#"{{"version":1,"id":"t","name":"t","actions":[{{"fake":{{"repeats":1,"fooling":[],"sni":"{bad}"}}}}]}}"#
        );
        assert!(Strategy::from_json(&json).is_err(), "sni {bad:?} должно быть отвергнуто");
    }
}

#[test]
fn sni_replacement_roundtrip_short_and_long() {
    for new_host in ["cdn.example.com", "a.very-long-subdomain-label.another-long-label-here.example.com", "x.io"] {
        let hello = client_hello("www.youtube.com");
        let out = replace_tls_sni(&hello, new_host).expect("ClientHello должен подменяться");
        let (start, end) = find_host_range(&out).expect("SNI должен находиться после подмены");
        assert_eq!(&out[start..end], new_host.as_bytes());
        // Длины record/handshake сходятся с фактическим размером.
        assert_eq!(be16(&out, 3) as usize + 5, out.len());
        assert_eq!(
            (u32::from_be_bytes([0, out[6], out[7], out[8]]) as usize) + 9,
            out.len()
        );
    }
}

#[test]
fn sni_replacement_rejects_non_tls() {
    assert!(replace_tls_sni(b"GET / HTTP/1.1\r\n\r\n", "cdn.example.com").is_none());
    assert!(replace_tls_sni(&[0x16, 0x03, 0x01], "cdn.example.com").is_none());
}

#[test]
fn fake_packet_carries_replaced_sni() {
    let raw = tcp_out(&client_hello("www.youtube.com"), 0x18, 5840);
    let plan = DesyncPlan {
        splits: Vec::new(),
        fake: true,
        fake_repeats: 1,
        fooling: Vec::new(),
        fake_payload: Vec::new(),
        tls_sni: Some("cdn.example.com".into()),
        ..DesyncPlan::default()
    };
    let out = apply_desync(&raw, &plan).unwrap();
    assert!(out.len() >= 2, "fake + оригинал");
    let fake_payload = parse_ip(&out[0]).unwrap().payload.to_vec();
    let (start, end) = find_host_range(&fake_payload).expect("SNI в fake");
    assert_eq!(&fake_payload[start..end], b"cdn.example.com");
    // Оригинал не подменяется.
    let orig_payload = parse_ip(&out[out.len() - 1]).unwrap().payload.to_vec();
    let (start, end) = find_host_range(&orig_payload).expect("SNI в оригинале");
    assert_eq!(&orig_payload[start..end], b"www.youtube.com");
}

#[test]
fn clamp_syn_reduces_window_and_scale_only() {
    let raw = syn_packet();
    let clamp = clamp_syn(&raw, 1, 1).expect("SYN должен разбираться");
    assert_eq!(clamp.syn_scale, Some(7));
    let p = &clamp.packet;
    assert_eq!(be16(p, 34), 1, "окно занижено до wsize");
    assert_eq!(p[42], 1, "scale уменьшен до 1");
    assert!(ip_header_checksum_ok(p));
    assert!(tcp_checksum_ok(p));
    // Повторное занижение ничего не завышает.
    let again = clamp_syn(p, 1, 1).unwrap();
    assert_eq!(be16(&again.packet, 34), 1);
}

#[test]
fn clamp_syn_never_increases_scale() {
    let raw = syn_packet();
    let clamp = clamp_syn(&raw, 5840, 9).expect("разбор");
    // scale 9 > 7: увеличение запрещено, остаётся 7.
    assert_eq!(clamp.syn_scale, Some(7));
    assert_eq!(clamp.packet[42], 7);
}

#[test]
fn clamp_window_reduces_only() {
    let small = tcp_out(b"data", 0x18, 1);
    assert!(clamp_window(&small, 1).is_none(), "окно уже меньше wsize");
    let big = tcp_out(b"data", 0x18, 5840);
    let out = clamp_window(&big, 1).expect("должно занизиться");
    assert_eq!(be16(&out, 34), 1);
    assert!(ip_header_checksum_ok(&out));
    assert!(tcp_checksum_ok(&out));
}

#[test]
fn compensate_window_multiplies_until_cap() {
    let ack = tcp_out(b"", 0x10, 10);
    let out = compensate_window(&ack, 64).expect("ACK компенсируется");
    assert_eq!(be16(&out, 34), 640);
    assert!(tcp_checksum_ok(&out));
    let ack2 = compensate_window(&out, 64).unwrap();
    assert_eq!(be16(&ack2, 34), 40960);
    let ack3 = compensate_window(&ack2, 64).unwrap();
    assert_eq!(be16(&ack3, 34), 65535, "потолок 65535");
    assert!(compensate_window(&ack3, 64).is_none(), "65535 не растёт");
    // SYN не компенсируется (нет ACK).
    let syn = syn_packet();
    assert!(compensate_window(&syn, 64).is_none());
    // Окно 0 не трогаем.
    let zero = tcp_out(b"", 0x10, 0);
    assert!(compensate_window(&zero, 64).is_none());
}

#[test]
fn cold_syn_is_untouched_until_binding() {
    let mut engine = engine_with(r#"{"wssize":{}}"#);
    let syn = syn_packet();
    assert_eq!(engine.process_packet(&syn, true), vec![syn.clone()]);
    assert_eq!(engine.stats().wssize_clamped, 0);
}

#[test]
fn wssize_lifecycle_clamp_cutoff_compensate() {
    let mut engine = engine_with(r#"{"wssize":{}}"#);
    // Привязываем адрес: ClientHello нужного домена уходит на SERVER.
    bind_address(&mut engine);

    // Новый SYN к тому же адресу: окно занижается, scale -> 1.
    let syn = syn_packet();
    let out = engine.process_packet(&syn, true);
    assert_eq!(out.len(), 1);
    let p = &out[0];
    assert_eq!(be16(p, 34), 1, "окно SYN занижено");
    assert_eq!(p[42], 1, "scale в опции занижен");
    assert!(ip_header_checksum_ok(p));
    assert!(tcp_checksum_ok(p));
    assert_eq!(engine.stats().wssize_clamped, 1);

    // Первый исходящий пакет с данными по новому потоку — ClientHello.
    let hello = tcp_out(&client_hello("www.youtube.com"), 0x18, 5840);
    let out = engine.process_packet(&hello, true);
    assert_eq!(be16(&out[0], 34), 1, "окно ClientHello занижено");

    // Входящий пакет с данными снимает занижение (cutoff).
    let server_data = tcp_in(b"server-hello-bytes", 0x18, 5840);
    assert_eq!(engine.process_packet(&server_data, false), vec![server_data.clone()]);

    // Чистый ACK после cutoff: окно компенсируется множителем 2^(7-1)=64.
    let ack = tcp_out(b"", 0x10, 10);
    let out = engine.process_packet(&ack, true);
    assert_eq!(be16(&out[0], 34), 640, "окно компенсировано x64");
    assert_eq!(engine.stats().wssize_compensated, 1);

    // Компенсация продолжается до потолка.
    let out = engine.process_packet(&tcp_out(b"", 0x10, 40960), true);
    assert_eq!(be16(&out[0], 34), 65535);
}

#[test]
fn wssize_does_not_slow_foreign_connections() {
    let mut engine = engine_with(r#"{"wssize":{}}"#);
    bind_address(&mut engine);
    // Чужая стратегия без привязки к адресу: wssize не применяется.
    let other_hello = tcp_from(&client_hello("example.org"), 0x18, 5840, CLIENT, 50002, [198, 51, 100, 7], 443);
    let _ = engine.process_packet(&other_hello, true);
    let foreign_syn = tcp_from(&[], 0x02, 5840, CLIENT, 50002, [198, 51, 100, 7], 443);
    assert_eq!(
        engine.process_packet(&foreign_syn, true),
        vec![foreign_syn.clone()]
    );
}

#[test]
fn wssize_scope_limits_to_scoped_domains() {
    // «Медленный режим YouTube»: wssize только для потоков на адреса, куда
    // ушёл scoped-домен (googlevideo.com), а не во все hostlist-адреса.
    let mut engine = engine_with(r#"{"wssize":{}}"#);
    engine.set_wssize_scope(Some(HostList::from_lines(["googlevideo.com"])));

    // Привязываем адрес через www.youtube.com: hostlist разрешает, но scope нет.
    let hello = tcp_out(&client_hello("www.youtube.com"), 0x18, 5840);
    let _ = engine.process_packet(&hello, true);
    assert_eq!(engine.stats().udp_bindings, 1, "адрес связан для UDP/TCP");

    // SYN к тому же адресу: wssize НЕ применяется (адрес не scoped).
    let syn = syn_packet();
    assert_eq!(
        engine.process_packet(&syn, true),
        vec![syn.clone()],
        "wssize не должен трогать адрес, связанный не-scoped доменом"
    );
    assert_eq!(engine.stats().wssize_clamped, 0);

    // Теперь привязываем второй адрес через googlevideo.com.
    const SERVER2: [u8; 4] = [203, 0, 113, 99];
    let scoped_hello = tcp_from(
        &client_hello("rr1---sn-abcd.googlevideo.com"),
        0x18,
        5840,
        CLIENT,
        50001,
        SERVER2,
        443,
    );
    let _ = engine.process_packet(&scoped_hello, true);
    assert_eq!(engine.stats().udp_bindings, 2, "googlevideo тоже связан");

    let scoped_syn = tcp_from(&[], 0x02, 5840, CLIENT, 50001, SERVER2, 443);
    let out = engine.process_packet(&scoped_syn, true);
    assert_eq!(out.len(), 1);
    assert_eq!(be16(&out[0], 34), 1, "SYN к googlevideo занижается");
    assert!(tcp_checksum_ok(&out[0]));
    assert_eq!(engine.stats().wssize_clamped, 1);

    // Адрес www.youtube.com по-прежнему не трогаем.
    let syn_again = syn_packet();
    assert_eq!(
        engine.process_packet(&syn_again, true),
        vec![syn_again.clone()]
    );
    assert_eq!(engine.stats().wssize_clamped, 1);
}

#[test]
fn session_plan_appends_wssize_when_scope_enabled() {
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };
    use umbranet_dpi::{store::Store, strategy::Strategy, traffic::filter::HostList as Scope};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "umbra-ws-scope-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).unwrap();
    let mut store = Store::open(&dir).unwrap();
    store.apply("add_domain", "googlevideo.com", true).unwrap();
    let strategy = Strategy::from_json(
        r#"{"version":1,"id":"t","name":"t","actions":[{"fake":{"repeats":1,"fooling":[]}}]}"#,
    )
    .unwrap();
    let plan = store
        .prepare_session(&strategy)
        .unwrap()
        .with_wssize_scope(Some(Scope::from_lines(["googlevideo.com"])));
    assert!(plan.strategy().wssize_config().is_none(), "снимок не мутируется");
    let engine = plan.make_offline_engine(None).unwrap();
    assert_eq!(engine.strategy.wssize_config(), Some((1, 1)));
    fs::remove_dir_all(dir).unwrap();
}
