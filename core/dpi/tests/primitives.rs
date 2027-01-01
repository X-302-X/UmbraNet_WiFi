//! Недостающие примитивы zapret2: udp_len, dht_dn, multidisorder,
//! tcpseg, http tamper (domcase/hostcase/methodeol/unixeol), tls_mod,
//! synack. Семантика сверена с zapret-antidpi.lua / protocol.c zapret2.

use umbranet_dpi::engine::Engine;
use umbranet_dpi::strategy::{Action, Strategy};
use umbranet_dpi::traffic::application::{classify_udp_payload, L7Payload};
use umbranet_dpi::traffic::checksum::verify_tcp;
use umbranet_dpi::traffic::desync::{
    apply_desync, apply_tls_mod_with_seed, find_host_range, resolve_split_positions,
    write_checksums, DesyncPlan, FakeGroupPlan, Fooling, SplitPos, TcpSegPlan, TlsModOptions,
};
use umbranet_dpi::traffic::filter::{HostList, IpSet};
use umbranet_dpi::traffic::http_tamper::{
    http_domcase, http_hostcase, http_methodeol, http_unixeol,
};
use umbranet_dpi::traffic::packet::{parse_ip, Protocol};
use umbranet_dpi::traffic::udp_desync::{apply_udp_len, dht_tamper, is_dht};

const CLIENT: [u8; 4] = [192, 0, 2, 1];
const SERVER: [u8; 4] = [203, 0, 113, 53];

fn be16(raw: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([raw[off], raw[off + 1]])
}

fn tcp_packet(payload: &[u8], flags: u8, seq: u32) -> Vec<u8> {
    let total = 40 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&CLIENT);
    p[16..20].copy_from_slice(&SERVER);
    p[20..22].copy_from_slice(&50000u16.to_be_bytes());
    p[22..24].copy_from_slice(&443u16.to_be_bytes());
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(&2000u32.to_be_bytes());
    p[32] = 5 << 4;
    p[33] = flags;
    p[34..36].copy_from_slice(&64240u16.to_be_bytes());
    p[40..].copy_from_slice(payload);
    write_checksums(&mut p, false, 20);
    p
}

fn udp_packet(payload: &[u8], dport: u16) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&CLIENT);
    p[16..20].copy_from_slice(&SERVER);
    p[20..22].copy_from_slice(&50000u16.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    // валидная контрольная сумма UDP (иначе движок сохраняет нулевую)
    fn sum_words(bytes: &[u8]) -> u64 {
        let mut s = 0u64;
        let mut i = 0;
        while i + 1 < bytes.len() {
            s += u16::from_be_bytes([bytes[i], bytes[i + 1]]) as u64;
            i += 2;
        }
        if i < bytes.len() {
            s += (bytes[i] as u64) << 8;
        }
        s
    }
    let udp_len = (8 + payload.len()) as u64;
    let mut sum = sum_words(&p[12..20]) + 17 + udp_len + sum_words(&p[20..]);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    let csum = if csum == 0 { 0xffff } else { csum };
    p[26..28].copy_from_slice(&csum.to_be_bytes());
    p
}

fn udp_checksum_ok(raw: &[u8]) -> bool {
    fn sum_words(bytes: &[u8]) -> u64 {
        let mut s = 0u64;
        let mut i = 0;
        while i + 1 < bytes.len() {
            s += u16::from_be_bytes([bytes[i], bytes[i + 1]]) as u64;
            i += 2;
        }
        if i < bytes.len() {
            s += (bytes[i] as u64) << 8;
        }
        s
    }
    let pseudo = sum_words(&raw[12..20]) + 17 + (raw.len() - 20) as u64;
    let mut total = pseudo + sum_words(&raw[20..]);
    while total >> 16 != 0 {
        total = (total & 0xffff) + (total >> 16);
    }
    total == 0xffff
}

fn strategy(actions: &str) -> Strategy {
    Strategy::from_json(&format!(
        r#"{{"version":1,"id":"t","name":"t","actions":[{actions}]}}"#
    ))
    .unwrap()
}

const HTTP: &[u8] = b"GET / HTTP/1.1\r\nHost: youtube.com\r\nUser-Agent: test-agent\r\nAccept: */*\r\n\r\n";

// ---------- udp_len ----------

#[test]
fn udp_len_grows_with_pattern_and_offset() {
    let raw = udp_packet(&[b'A'; 100], 443);
    let out = apply_udp_len(&raw, 4, None, None, &[1, 2, 3], 1).unwrap().unwrap();
    let p = parse_ip(&out).unwrap();
    assert_eq!(p.payload.len(), 104);
    assert_eq!(&p.payload[100..], &[2, 3, 1, 2]);
    assert_eq!(be16(&out, 2) as usize, out.len());
    assert_eq!(be16(&out, 24) as usize, 104 + 8);
    assert!(udp_checksum_ok(&out));
}

#[test]
fn udp_len_min_max_and_shrink_rules() {
    let raw = udp_packet(&[b'A'; 100], 443);
    assert!(apply_udp_len(&raw, 4, Some(101), None, &[], 0).unwrap().is_none());
    assert!(apply_udp_len(&raw, 4, None, Some(99), &[], 0).unwrap().is_none());
    assert!(apply_udp_len(&raw, 0, None, None, &[], 0).unwrap().is_none());
    // урезать в ноль нельзя
    assert!(apply_udp_len(&raw, -100, None, None, &[], 0).unwrap().is_none());
    let shrunk = apply_udp_len(&raw, -30, None, None, &[], 0).unwrap().unwrap();
    assert_eq!(parse_ip(&shrunk).unwrap().payload.len(), 70);
    assert!(udp_checksum_ok(&shrunk));
}

// ---------- dht_dn ----------

const DHT: &[u8] = b"d1:ad2:id20:12345678901234567890e1:q4:ping1:r20:abcdefghij0123456789e1:t2:ab1:y1:qe";

#[test]
fn dht_detect_and_tamper() {
    assert!(is_dht(DHT));
    assert_eq!(classify_udp_payload(DHT), L7Payload::Dht);
    assert!(!is_dht(b"d1:xx"));
    let out = dht_tamper(DHT, 3).unwrap();
    assert!(out.starts_with(b"d3:0001:x1:ad2:id"), "получилось: {:?}", &out[..20]);
    // хвост оригинала сохранён начиная со второго байта
    assert!(out.ends_with(&DHT[1..]));
    assert!(dht_tamper(b"hello world packet!", 3).is_none());
}

// ---------- http tamper ----------

#[test]
fn http_domcase_alternates_host_case() {
    let out = http_domcase(HTTP).unwrap();
    assert_eq!(out.len(), HTTP.len());
    let s = std::str::from_utf8(&out).unwrap();
    assert!(s.contains("Host: YoUtUbE.CoM"), "{s}");
    // НЕ http — не трогаем
    assert!(http_domcase(b"\x16\x03\x01junk").is_none());
}

#[test]
fn http_hostcase_replaces_spelling() {
    let out = http_hostcase(HTTP, b"hOsT").unwrap();
    let s = std::str::from_utf8(&out).unwrap();
    assert!(s.contains("\r\nhOsT: youtube.com"), "{s}");
    assert!(http_hostcase(HTTP, b"hostility").is_none());
}

#[test]
fn http_methodeol_moves_crlf_and_truncates_ua() {
    let out = http_methodeol(HTTP).unwrap();
    assert_eq!(out.len(), HTTP.len());
    assert!(out.starts_with(b"\r\nGET / HTTP/1.1\r\n"));
    let s = std::str::from_utf8(&out).unwrap();
    // последние два байта значения User-Agent отрезаны («test-agent» → «test-age»)
    assert!(s.contains("User-Agent: test-age\r\n"), "{s}");
}

#[test]
fn http_unixeol_converts_and_pads_ua() {
    let out = http_unixeol(HTTP).unwrap();
    assert_eq!(out.len(), HTTP.len());
    let head = &out[..out.len().min(200)];
    assert!(!head.windows(2).take(120).any(|w| w == b"\r\n"), "в заголовках остался CRLF");
    let s = std::str::from_utf8(&out).unwrap();
    assert!(s.starts_with("GET / HTTP/1.1\nHost: youtube.com\n"), "{s}");
    assert!(s.contains("User-Agent: test-agent"), "{s}");
    // пробелы-добивка: строка UA длиннее исходной ровно на число CRLF заголовков (5)
    let ua_line = s.lines().find(|l| l.starts_with("User-Agent:")).unwrap();
    assert!(ua_line.ends_with("   "), "UA: {ua_line:?}");
}

// ---------- multidisorder / tcpseg ----------

fn seg_payloads(packets: &[Vec<u8>]) -> Vec<(u32, Vec<u8>)> {
    packets
        .iter()
        .map(|p| {
            let parsed = parse_ip(p).unwrap();
            (parsed.tcp.unwrap().sequence, parsed.payload.to_vec())
        })
        .collect()
}

#[test]
fn multidisorder_overlaps_second_part_and_reverses() {
    let payload: Vec<u8> = (0u8..60).collect();
    let raw = tcp_packet(&payload, 0x18, 1000);
    let plan = DesyncPlan {
        splits: vec![SplitPos::Offset(10), SplitPos::Offset(25)],
        disorder: true,
        multidisorder: true,
        seq_overlap: Some(5),
        overlap_pattern: vec![0xEE; 5],
        ..Default::default()
    };
    let packets = apply_desync(&raw, &plan).unwrap();
    for p in &packets {
        assert!(verify_tcp(p).is_ok());
    }
    let segs = seg_payloads(&packets);
    assert_eq!(segs.len(), 3);
    // порядок отправки — обратный: третья часть первой
    assert_eq!(segs[0].1, payload[25..].to_vec());
    // вторая (в середине отправки) — с перекрытием 0xEE в начале и seq-5
    assert_eq!(segs[1].0, 1000 + 10 - 5);
    assert_eq!(&segs[1].1[..5], &[0xEE; 5]);
    assert_eq!(segs[1].1[5..], payload[10..25].to_vec());
    // первая часть — без перекрытия, seq исходный
    assert_eq!(segs[2].0, 1000);
    assert_eq!(segs[2].1, payload[..10].to_vec());
}

#[test]
fn tcpseg_sends_duplicate_range_before_real() {
    let payload: Vec<u8> = (0u8..40).collect();
    let raw = tcp_packet(&payload, 0x18, 5000);
    let plan = DesyncPlan {
        tcpseg: Some(TcpSegPlan {
            from: SplitPos::Offset(5),
            to: Some(SplitPos::Offset(12)),
            seqovl: 3,
            pattern: vec![0xAA],
            fooling: vec![Fooling::Ttl(2)],
        }),
        ..Default::default()
    };
    let packets = apply_desync(&raw, &plan).unwrap();
    assert_eq!(packets.len(), 2, "дубликат + настоящий пакет");
    assert_eq!(packets[0][8], 2, "fooling ttl у дубликата");
    let segs = seg_payloads(&packets);
    assert_eq!(segs[0].0, 5000 + 5 - 3);
    assert_eq!(&segs[0].1[..3], &[0xAA; 3]);
    assert_eq!(segs[0].1[3..], payload[5..12].to_vec());
    assert_eq!(segs[1].1, payload);
    assert!(verify_tcp(&packets[0]).is_ok());
}

// ---------- tls_mod ----------

fn client_hello(host: &str, session_id: &[u8]) -> Vec<u8> {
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
    body.extend_from_slice(&[7u8; 32]);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut hs = vec![0x01];
    hs.push(((body.len() >> 16) & 0xff) as u8);
    hs.push(((body.len() >> 8) & 0xff) as u8);
    hs.push((body.len() & 0xff) as u8);
    hs.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

#[test]
fn tls_mod_rnd_and_dupsid() {
    let hello = client_hello("www.youtube.com", &[1, 2, 3, 4]);
    let rnd = apply_tls_mod_with_seed(
        &hello,
        &TlsModOptions { rnd: true, ..Default::default() },
        Some(&hello),
        42,
    )
    .unwrap();
    assert_ne!(&rnd[11..43], &hello[11..43], "random изменился");
    assert_ne!(&rnd[44..48], &hello[44..48], "session id изменился");

    let dup = apply_tls_mod_with_seed(
        &hello,
        &TlsModOptions { rnd: true, dupsid: true, ..Default::default() },
        Some(&hello),
        42,
    )
    .unwrap();
    assert_ne!(&dup[11..43], &hello[11..43]);
    assert_eq!(&dup[44..48], &[1, 2, 3, 4], "dupsid вернул настоящий session id");
}

#[test]
fn tls_mod_sni_and_rndsni() {
    let hello = client_hello("www.youtube.com", &[9; 4]);
    let replaced = apply_tls_mod_with_seed(
        &hello,
        &TlsModOptions { sni: Some("cdn.example.org".into()), ..Default::default() },
        None,
        1,
    )
    .unwrap();
    let (s, e) = find_host_range(&replaced).unwrap();
    assert_eq!(&replaced[s..e], b"cdn.example.org");
    assert_eq!(be16(&replaced, 3) as usize + 5, replaced.len());

    let rndsni = apply_tls_mod_with_seed(
        &hello,
        &TlsModOptions { rndsni: true, ..Default::default() },
        None,
        7,
    )
    .unwrap();
    assert_eq!(rndsni.len(), hello.len());
    let (s, e) = find_host_range(&rndsni).unwrap();
    let name = &rndsni[s..e];
    assert_eq!(name.len(), "www.youtube.com".len());
    assert_eq!(name[name.len() - 4], b'.');
    assert!(name.iter().all(|b| b.is_ascii_lowercase() || *b == b'.' || b.is_ascii_digit()));
}

#[test]
fn tls_mod_padencap_increases_lengths() {
    let hello = client_hello("www.youtube.com", &[5; 4]);
    let out = apply_tls_mod_with_seed(
        &hello,
        &TlsModOptions { padencap: true, ..Default::default() },
        Some(&hello),
        3,
    )
    .unwrap();
    let ref_len = hello.len();
    // padding extension добавлен в конец (+4), все длины выросли на ref_len
    assert_eq!(out.len(), hello.len() + 4);
    assert_eq!(be16(&out, 3) as usize, be16(&hello, 3) as usize + 4 + ref_len);
    assert_eq!(&out[out.len() - 4..out.len() - 2], &[0, 21]);
    assert_eq!(be16(&out, out.len() - 2) as usize, ref_len);
}

#[test]
fn fake_with_tls_mod_keeps_original_hello() {
    let hello = client_hello("www.youtube.com", &[3; 4]);
    let raw = tcp_packet(&hello, 0x18, 7000);
    let plan = DesyncPlan {
        splits: Vec::new(),
        fake: true,
        fake_repeats: 1,
        fooling: vec![Fooling::Ttl(1)],
        tls_mod: Some(TlsModOptions { rndsni: true, rnd: true, ..Default::default() }),
        ..Default::default()
    };
    let packets = apply_desync(&raw, &plan).unwrap();
    assert_eq!(packets.len(), 2);
    let fake_payload = parse_ip(&packets[0]).unwrap().payload.to_vec();
    let (s, e) = find_host_range(&fake_payload).unwrap();
    assert_ne!(&fake_payload[s..e], b"www.youtube.com");
    assert_ne!(&fake_payload[11..43], &hello[11..43]);
    let orig_payload = parse_ip(&packets[1]).unwrap().payload.to_vec();
    assert_eq!(orig_payload, hello, "настоящий ClientHello не меняется");
}

// ---------- strategy parse / validation ----------

#[test]
fn new_actions_parse_and_validate() {
    let s = strategy(
        r#"{"udp_len":{"increment":32,"min":1200,"max":1300}},
           {"multidisorder":{"positions":["sld"],"seqovl":600}},
           {"tcp_seg":{"from":{"offset":1},"seqovl":10}},
           {"http_domcase":{}},
           {"http_hostcase":{"spell":"hOsT"}},
           {"http_methodeol":{}},
           {"http_unixeol":{}},
           {"synack":{}},
           {"dht_dn":{"dn":3}},
           {"fake":{"repeats":1,"tls_mod":{"rnd":true,"sni":"cdn.example.com"}}}"#,
    );
    assert!(matches!(s.actions[0], Action::UdpLen { increment: 32, .. }));
    assert!(s.has_synack());
    assert!(s.has_http_mod());
    assert_eq!(s.dht_dn_config().map(|(dn, _)| dn), Some(3));
    assert_eq!(s.udp_len_config().map(|(i, _, _, _, _, _)| i), Some(32));
    // udp_len/dht_dn отключают скрытый дефолт udp_fake
    assert!(s.udp_explicitly_configured());

    for bad in [
        r#"{"http_hostcase":{"spell":"toolong"}}"#,
        r#"{"dht_dn":{"dn":0}}"#,
        r#"{"udp_len":{"increment":9999}}"#,
        r#"{"udp_len":{"increment":1,"min":10,"max":5}}"#,
        r#"{"udp_len":{"increment":1,"pattern":"no-such-blob.bin"}}"#,
        r#"{"fake":{"tls_mod":{"sni":"-bad.com"}}}"#,
    ] {
        assert!(Strategy::from_json(&format!(
            r#"{{"version":1,"id":"t","name":"t","actions":[{bad}]}}"#
        ))
        .is_err(), "должно отвергаться: {bad}");
    }
}

#[test]
fn bundled_universal_prims_preset_parses() {
    let s = Strategy::from_json(include_str!("../../../strtegs_Uz/universal-prims.json")).unwrap();
    assert_eq!(s.id, "universal-prims");
    assert!(s.has_http_mod());
    assert_eq!(s.udp_len_config().map(|(i, _, _, _, _, _)| i), Some(32));
    assert_eq!(s.dht_dn_config().map(|(dn, _)| dn), Some(3));
}

#[test]
fn marker_deltas_resolve_against_sld_and_endhost() {
    let hello = client_hello("www.youtube.com", &[0; 4]);
    let (hs, he) = find_host_range(&hello).unwrap();
    // www.youtube.com: SLD = "youtube" начинается с hs+4, его середина — hs+7.
    let cuts = resolve_split_positions(
        &hello,
        &[
            SplitPos::SldStart,
            SplitPos::SldStartPlus(3),
            SplitPos::MidSldPlus(2),
            SplitPos::EndHostMinus(1),
        ],
    );
    assert_eq!(cuts, vec![hs + 4, hs + 7, hs + 9, he - 1]);
    // Старый маркер sld движка (середина всего hostname) не изменился.
    assert_eq!(
        resolve_split_positions(&hello, &[SplitPos::Sld]),
        vec![hs + (he - hs) / 2]
    );
    assert_eq!(
        resolve_split_positions(&hello, &[SplitPos::SldPlus(1)]),
        vec![hs + (he - hs) / 2 + 1]
    );
}

#[test]
fn fake_bad_ack_and_ip_id_zero() {
    let raw = tcp_packet(b"hello world from client", 0x18, 1000);
    let plan = DesyncPlan {
        splits: vec![SplitPos::Offset(5)],
        fake: true,
        fake_repeats: 1,
        fooling: vec![
            Fooling::BadSeq(-10000),
            Fooling::BadAck(-66000),
            Fooling::IpIdZero,
        ],
        ..Default::default()
    };
    let out = apply_desync(&raw, &plan).unwrap();
    assert!(out.len() >= 3, "fake + два сегмента");
    let fake = &out[0];
    let tcp = parse_ip(fake).unwrap().tcp.unwrap();
    assert_eq!(tcp.sequence, 1000u32.wrapping_sub(10000));
    assert_eq!(tcp.acknowledgment, 2000u32.wrapping_sub(66000));
    assert_eq!(&fake[4..6], &[0, 0], "IPv4 ID fake обнулён");
    assert!(verify_tcp(fake).is_ok(), "чексуммы пересчитаны");
}

#[test]
fn extra_fakes_chain_zero4_then_tls_mod_copy() {
    let plan = DesyncPlan {
        splits: vec![SplitPos::Offset(5)],
        fake: true,
        fake_repeats: 2,
        fake_payload: vec![0u8; 4],
        fooling: vec![Fooling::BadSeq(-10000)],
        extra_fakes: vec![FakeGroupPlan {
            payload: Vec::new(),
            repeats: 1,
            fooling: vec![Fooling::BadAck(-66000)],
            tls_mod: Some(TlsModOptions {
                rnd: true,
                dupsid: true,
                sni: Some("www.google.com".to_string()),
                ..Default::default()
            }),
            sni: None,
        }],
        ..Default::default()
    };
    let hello = client_hello("www.youtube.com", &[7u8; 4]);
    let raw = tcp_packet(&hello, 0x18, 5000);
    let out = apply_desync(&raw, &plan).unwrap();
    // zero4 x2, tls_mod-копия x1, затем сегменты оригинала.
    assert_eq!(parse_ip(&out[0]).unwrap().payload, &[0u8; 4]);
    assert_eq!(parse_ip(&out[1]).unwrap().payload, &[0u8; 4]);
    let modded = parse_ip(&out[2]).unwrap().payload;
    let (s, e) = find_host_range(modded).unwrap();
    assert_eq!(&modded[s..e], b"www.google.com");
    assert_ne!(&modded[11..43], &hello[11..43], "rnd поменял random");
    for p in &out {
        assert!(verify_tcp(p).is_ok());
    }
}

#[test]
fn bundled_universal_alt11_preset_plan_and_packets() {
    let s = Strategy::from_json(include_str!("../../../strtegs_Uz/universal-alt11.json")).unwrap();
    assert_eq!(s.id, "universal-alt11");
    let plan = s
        .to_desync_plan_for_port_with_payload(None, 443, L7Payload::TlsClientHello)
        .unwrap();
    assert_eq!(plan.fake_payload, vec![0u8; 4], "первая группа — zero4");
    assert_eq!(plan.fake_repeats, 7);
    assert!(plan.ip_id_zero);
    assert_eq!(plan.extra_fakes.len(), 1);
    assert_eq!(plan.extra_fakes[0].repeats, 6);
    let tm = plan.extra_fakes[0].tls_mod.as_ref().unwrap();
    assert!(tm.rnd && tm.dupsid);
    assert_eq!(tm.sni.as_deref(), Some("www.google.com"));
    assert_eq!(plan.seq_overlap, Some(600));
    assert!(!plan.overlap_pattern.is_empty());

    let hello = client_hello("www.youtube.com", &[1u8; 4]);
    let raw = tcp_packet(&hello, 0x18, 9000);
    let out = apply_desync(&raw, &plan).unwrap();
    // 7 zero4 + 6 tls_mod + 4 сегмента multisplit.
    assert_eq!(out.len(), 17);
    for p in &out {
        assert!(verify_tcp(p).is_ok());
    }
    assert_eq!(parse_ip(&out[0]).unwrap().payload, &[0u8; 4]);
    assert_eq!(&out[0][4..6], &[0, 0], "fake ip_id=zero");
    // Последний сегмент — хвост оригинала после endhost-1.
    let (hs, he) = find_host_range(&hello).unwrap();
    let segs = seg_payloads(&out[13..]);
    assert_eq!(segs.len(), 4);
    assert_eq!(segs[3].1, hello[he - 1..].to_vec());
    // Первый сегмент: seqovl-образец + оригинал до начала SLD.
    assert_eq!(segs[0].0, 9000 - 600);
    assert_eq!(&segs[0].1[600..], &hello[..hs + 4]);
}

#[test]
fn bundled_universal_general_preset_parses() {
    let s =
        Strategy::from_json(include_str!("../../../strtegs_Uz/universal-general.json")).unwrap();
    assert_eq!(s.id, "universal-general");
    let plan = s
        .to_desync_plan_for_port_with_payload(None, 443, L7Payload::TlsClientHello)
        .unwrap();
    assert_eq!(plan.seq_overlap, Some(681));
    assert_eq!(plan.splits, vec![SplitPos::Offset(1)]);
    assert!(s.udp_fake().is_some());
    assert_eq!(s.udp_len_config().map(|(i, _, _, _, _, _)| i), Some(32));
}

#[test]
fn fake_unknown_blob_is_rejected() {
    assert!(Strategy::from_json(
        r#"{"version":1,"id":"t","name":"t","actions":[{"fake":{"blob":"no-such-blob"}}]}"#
    )
    .is_err());
}

// ---------- engine ----------

fn engine(actions: &str) -> Engine {
    Engine::new(
        strategy(actions),
        HostList::from_lines(["youtube.com"]),
        IpSet::default(),
    )
}

#[test]
fn engine_http_tamper_only_for_hostlisted_host() {
    let mut e = engine(r#"{"http_hostcase":{"spell":"hOsT"}},{"http_domcase":{}}"#);
    let http: &[u8] = b"GET / HTTP/1.1\r\nHost: youtube.com\r\nUser-Agent: a\r\n\r\n";
    let out = e.process_packet(&tcp_packet(http, 0x18, 100), true);
    let s = std::str::from_utf8(parse_ip(&out[0]).unwrap().payload).unwrap();
    assert!(s.contains("hOsT: YoUtUbE.CoM"), "{s}");
    assert_eq!(e.stats().http_tampered, 1);

    // чужой домен — без изменений
    let mut e2 = engine(r#"{"http_domcase":{}}"#);
    let http2: &[u8] = b"GET / HTTP/1.1\r\nHost: example.org\r\nUser-Agent: a\r\n\r\n";
    let out2 = e2.process_packet(&tcp_packet(http2, 0x18, 100), true);
    assert_eq!(parse_ip(&out2[0]).unwrap().payload, http2);
    assert_eq!(e2.stats().http_tampered, 0);
}

#[test]
fn engine_synack_prepends_synack_copy() {
    let mut e = engine(r#"{"synack":{}}"#);
    let syn = tcp_packet(&[], 0x02, 4242);
    let out = e.process_packet(&syn, true);
    assert_eq!(out.len(), 2);
    assert_eq!(parse_ip(&out[0]).unwrap().tcp.unwrap().flags & 0x3f, 0x12);
    assert_eq!(parse_ip(&out[1]).unwrap().tcp.unwrap().flags & 0x3f, 0x02);
    assert!(verify_tcp(&out[0]).is_ok());
    assert_eq!(e.stats().synack_sent, 1);
}

#[test]
fn engine_udp_len_after_binding() {
    let mut e = engine(r#"{"udp_len":{"increment":32,"min":1200,"max":1300}}"#);
    // привязка адреса по TCP ClientHello
    let hello = client_hello("www.youtube.com", &[0; 4]);
    let _ = e.process_packet(&tcp_packet(&hello, 0x18, 100), true);
    let udp = udp_packet(&[b'A'; 1200], 443);
    let out = e.process_packet(&udp, true);
    assert_eq!(out.len(), 1);
    assert_eq!(parse_ip(&out[0]).unwrap().payload.len(), 1232);
    assert_eq!(e.stats().udp_len_applied, 1);
    // ниже min — без изменений
    let small = udp_packet(&[b'A'; 100], 443);
    let out2 = e.process_packet(&small, true);
    assert_eq!(parse_ip(&out2[0]).unwrap().payload.len(), 100);
}

#[test]
fn engine_dht_dn_without_binding() {
    let mut e = engine(r#"{"dht_dn":{"dn":3}}"#);
    let out = e.process_packet(&udp_packet(DHT, 6881), true);
    assert_eq!(out.len(), 1);
    let payload = parse_ip(&out[0]).unwrap().payload;
    assert!(payload.starts_with(b"d3:0001:x1:ad"), "{payload:?}");
    assert!(udp_checksum_ok(&out[0]));
    assert_eq!(e.stats().dht_applied, 1);
    assert_eq!(parse_ip(&out[0]).unwrap().protocol, Protocol::Udp);
}
