//! TCP-техники zapret2, добавленные к движку:
//! `syndata`, `synack_split`, `oob`, `fakeddisorder`, `hostfakesplit`.

use umbranet_dpi::engine::Engine;
use umbranet_dpi::strategy::Strategy;
use umbranet_dpi::traffic::desync::{
    apply_desync, DesyncPlan, Fooling, HostFakeSplitPlan, SplitPos,
};
use umbranet_dpi::traffic::filter::{HostList, IpSet};

const IP_LEN: usize = 20;
const TCP_LEN: usize = 20;

fn tcp_packet_seq(payload: &[u8], flags: u8, seq: u32, src_port: u16, dst_port: u16, src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
    let mut p = vec![0u8; IP_LEN + TCP_LEN + payload.len()];
    let total = p.len() as u16;
    p[0] = 0x45;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&src_port.to_be_bytes());
    p[22..24].copy_from_slice(&dst_port.to_be_bytes());
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[32] = 5 << 4;
    p[33] = flags;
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

fn outbound_client(payload: &[u8], flags: u8, seq: u32) -> Vec<u8> {
    tcp_packet_seq(payload, flags, seq, 50000, 443, [192, 0, 2, 1], [203, 0, 113, 53])
}

fn inbound_server(payload: &[u8], flags: u8, ack: u32) -> Vec<u8> {
    let mut p = tcp_packet_seq(payload, flags, 4242, 443, 50000, [203, 0, 113, 53], [192, 0, 2, 1]);
    p[28..32].copy_from_slice(&ack.to_be_bytes());
    p
}

fn engine(strategy_json: &str, domains: &[&str]) -> Engine {
    let strategy = Strategy::from_json(strategy_json).unwrap();
    Engine::new(
        strategy,
        HostList::from_lines(domains.iter().copied()),
        IpSet::default(),
    )
}

fn seq_of(pkt: &[u8]) -> u32 {
    u32::from_be_bytes([pkt[IP_LEN + 4], pkt[IP_LEN + 5], pkt[IP_LEN + 6], pkt[IP_LEN + 7]])
}

fn ack_of(pkt: &[u8]) -> u32 {
    u32::from_be_bytes([pkt[IP_LEN + 8], pkt[IP_LEN + 9], pkt[IP_LEN + 10], pkt[IP_LEN + 11]])
}

fn flags_of(pkt: &[u8]) -> u8 {
    pkt[IP_LEN + 13]
}

fn payload_of(pkt: &[u8]) -> Vec<u8> {
    let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    pkt[IP_LEN + TCP_LEN..total].to_vec()
}

fn ip_id_of(pkt: &[u8]) -> u16 {
    u16::from_be_bytes([pkt[4], pkt[5]])
}

// ---------- syndata ----------

#[test]
fn syndata_adds_default_16_zero_bytes() {
    let mut e = engine(
        r#"{"version":1,"id":"syndata","name":"Syndata","actions":[{"syndata":{}}]}"#,
        &["example.com"],
    );
    let syn = outbound_client(&[], 0x02, 1000);
    let out = e.process_packet(&syn, true);
    assert_eq!(out.len(), 1);
    assert_eq!(payload_of(&out[0]), vec![0u8; 16]);
    assert_eq!(flags_of(&out[0]) & 0x3f, 0x02, "флаги SYN сохраняются");
    assert_eq!(seq_of(&out[0]), 1000, "номер SYN не сдвигается");
    let total = u16::from_be_bytes([out[0][2], out[0][3]]) as usize;
    assert_eq!(total, out[0].len());
}

#[test]
fn syndata_with_fooling_marks_fake_ttl() {
    let mut e = engine(
        r#"{"version":1,"id":"syndata2","name":"Syndata","actions":[{"syndata":{"payload":[1,2,3],"fooling":[{"ttl":6}]}}]}"#,
        &["example.com"],
    );
    let syn = outbound_client(&[], 0x02, 1000);
    let out = e.process_packet(&syn, true);
    assert_eq!(payload_of(&out[0]), vec![1, 2, 3]);
    assert_eq!(out[0][8], 6, "TTL фейка подменён");
}

// ---------- synack_split ----------

#[test]
fn synack_split_syn_drops_ack_flag() {
    let mut e = engine(
        r#"{"version":1,"id":"sa","name":"SA","actions":[{"synack_split":{"mode":"syn"}}]}"#,
        &["example.com"],
    );
    let syn_ack = inbound_server(&[], 0x12, 1001);
    let out = e.process_packet(&syn_ack, false);
    assert_eq!(out.len(), 1);
    assert_eq!(flags_of(&out[0]) & 0x3f, 0x02);
}

#[test]
fn synack_split_synack_sends_syn_then_ack() {
    let mut e = engine(
        r#"{"version":1,"id":"sa","name":"SA","actions":[{"synack_split":{"mode":"synack"}}]}"#,
        &["example.com"],
    );
    let syn_ack = inbound_server(&[], 0x12, 1001);
    let out = e.process_packet(&syn_ack, false);
    assert_eq!(out.len(), 2);
    assert_eq!(flags_of(&out[0]) & 0x3f, 0x02);
    assert_eq!(flags_of(&out[1]) & 0x3f, 0x10);
}

#[test]
fn synack_split_acksyn_sends_ack_then_syn() {
    let mut e = engine(
        r#"{"version":1,"id":"sa","name":"SA","actions":[{"synack_split":{"mode":"acksyn"}}]}"#,
        &["example.com"],
    );
    let syn_ack = inbound_server(&[], 0x12, 1001);
    let out = e.process_packet(&syn_ack, false);
    assert_eq!(out.len(), 2);
    assert_eq!(flags_of(&out[0]) & 0x3f, 0x10);
    assert_eq!(flags_of(&out[1]) & 0x3f, 0x02);
}

#[test]
fn synack_split_does_not_touch_plain_inbound() {
    let mut e = engine(
        r#"{"version":1,"id":"sa","name":"SA","actions":[{"synack_split":{"mode":"acksyn"}}]}"#,
        &["example.com"],
    );
    let data = inbound_server(b"nope", 0x18, 1001);
    let out = e.process_packet(&data, false);
    assert_eq!(out, vec![data]);
}

// ---------- oob ----------

#[test]
fn oob_shifts_seq_on_syn_and_marks_flow() {
    let mut e = engine(
        r#"{"version":1,"id":"oob","name":"OOB","actions":[{"oob":{}}]}"#,
        &["example.com"],
    );
    let syn = outbound_client(&[], 0x02, 1000);
    let out = e.process_packet(&syn, true);
    assert_eq!(out.len(), 1);
    assert_eq!(seq_of(&out[0]), 999, "seq сдвинут на 1");
}

#[test]
fn oob_handshake_ack_is_also_shifted() {
    let mut e = engine(
        r#"{"version":1,"id":"oob","name":"OOB","actions":[{"oob":{}}]}"#,
        &["example.com"],
    );
    let syn = outbound_client(&[], 0x02, 1000);
    let _ = e.process_packet(&syn, true);
    let ack = outbound_client(&[], 0x10, 1001);
    let out = e.process_packet(&ack, true);
    assert_eq!(seq_of(&out[0]), 1000);
}

#[test]
fn oob_first_data_packet_gets_urg_byte() {
    let mut e = engine(
        r#"{"version":1,"id":"oob","name":"OOB","actions":[{"oob":{}}]}"#,
        &["example.com"],
    );
    let syn = outbound_client(&[], 0x02, 1000);
    let _ = e.process_packet(&syn, true);
    let ack = outbound_client(&[], 0x10, 1001);
    let _ = e.process_packet(&ack, true);
    let hello = client_hello("example.com");
    let data = outbound_client(&hello, 0x18, 1001);
    let out = e.process_packet(&data, true);
    assert_eq!(out.len(), 1);
    let packet = &out[0];
    assert_eq!(seq_of(packet), 1000, "seq первого пакета данных сдвинут на 1");
    assert_ne!(flags_of(packet) & 0x20, 0, "флаг URG установлен");
    let body = payload_of(packet);
    assert_eq!(body.len(), hello.len() + 1);
    assert_eq!(body[0], 0x00, "OOB-байт вставлен в начало");
    assert_eq!(&body[1..], &hello[..]);
    let urp = u16::from_be_bytes([packet[IP_LEN + 18], packet[IP_LEN + 19]]);
    assert_eq!(urp, 0, "по умолчанию (urp=b) urgent pointer равен 0");
}

#[test]
fn oob_inbound_ack_is_incremented() {
    let mut e = engine(
        r#"{"version":1,"id":"oob","name":"OOB","actions":[{"oob":{}}]}"#,
        &["example.com"],
    );
    let syn = outbound_client(&[], 0x02, 1000);
    let _ = e.process_packet(&syn, true);
    let inbound = inbound_server(&[], 0x10, 777);
    let out = e.process_packet(&inbound, false);
    assert_eq!(ack_of(&out[0]), 778, "входящий ack сдвинут на 1");
}

#[test]
fn oob_urg_at_end_when_urp_e() {
    let mut e = engine(
        r#"{"version":1,"id":"oob","name":"OOB","actions":[{"oob":{"urp":"e","byte":65}}]}"#,
        &["example.com"],
    );
    let syn = outbound_client(&[], 0x02, 1000);
    let _ = e.process_packet(&syn, true);
    let ack = outbound_client(&[], 0x10, 1001);
    let _ = e.process_packet(&ack, true);
    let hello = client_hello("example.com");
    let data = outbound_client(&hello, 0x18, 1001);
    let out = e.process_packet(&data, true);
    let body = payload_of(&out[0]);
    assert_eq!(body.len(), hello.len() + 1);
    assert_eq!(body[body.len() - 1], 65, "OOB-байт в конце");
    let urp = u16::from_be_bytes([out[0][IP_LEN + 18], out[0][IP_LEN + 19]]);
    assert_eq!(urp, (hello.len() + 1) as u16);
}

#[test]
fn oob_later_packets_are_not_shifted_twice() {
    let mut e = engine(
        r#"{"version":1,"id":"oob","name":"OOB","actions":[{"oob":{}}]}"#,
        &["example.com"],
    );
    let syn = outbound_client(&[], 0x02, 1000);
    let _ = e.process_packet(&syn, true);
    let ack = outbound_client(&[], 0x10, 1001);
    let _ = e.process_packet(&ack, true);
    let hello = client_hello("example.com");
    let data = outbound_client(&hello, 0x18, 1001);
    let _ = e.process_packet(&data, true);
    // Второй пакет с данными не должен сдвигаться повторно.
    let more = outbound_client(b"tail", 0x18, 1001 + 60);
    let out = e.process_packet(&more, true);
    assert_eq!(seq_of(&out[0]), 1001 + 60);
}

// ---------- fakeddisorder ----------

#[test]
fn fakeddisorder_sends_reversed_with_fake_wrap() {
    let raw = outbound_client(b"0123456789abcdefghij", 0x18, 1000);
    let mut plan = DesyncPlan {
        splits: vec![SplitPos::Offset(10)],
        fake_each_part: true,
        fake_each_part_reversed: true,
        seq_overlap: Some(3),
        ..Default::default()
    };
    plan.fake_repeats = 1;
    let out = apply_desync(&raw, &plan).unwrap();
    assert_eq!(out.len(), 6);
    // Порядок: FAKE2, REAL2, FAKE2, FAKE1, REAL1, FAKE1
    assert_eq!(payload_of(&out[0]), vec![0u8; 10]);
    assert_eq!(seq_of(&out[0]), 1010);
    let real2 = payload_of(&out[1]);
    assert_eq!(real2.len(), 13, "seqovl приклеивается к второй части");
    assert_eq!(&real2[3..], b"abcdefghij");
    assert_eq!(seq_of(&out[1]), 1010 - 3);
    assert_eq!(payload_of(&out[2]), vec![0u8; 10]);
    assert_eq!(payload_of(&out[3]), vec![0u8; 10]);
    assert_eq!(payload_of(&out[4]), b"0123456789");
    assert_eq!(seq_of(&out[4]), 1000);
    assert_eq!(payload_of(&out[5]), vec![0u8; 10]);
}

// ---------- hostfakesplit ----------

const HTTP: &[u8] = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";

fn host_fake_split_plan(opts: HostFakeSplitPlan) -> DesyncPlan {
    DesyncPlan {
        fake_repeats: 1,
        fooling: vec![Fooling::Ttl(6)],
        host_fake_split: Some(opts),
        ..Default::default()
    }
}

#[test]
fn hostfakesplit_wraps_host_with_genhost_fakes() {
    let raw = outbound_client(HTTP, 0x18, 1000);
    let host_start = HTTP.windows(11).position(|w| w == b"example.com").unwrap();
    let host_end = host_start + 11;
    let plan = host_fake_split_plan(HostFakeSplitPlan {
        host_template: Some("www.google.com".to_string()),
        midhost: None,
        disorder_after: None,
        nofake1: false,
        nofake2: false,
    });
    let out = apply_desync(&raw, &plan).unwrap();
    assert_eq!(out.len(), 5, "pre, fake1, host, fake2, tail");
    assert_eq!(payload_of(&out[0]), &HTTP[..host_start]);
    // genhost(len=11, "www.google.com") => правые 11 символов шаблона
    assert_eq!(payload_of(&out[1]), b".google.com");
    assert_eq!(seq_of(&out[1]), (1000 + host_start) as u32);
    assert_eq!(out[1][8], 6, "у подделки TTL подменён");
    assert_eq!(payload_of(&out[2]), b"example.com");
    assert_eq!(seq_of(&out[2]), (1000 + host_start) as u32);
    assert_eq!(out[2][8], 64, "настоящая часть без подмены TTL");
    assert_eq!(payload_of(&out[3]), b".google.com");
    assert_eq!(payload_of(&out[4]), &HTTP[host_end..]);
    assert_eq!(seq_of(&out[4]), (1000 + host_end) as u32);
}

#[test]
fn hostfakesplit_works_on_tls_client_hello() {
    let hello = client_hello("example.com");
    let raw = outbound_client(&hello, 0x18, 2000);
    let host_start = hello.windows(11).position(|w| w == b"example.com").unwrap();
    let plan = host_fake_split_plan(HostFakeSplitPlan {
        host_template: Some("www.google.com".to_string()),
        midhost: None,
        disorder_after: None,
        nofake1: false,
        nofake2: false,
    });
    let out = apply_desync(&raw, &plan).unwrap();
    // SNI в минимальном ClientHello стоит в самом конце, хвоста нет:
    // pre, fake1, host, fake2.
    assert_eq!(out.len(), 4);
    assert_eq!(payload_of(&out[1]), b".google.com");
    assert_eq!(payload_of(&out[2]), b"example.com");
    assert_eq!(seq_of(&out[2]), (2000 + host_start) as u32);
}

#[test]
fn hostfakesplit_midhost_splits_the_hostname() {
    let raw = outbound_client(HTTP, 0x18, 1000);
    let host_start = HTTP.windows(11).position(|w| w == b"example.com").unwrap();
    let plan = host_fake_split_plan(HostFakeSplitPlan {
        host_template: Some("www.google.com".to_string()),
        midhost: Some(SplitPos::Offset(host_start + 4)),
        disorder_after: None,
        nofake1: false,
        nofake2: false,
    });
    let out = apply_desync(&raw, &plan).unwrap();
    assert_eq!(out.len(), 6, "pre, fake1, host[..4], host[4..], fake2, tail");
    assert_eq!(payload_of(&out[2]), b"exam");
    assert_eq!(payload_of(&out[3]), b"ple.com");
    assert_eq!(seq_of(&out[3]), (1000 + host_start + 4) as u32);
}

#[test]
fn hostfakesplit_disorder_after_sends_tail_reversed() {
    let raw = outbound_client(HTTP, 0x18, 1000);
    let host_start = HTTP.windows(11).position(|w| w == b"example.com").unwrap();
    let host_end = host_start + 11;
    let last = HTTP.len() - 1;
    let plan = host_fake_split_plan(HostFakeSplitPlan {
        host_template: None,
        midhost: None,
        disorder_after: Some(SplitPos::Offset(last)),
        nofake1: true,
        nofake2: true,
    });
    let out = apply_desync(&raw, &plan).unwrap();
    assert_eq!(out.len(), 4, "pre, host, tail[last..], tail[..last]");
    assert_eq!(payload_of(&out[0]), &HTTP[..host_start]);
    assert_eq!(payload_of(&out[1]), b"example.com");
    assert_eq!(payload_of(&out[2]), &HTTP[last..]);
    assert_eq!(seq_of(&out[2]), (1000 + last) as u32);
    assert_eq!(payload_of(&out[3]), &HTTP[host_end..last]);
}

#[test]
fn hostfakesplit_ip_id_zero() {
    let raw = outbound_client(HTTP, 0x18, 1000);
    let mut plan = host_fake_split_plan(HostFakeSplitPlan {
        host_template: None,
        midhost: None,
        disorder_after: None,
        nofake1: false,
        nofake2: false,
    });
    plan.ip_id_zero = true;
    let out = apply_desync(&raw, &plan).unwrap();
    assert!(out.iter().all(|p| ip_id_of(p) == 0));
}

#[test]
fn hostfakesplit_without_host_returns_original() {
    let payload = b"opaque bytes without host";
    let raw = outbound_client(payload, 0x18, 1000);
    let plan = host_fake_split_plan(HostFakeSplitPlan {
        host_template: None,
        midhost: None,
        disorder_after: None,
        nofake1: false,
        nofake2: false,
    });
    let out = apply_desync(&raw, &plan).unwrap();
    assert_eq!(out, vec![raw]);
}

// ---------- стратегия → план ----------

#[test]
fn strategy_fake_ds_disorder_maps_to_reversed_plan() {
    let text = r#"{
        "version": 1,
        "id": "fdisorder",
        "name": "FakedDisorder",
        "actions": [
            { "fake_ds": {
                "positions": [{"offset": 10}],
                "bytes": 3,
                "repeats": 1,
                "fooling": [{"ttl": 1}],
                "disorder": true
            } }
        ]
    }"#;
    let strategy = Strategy::from_json(text).unwrap();
    let plan = strategy.to_desync_plan(None).unwrap();
    assert!(plan.fake_each_part);
    assert!(plan.fake_each_part_reversed);
    assert_eq!(plan.seq_overlap, Some(3));
}

#[test]
fn strategy_host_fake_split_builds_plan() {
    let text = r#"{
        "version": 1,
        "id": "hfs",
        "name": "HostFakeSplit",
        "actions": [
            { "host_fake_split": {
                "host": "www.google.com",
                "repeats": 2,
                "fooling": [{"ttl": 1}],
                "ip_id_zero": true
            } }
        ]
    }"#;
    let strategy = Strategy::from_json(text).unwrap();
    let plan = strategy.to_desync_plan(None).unwrap();
    let hfs = plan.host_fake_split.unwrap();
    assert_eq!(hfs.host_template.as_deref(), Some("www.google.com"));
    assert_eq!(plan.fake_repeats, 2);
    assert!(plan.ip_id_zero);
    assert_eq!(plan.fooling, vec![Fooling::Ttl(1)]);
}
