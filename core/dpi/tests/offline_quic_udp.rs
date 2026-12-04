use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
use aes::Aes128;
use aes_gcm::{
    aead::{AeadInPlace, KeyInit as AeadKeyInit},
    Aes128Gcm, Nonce,
};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use umbranet_dpi::{
    safety,
    store::Store,
    strategy::Strategy,
    traffic::{
        application::Evidence,
        classifier::Match,
        offline_quic_udp::{self as adapter, Error},
        quic_connections::{Config, Connections, Error as ConnError},
        udp_desync::build_fake_udp,
    },
};
const V1: &[u8] = include_bytes!("fixtures/uz1/quic_rfc9001_client_initial.bin");
const V2: &[u8] = include_bytes!("fixtures/uz1/quic_rfc9369_client_initial.bin");
const V4: &str = "4500001f007b000040118e1cc0000201c63364029c4001bb000bb142616263";
const V6: &str = "60000000000b114020010db800000000000000000000000120010db80000000000000000000000029c4001bb000b4205616263";
fn bytes(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|x| u8::from_str_radix(std::str::from_utf8(x).unwrap(), 16).unwrap())
        .collect()
}
fn packet(base: &str, payload: &[u8]) -> Vec<u8> {
    build_fake_udp(&bytes(base), &[], payload).unwrap()
}
fn table() -> Connections {
    Connections::new(Config::new(4, 4096, 10, 30, 5).unwrap())
}
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "umbra-offline-quic-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn strategy() -> Strategy {
    Strategy::from_json(r#"{"version":1,"id":"pass","name":"Pass","actions":["pass_through"]}"#)
        .unwrap()
}
fn reverse(raw: &[u8]) -> Vec<u8> {
    let mut p = raw.to_vec();
    let ipv6 = p[0] >> 4 == 6;
    let ip = if ipv6 { 40 } else { 20 };
    if ipv6 {
        for i in 0..16 {
            p.swap(8 + i, 24 + i);
        }
    } else {
        for i in 0..4 {
            p.swap(12 + i, 16 + i);
        }
    }
    p.swap(ip, ip + 2);
    p.swap(ip + 1, ip + 3);
    build_fake_udp(&p, &[], b"server response").unwrap()
}
#[test]
fn rfc_initial_ipv4_ipv6_yield_only_offline_candidate_and_frozen_snapshot() {
    let tmp = Temp::new();
    let mut store = Store::open(&tmp.0).unwrap();
    store.apply("add_domain", "example.com", true).unwrap();
    let plan = store.prepare_session(&strategy()).unwrap();
    store.apply("remove_domain", "example.com", false).unwrap();
    store.apply("add_domain", "other.example", true).unwrap();
    let other = store.prepare_session(&strategy()).unwrap();
    for (base, initial) in [(V4, V1), (V6, V2)] {
        let packet = packet(base, initial);
        let mut flows = table();
        let h = adapter::open(&mut flows, &packet, 1).unwrap();
        assert_eq!(
            adapter::evidence(&mut flows, &h, 1),
            Ok(Evidence::TlsServerName("example.com".into()))
        );
        assert_eq!(
            adapter::candidate(&plan, &mut flows, &h, 1),
            Ok(Match::Domain("example.com".into()))
        );
        assert_eq!(
            adapter::candidate(&other, &mut flows, &h, 1),
            Ok(Match::Unknown)
        );
        adapter::insert(&mut flows, &h, &packet, 2).unwrap();
        adapter::inbound(&mut flows, &h, &reverse(&packet), 3).unwrap();
        assert_eq!(
            adapter::candidate(&plan, &mut flows, &h, 3),
            Err(Error::Connection(ConnError::NotFound))
        );
    }
    assert!(safety::active_start_guard().is_ok()); // движок включён
    assert!(!safety::udp_target_verified());
}
#[test]
fn corruption_or_wrong_tuple_invalidates_session_and_existing_handles() {
    let good = packet(V4, V1);
    for altered in [
        {
            let mut p = good.clone();
            p[28] ^= 1;
            p
        },
        {
            let mut p = good.clone();
            p.push(0);
            p
        },
        {
            let mut p = good.clone();
            p[26..28].fill(0);
            p
        },
        good[..100].to_vec(),
        packet(V6, V1),
    ] {
        let mut flows = table();
        let h = adapter::open(&mut flows, &good, 1).unwrap();
        assert!(adapter::insert(&mut flows, &h, &altered, 2).is_err());
        assert_eq!(
            adapter::evidence(&mut flows, &h, 2),
            Err(Error::Connection(ConnError::Unavailable))
        );
    }
}
#[test]
fn incoming_response_retires_only_its_flow_but_invalid_initial_retires_flow() {
    let first = packet(V4, V1);
    let second = packet(V6, V1);
    let mut flows = table();
    let a = adapter::open(&mut flows, &first, 1).unwrap();
    let b = adapter::open(&mut flows, &second, 1).unwrap();
    adapter::inbound(&mut flows, &a, &reverse(&first), 2).unwrap();
    assert_eq!(
        adapter::evidence(&mut flows, &a, 2),
        Err(Error::Connection(ConnError::NotFound))
    );
    assert!(matches!(
        adapter::evidence(&mut flows, &b, 2),
        Ok(Evidence::TlsServerName(_))
    ));
    let mut bad = V1.to_vec();
    bad[40] ^= 1;
    let bad_packet = packet(V6, &bad);
    assert!(adapter::insert(&mut flows, &b, &bad_packet, 3).is_err());
    assert_eq!(
        adapter::evidence(&mut flows, &b, 3),
        Err(Error::Connection(ConnError::NotFound))
    );
}
#[test]
fn ambiguous_lengths_fragments_and_repeated_open_fail_closed() {
    let good = packet(V4, V1);
    for bad in [
        {
            let mut p = good.clone();
            p[6] |= 0x20;
            p
        },
        {
            let mut p = good.clone();
            p[0] = 0x46;
            p
        },
        {
            let mut p = good.clone();
            p[24..26].copy_from_slice(&8u16.to_be_bytes());
            p
        },
        {
            let mut p = good.clone();
            p[10] ^= 1;
            p
        },
    ] {
        let mut flows = table();
        let h = adapter::open(&mut flows, &good, 1).unwrap();
        assert!(adapter::insert(&mut flows, &h, &bad, 2).is_err());
        assert_eq!(
            adapter::evidence(&mut flows, &h, 2),
            Err(Error::Connection(ConnError::Unavailable))
        );
    }
    let mut flows = table();
    let h = adapter::open(&mut flows, &good, 1).unwrap();
    assert_eq!(
        adapter::open(&mut flows, &good, 2),
        Err(Error::Connection(ConnError::KeyBusy))
    );
    assert_eq!(
        adapter::evidence(&mut flows, &h, 2),
        Err(Error::Connection(ConnError::Unavailable))
    );
}
#[test]
fn never_panics_on_arbitrary_short_input() {
    let mut seed = 0x12345678u32;
    for len in 0..128 {
        for _ in 0..16 {
            let mut data = Vec::new();
            for _ in 0..len {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                data.push(seed as u8);
            }
            let copy = data.clone();
            let result = std::panic::catch_unwind(|| {
                let mut t = table();
                adapter::open(&mut t, &data, 1)
            });
            assert!(result.is_ok());
            assert_eq!(data, copy);
        }
    }
}

#[test]
fn ipv6_zero_checksum_extensions_and_mapped_address_are_rejected() {
    let good = packet(V6, V1);
    let mut zero = good.clone();
    zero[46..48].fill(0);
    let mut ext = good.clone();
    ext[6] = 0;
    let mut mapped = good.clone();
    mapped[8..24].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1]);
    let mapped = build_fake_udp(&mapped, &[], V1).unwrap();
    for bad in [zero, ext, mapped] {
        let mut flows = table();
        let h = adapter::open(&mut flows, &good, 1).unwrap();
        assert!(adapter::insert(&mut flows, &h, &bad, 2).is_err());
        assert_eq!(
            adapter::evidence(&mut flows, &h, 2),
            Err(Error::Connection(ConnError::Unavailable))
        );
    }
}

#[test]
fn coalescing_expiration_and_reversed_clock_do_not_leave_a_candidate() {
    let good = packet(V4, V1);
    let mut joined = V1.to_vec();
    joined.extend_from_slice(V2);
    let joined = packet(V4, &joined);
    let mut flows = table();
    let h = adapter::open(&mut flows, &good, 1).unwrap();
    assert_eq!(
        adapter::insert(&mut flows, &h, &joined, 2),
        Err(Error::Connection(ConnError::Coalesced))
    );
    assert_eq!(
        adapter::evidence(&mut flows, &h, 2),
        Err(Error::Connection(ConnError::NotFound))
    );
    let mut flows = table();
    let h = adapter::open(&mut flows, &good, 1).unwrap();
    assert_eq!(
        adapter::evidence(&mut flows, &h, 11),
        Err(Error::Connection(ConnError::NotFound))
    );
    let mut flows = table();
    let h = adapter::open(&mut flows, &good, 3).unwrap();
    assert_eq!(
        adapter::evidence(&mut flows, &h, 2),
        Err(Error::Connection(ConnError::ClockWentBackwards))
    );
    assert_eq!(
        adapter::evidence(&mut flows, &h, 3),
        Err(Error::Connection(ConnError::Unavailable))
    );
}

// Генератор тестового Initial v1 с публичными RFC 9001 A.1 ключами.
// Дополнительно проверяем эталонным RFC-вектором; сеть не используется.
fn var(n: usize) -> Vec<u8> {
    if n < 64 {
        vec![n as u8]
    } else {
        (0x4000u16 | n as u16).to_be_bytes().to_vec()
    }
}
fn frame(offset: usize, data: &[u8]) -> Vec<u8> {
    let mut v = vec![6];
    v.extend(var(offset));
    v.extend(var(data.len()));
    v.extend(data);
    v
}

// Независимая сборка синтетического Initial с RFC 9001 A.1 keys. Для самого
// RFC-примера проверяем побайтовое равенство с опубликованным эталоном.
fn initial(pn: u32, frames: &[u8]) -> Vec<u8> {
    initial_with_scid(pn, frames, &[])
}
fn initial_with_scid(pn: u32, frames: &[u8], scid: &[u8]) -> Vec<u8> {
    assert!(scid.len() <= 20);
    assert!(frames.len() <= 1162);
    let mut plain = frames.to_vec();
    plain.resize(1162, 0);
    let mut header = vec![
        0xc3, 0, 0, 0, 1, 8, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08,
    ];
    header.push(scid.len() as u8);
    header.extend_from_slice(scid);
    header.extend_from_slice(&[0, 0x44, 0x9e]);
    let pn_offset = header.len();
    header.extend_from_slice(&pn.to_be_bytes());
    let key = [
        0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2,
        0x2d,
    ];
    let hp = [
        0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed,
        0xd2,
    ];
    let mut iv = [
        0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c,
    ];
    for (a, b) in iv[4..].iter_mut().zip((pn as u64).to_be_bytes()) {
        *a ^= b;
    }
    <Aes128Gcm as AeadKeyInit>::new_from_slice(&key)
        .unwrap()
        .encrypt_in_place(Nonce::from_slice(&iv), &header, &mut plain)
        .unwrap();
    let mut block = aes::cipher::Block::<Aes128>::clone_from_slice(&plain[..16]);
    <Aes128 as BlockKeyInit>::new_from_slice(&hp)
        .unwrap()
        .encrypt_block(&mut block);
    header[0] ^= block[0] & 0x0f;
    for i in 0..4 {
        header[pn_offset + i] ^= block[1 + i];
    }
    header.extend_from_slice(&plain);
    header
}

// Минимальный синтетический ClientHello как CRYPTO stream без TLS record.
fn synthetic_hello(host: Option<&str>, ech: bool) -> Vec<u8> {
    let mut ext = Vec::new();
    if let Some(host) = host {
        let mut names = vec![0];
        names.extend_from_slice(&(host.len() as u16).to_be_bytes());
        names.extend_from_slice(host.as_bytes());
        let mut sni = (names.len() as u16).to_be_bytes().to_vec();
        sni.extend_from_slice(&names);
        ext.extend_from_slice(&[0, 0]);
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni);
    }
    if ech {
        ext.extend_from_slice(&[0xfe, 0x0d, 0, 1, 0]);
    }
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0; 32]);
    body.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let len = body.len() as u32;
    let mut h = vec![1, (len >> 16) as u8, (len >> 8) as u8, len as u8];
    h.extend_from_slice(&body);
    h
}

#[test]
fn rfc_hello_split_at_every_byte_both_orders_and_ip_versions() {
    use umbranet_dpi::traffic::quic_initial::open_client_initial;
    let initial_rfc = open_client_initial(V1, 0).unwrap();
    assert_eq!(initial(2, &initial_rfc.plaintext), V1); // публичный эталон
    let hello = &initial_rfc.plaintext[4..4 + 241];
    let tmp = Temp::new();
    let mut store = Store::open(&tmp.0).unwrap();
    store.apply("add_domain", "example.com", true).unwrap();
    let plan = store.prepare_session(&strategy()).unwrap();
    // Все внутренние границы и оба порядка: отсутствующий префикс не считается именем.
    for base in [V4, V6] {
        for cut in 1..hello.len() {
            let left = frame(0, &hello[..cut]);
            let right = frame(cut, &hello[cut..]);
            for (first, second) in [(&left, &right), (&right, &left)] {
                let p1 = packet(base, &initial(2, first));
                let p2 = packet(base, &initial(3, second));
                let mut t = table();
                let h = adapter::open(&mut t, &p1, 1).unwrap();
                assert_eq!(
                    adapter::evidence(&mut t, &h, 1),
                    Ok(Evidence::Unknown),
                    "base={base} cut={cut}"
                );
                assert_eq!(adapter::candidate(&plan, &mut t, &h, 1), Ok(Match::Unknown));
                adapter::insert(&mut t, &h, &p2, 2).unwrap();
                assert_eq!(
                    adapter::candidate(&plan, &mut t, &h, 2),
                    Ok(Match::Domain("example.com".into())),
                    "base={base} cut={cut}"
                );
            }
        }
    }
}

#[test]
fn ech_no_sni_wrong_type_and_unselected_name_are_never_targets() {
    let tmp = Temp::new();
    let mut store = Store::open(&tmp.0).unwrap();
    store.apply("add_domain", "example.com", true).unwrap();
    store.apply("add_process", "client.exe", true).unwrap();
    let plan = store.prepare_session(&strategy()).unwrap();
    let mut wrong_type = synthetic_hello(Some("example.com"), false);
    wrong_type[0] = 2;
    let mut malformed = synthetic_hello(Some("example.com"), false);
    // Некорректная длина TLS handshake означает, что данных недостаточно.
    malformed[3] = malformed[3].saturating_add(1);
    for (hello, expected) in [
        (
            synthetic_hello(Some("example.com"), true),
            Evidence::EncryptedClientHello,
        ),
        (synthetic_hello(None, false), Evidence::Unknown),
        (
            synthetic_hello(Some("other.example"), false),
            Evidence::TlsServerName("other.example".into()),
        ),
        (wrong_type, Evidence::Unknown),
        (malformed, Evidence::Unknown),
    ] {
        for base in [V4, V6] {
            let cut = hello.len() / 2;
            let p1 = packet(base, &initial(2, &frame(0, &hello[..cut])));
            let p2 = packet(base, &initial(3, &frame(cut, &hello[cut..])));
            let mut t = table();
            let h = adapter::open(&mut t, &p1, 1).unwrap();
            assert_eq!(adapter::candidate(&plan, &mut t, &h, 1), Ok(Match::Unknown));
            adapter::insert(&mut t, &h, &p2, 2).unwrap();
            assert_eq!(adapter::evidence(&mut t, &h, 2), Ok(expected.clone()));
            assert_eq!(adapter::candidate(&plan, &mut t, &h, 2), Ok(Match::Unknown));
        }
    }
}

#[test]
fn interleaved_flows_are_isolated_and_crypto_conflict_revokes_match() {
    use umbranet_dpi::traffic::quic_crypto::Error as CryptoError;
    let tmp = Temp::new();
    let mut store = Store::open(&tmp.0).unwrap();
    store.apply("add_domain", "example.com", true).unwrap();
    let plan = store.prepare_session(&strategy()).unwrap();
    let hello = synthetic_hello(Some("example.com"), false);
    let cut = hello.len() / 2;
    let mut t = table();
    let a = adapter::open(
        &mut t,
        &packet(V4, &initial(2, &frame(0, &hello[..cut]))),
        1,
    )
    .unwrap();
    let b = adapter::open(
        &mut t,
        &packet(V6, &initial(2, &frame(cut, &hello[cut..]))),
        1,
    )
    .unwrap();
    adapter::insert(
        &mut t,
        &a,
        &packet(V4, &initial(3, &frame(cut, &hello[cut..]))),
        2,
    )
    .unwrap();
    assert_eq!(
        adapter::candidate(&plan, &mut t, &a, 2),
        Ok(Match::Domain("example.com".into()))
    );
    assert_eq!(adapter::candidate(&plan, &mut t, &b, 2), Ok(Match::Unknown));
    adapter::insert(
        &mut t,
        &b,
        &packet(V6, &initial(3, &frame(0, &hello[..cut]))),
        3,
    )
    .unwrap();
    assert_eq!(
        adapter::candidate(&plan, &mut t, &b, 3),
        Ok(Match::Domain("example.com".into()))
    );
    let bad = packet(V4, &initial(4, &frame(0, b"X")));
    assert_eq!(
        adapter::insert(&mut t, &a, &bad, 4),
        Err(Error::Connection(ConnError::Crypto(
            CryptoError::ConflictingOverlap
        )))
    );
    assert_eq!(
        adapter::candidate(&plan, &mut t, &a, 4),
        Err(Error::Connection(ConnError::NotFound))
    );
    assert_eq!(
        adapter::candidate(&plan, &mut t, &b, 4),
        Ok(Match::Domain("example.com".into()))
    );
}

#[test]
fn known_loss_and_new_session_never_reuse_old_handle() {
    let tmp = Temp::new();
    let mut store = Store::open(&tmp.0).unwrap();
    store.apply("add_domain", "example.com", true).unwrap();
    let plan = store.prepare_session(&strategy()).unwrap();
    let good = packet(V4, V1);
    let mut old = table();
    let h = adapter::open(&mut old, &good, 1).unwrap();
    assert!(matches!(
        adapter::candidate(&plan, &mut old, &h, 1),
        Ok(Match::Domain(_))
    ));
    // Источник обязан сообщить о потере; модуль самостоятельно её не обнаруживает.
    old.invalidate();
    assert_eq!(
        adapter::candidate(&plan, &mut old, &h, 2),
        Err(Error::Connection(ConnError::Unavailable))
    );
    let mut fresh = table();
    let new_handle = adapter::open(&mut fresh, &good, 2).unwrap();
    assert_eq!(
        adapter::candidate(&plan, &mut fresh, &h, 2),
        Err(Error::Connection(ConnError::StaleToken))
    );
    assert!(matches!(
        adapter::candidate(&plan, &mut fresh, &new_handle, 2),
        Ok(Match::Domain(_))
    ));
    assert!(safety::active_start_guard().is_ok()); // движок включён
    assert!(!safety::udp_target_verified());
}

#[test]
fn all_ech_split_boundaries_keep_outer_sni_unselected() {
    let tmp = Temp::new();
    let mut store = Store::open(&tmp.0).unwrap();
    store.apply("add_domain", "example.com", true).unwrap();
    let plan = store.prepare_session(&strategy()).unwrap();
    let hello = synthetic_hello(Some("example.com"), true);
    for cut in 1..hello.len() {
        for base in [V4, V6] {
            let first = packet(base, &initial(2, &frame(0, &hello[..cut])));
            let second = packet(base, &initial(3, &frame(cut, &hello[cut..])));
            let mut t = table();
            let h = adapter::open(&mut t, &first, 1).unwrap();
            assert_eq!(
                adapter::candidate(&plan, &mut t, &h, 1),
                Ok(Match::Unknown),
                "cut={cut}"
            );
            adapter::insert(&mut t, &h, &second, 2).unwrap();
            assert_eq!(
                adapter::evidence(&mut t, &h, 2),
                Ok(Evidence::EncryptedClientHello)
            );
            assert_eq!(
                adapter::candidate(&plan, &mut t, &h, 2),
                Ok(Match::Unknown),
                "cut={cut}"
            );
        }
    }
}

#[test]
fn unsupported_crypto_frame_after_matching_initial_revokes_match() {
    use umbranet_dpi::traffic::quic_crypto::Error as CryptoError;
    let tmp = Temp::new();
    let mut store = Store::open(&tmp.0).unwrap();
    store.apply("add_domain", "example.com", true).unwrap();
    let plan = store.prepare_session(&strategy()).unwrap();
    for base in [V4, V6] {
        let mut t = table();
        let h = adapter::open(&mut t, &packet(base, V1), 1).unwrap();
        assert!(matches!(
            adapter::candidate(&plan, &mut t, &h, 1),
            Ok(Match::Domain(_))
        ));
        let p = packet(base, &initial(3, &[0x1c]));
        assert_eq!(
            adapter::insert(&mut t, &h, &p, 2),
            Err(Error::Connection(ConnError::Crypto(
                CryptoError::UnsupportedFrame
            )))
        );
        assert_eq!(
            adapter::candidate(&plan, &mut t, &h, 2),
            Err(Error::Connection(ConnError::NotFound))
        );
    }
}

fn routed_port(base: &str, payload: &[u8], local_port: u16, remote_port: u16) -> Vec<u8> {
    let mut p = bytes(base);
    let ip = if p[0] >> 4 == 6 { 40 } else { 20 };
    p[ip..ip + 2].copy_from_slice(&local_port.to_be_bytes());
    p[ip + 2..ip + 4].copy_from_slice(&remote_port.to_be_bytes());
    build_fake_udp(&p, &[], payload).unwrap()
}
fn tracked(
    o: umbranet_dpi::traffic::offline_quic_router::Observation,
) -> (adapter::Handle, Evidence) {
    use umbranet_dpi::traffic::offline_quic_router::Observation;
    match o {
        Observation::Tracked { handle, evidence } => (handle, evidence),
        _ => panic!("expected tracked"),
    }
}

#[test]
fn router_interleaves_flows_without_external_handle_selection() {
    use umbranet_dpi::traffic::offline_quic_router::{Direction, Observation, Router};
    let tmp = Temp::new();
    let mut store = Store::open(&tmp.0).unwrap();
    store.apply("add_domain", "example.com", true).unwrap();
    let plan = store.prepare_session(&strategy()).unwrap();
    let h = synthetic_hello(Some("example.com"), false);
    let cut = h.len() / 2;
    let first = initial(2, &frame(0, &h[..cut]));
    let tail = initial(3, &frame(cut, &h[cut..]));
    let other = initial(2, &frame(0, &synthetic_hello(Some("other.example"), false)));
    let ech = initial(2, &frame(0, &synthetic_hello(Some("example.com"), true)));
    let mut r = Router::new(Config::new(6, 4096, 10, 30, 5).unwrap());
    let (a, e) = tracked(
        r.observe(&routed_port(V4, &first, 40000, 443), Direction::Outbound, 1)
            .unwrap(),
    );
    assert_eq!(e, Evidence::Unknown);
    let (b, e) = tracked(
        r.observe(&routed_port(V4, &other, 40001, 443), Direction::Outbound, 2)
            .unwrap(),
    );
    assert_eq!(e, Evidence::TlsServerName("other.example".into()));
    let (c, e) = tracked(
        r.observe(&routed_port(V6, &ech, 40000, 443), Direction::Outbound, 3)
            .unwrap(),
    );
    assert_eq!(e, Evidence::EncryptedClientHello);
    assert_eq!(r.candidate(&plan, &a, 3), Ok(Match::Unknown));
    assert_eq!(r.candidate(&plan, &b, 3), Ok(Match::Unknown));
    assert_eq!(r.candidate(&plan, &c, 3), Ok(Match::Unknown));
    let (same, e) = tracked(
        r.observe(&routed_port(V4, &tail, 40000, 443), Direction::Outbound, 4)
            .unwrap(),
    );
    assert_eq!(a, same);
    assert_eq!(e, Evidence::TlsServerName("example.com".into()));
    assert_eq!(
        r.candidate(&plan, &a, 4),
        Ok(Match::Domain("example.com".into()))
    );
    assert_eq!(
        r.observe(
            &routed_port(V4, b"unrelated", 40002, 9999),
            Direction::Outbound,
            4
        ),
        Ok(Observation::Untracked)
    );
    assert_eq!(
        r.observe(
            &reverse(&routed_port(V4, b"none", 40002, 443)),
            Direction::Inbound,
            4
        ),
        Ok(Observation::Untracked)
    );
    assert_eq!(
        r.observe(
            &reverse(&routed_port(V4, &first, 40000, 443)),
            Direction::Inbound,
            5
        ),
        Ok(Observation::Retired)
    );
    assert_eq!(r.candidate(&plan, &a, 5), Ok(Match::Unknown));
    assert_eq!(r.candidate(&plan, &b, 5), Ok(Match::Unknown));
    assert_eq!(r.candidate(&plan, &c, 5), Ok(Match::Unknown));
    assert!(safety::active_start_guard().is_ok()); // движок включён
    assert!(!safety::udp_target_verified());
}

#[test]
fn router_conflict_revokes_only_matching_flow_and_does_not_mix_results() {
    use umbranet_dpi::traffic::offline_quic_router::{Direction, Error, Router};
    use umbranet_dpi::traffic::quic_crypto::Error as CryptoError;
    let tmp = Temp::new();
    let mut store = Store::open(&tmp.0).unwrap();
    store.apply("add_domain", "example.com", true).unwrap();
    let plan = store.prepare_session(&strategy()).unwrap();
    let hello = synthetic_hello(Some("example.com"), false);
    let good = initial(2, &frame(0, &hello));
    let mut r = Router::new(Config::new(4, 4096, 10, 30, 5).unwrap());
    let (a, _) = tracked(
        r.observe(&routed_port(V4, &good, 40000, 443), Direction::Outbound, 1)
            .unwrap(),
    );
    let (b, _) = tracked(
        r.observe(&routed_port(V4, &good, 40001, 443), Direction::Outbound, 1)
            .unwrap(),
    );
    let bad = initial(3, &frame(0, b"X"));
    assert_eq!(
        r.observe(&routed_port(V4, &bad, 40000, 443), Direction::Outbound, 2),
        Err(Error::Packet(adapter::Error::Connection(
            ConnError::Crypto(CryptoError::ConflictingOverlap)
        )))
    );
    assert_eq!(r.candidate(&plan, &a, 2), Ok(Match::Unknown));
    assert_eq!(
        r.candidate(&plan, &b, 2),
        Ok(Match::Domain("example.com".into()))
    );
}

#[test]
fn router_old_handle_stays_unknown_after_quarantine_and_new_session() {
    use umbranet_dpi::traffic::offline_quic_router::{Direction, Observation, Router};
    let tmp = Temp::new();
    let mut store = Store::open(&tmp.0).unwrap();
    store.apply("add_domain", "example.com", true).unwrap();
    let plan = store.prepare_session(&strategy()).unwrap();
    let p = packet(V4, V1);
    let mut r = Router::new(Config::new(4, 4096, 10, 30, 5).unwrap());
    let (old, _) = tracked(r.observe(&p, Direction::Outbound, 1).unwrap());
    assert_eq!(
        r.observe(&reverse(&p), Direction::Inbound, 2),
        Ok(Observation::Retired)
    );
    assert_eq!(r.candidate(&plan, &old, 2), Ok(Match::Unknown));
    let (new, _) = tracked(r.observe(&p, Direction::Outbound, 7).unwrap());
    assert_ne!(old, new);
    assert_eq!(r.candidate(&plan, &old, 7), Ok(Match::Unknown));
    assert_eq!(
        r.candidate(&plan, &new, 7),
        Ok(Match::Domain("example.com".into()))
    );
    let mut fresh = Router::new(Config::new(4, 4096, 10, 30, 5).unwrap());
    let (third, _) = tracked(fresh.observe(&p, Direction::Outbound, 7).unwrap());
    assert_ne!(new, third);
    assert_eq!(fresh.candidate(&plan, &new, 7), Ok(Match::Unknown));
    assert_eq!(
        fresh.candidate(&plan, &third, 7),
        Ok(Match::Domain("example.com".into()))
    );
    assert_eq!(fresh.candidate(&plan, &third, 17), Ok(Match::Unknown));
}

#[test]
fn router_invalid_packet_capacity_unknown_initial_and_loss_revoke_session() {
    use umbranet_dpi::traffic::offline_quic_router::{Direction, Error, Router};
    let tmp = Temp::new();
    let mut store = Store::open(&tmp.0).unwrap();
    store.apply("add_domain", "example.com", true).unwrap();
    let plan = store.prepare_session(&strategy()).unwrap();
    let good = packet(V4, V1);
    for mode in 0..4 {
        let mut r =
            Router::new(Config::new(if mode == 1 { 1 } else { 4 }, 4096, 10, 30, 5).unwrap());
        let (h, _) = tracked(r.observe(&good, Direction::Outbound, 1).unwrap());
        match mode {
            0 => {
                let mut broken = good.clone();
                broken[28] ^= 1;
                assert!(r.observe(&broken, Direction::Outbound, 2).is_err());
            }
            1 => {
                assert_eq!(
                    r.observe(&routed_port(V4, V1, 40001, 443), Direction::Outbound, 2),
                    Err(Error::Packet(adapter::Error::Connection(
                        ConnError::Capacity
                    )))
                );
            }
            2 => {
                assert!(r
                    .observe(
                        &routed_port(V4, b"not QUIC", 40001, 443),
                        Direction::Outbound,
                        2
                    )
                    .is_err());
            }
            _ => r.invalidate(),
        }
        assert_eq!(
            r.candidate(&plan, &h, 2),
            Err(Error::Table(ConnError::Unavailable))
        );
    }
}

#[test]
fn router_checks_clock_even_on_untracked_and_empty_state() {
    use umbranet_dpi::traffic::offline_quic_router::{Direction, Error, Observation, Router};
    let mut r = Router::new(Config::new(4, 4096, 10, 30, 5).unwrap());
    let untracked = routed_port(V4, b"other", 40000, 9999);
    assert_eq!(
        r.observe(&untracked, Direction::Outbound, 10),
        Ok(Observation::Untracked)
    );
    assert_eq!(
        r.observe(&untracked, Direction::Outbound, 9),
        Err(Error::Table(ConnError::ClockWentBackwards))
    );
    assert_eq!(
        r.observe(&packet(V4, V1), Direction::Outbound, 11),
        Err(Error::Table(ConnError::Unavailable))
    );
}

#[test]
fn router_retransmit_is_idempotent_but_conflicting_number_revokes_flow() {
    use umbranet_dpi::traffic::offline_quic_router::{Direction, Error, Router};
    let tmp = Temp::new();
    let mut store = Store::open(&tmp.0).unwrap();
    store.apply("add_domain", "example.com", true).unwrap();
    let plan = store.prepare_session(&strategy()).unwrap();
    let h = synthetic_hello(Some("example.com"), false);
    let p = packet(V4, &initial(2, &frame(0, &h)));
    let mut r = Router::new(Config::new(2, 4096, 10, 30, 5).unwrap());
    let (a, _) = tracked(r.observe(&p, Direction::Outbound, 1).unwrap());
    let (same, _) = tracked(r.observe(&p, Direction::Outbound, 2).unwrap());
    assert_eq!(a, same);
    assert_eq!(
        r.candidate(&plan, &a, 2),
        Ok(Match::Domain("example.com".into()))
    );
    let changed = packet(
        V4,
        &initial(2, &frame(0, &synthetic_hello(Some("other.example"), false))),
    );
    assert_eq!(
        r.observe(&changed, Direction::Outbound, 3),
        Err(Error::Packet(adapter::Error::Connection(
            ConnError::DuplicateNumber
        )))
    );
    assert_eq!(r.candidate(&plan, &a, 3), Ok(Match::Unknown));
}

#[test]
fn router_early_reuse_of_quarantined_tuple_fails_entire_session() {
    use umbranet_dpi::traffic::offline_quic_router::{Direction, Error, Observation, Router};
    let tmp = Temp::new();
    let mut store = Store::open(&tmp.0).unwrap();
    store.apply("add_domain", "example.com", true).unwrap();
    let plan = store.prepare_session(&strategy()).unwrap();
    let p = packet(V4, V1);
    let p2 = routed_port(V4, V1, 40001, 443);
    let mut r = Router::new(Config::new(4, 4096, 10, 30, 5).unwrap());
    let (a, _) = tracked(r.observe(&p, Direction::Outbound, 1).unwrap());
    let (b, _) = tracked(r.observe(&p2, Direction::Outbound, 1).unwrap());
    assert_eq!(
        r.observe(&reverse(&p), Direction::Inbound, 2),
        Ok(Observation::Retired)
    );
    assert_eq!(r.candidate(&plan, &a, 2), Ok(Match::Unknown));
    assert_eq!(
        r.observe(&p, Direction::Outbound, 3),
        Err(Error::Packet(adapter::Error::Connection(
            ConnError::KeyBusy
        )))
    );
    assert_eq!(
        r.candidate(&plan, &b, 3),
        Err(Error::Table(ConnError::Unavailable))
    );
}

const GOOGLE_QUIC: &[u8] = include_bytes!("fixtures/uz1/quic_initial_www_google_com.bin");
fn original_uz1() -> Strategy {
    Strategy::from_profile_json(include_str!("../../../strtegs_Uz/uz1.json")).unwrap()
}
fn uz1_session(domain: &str) -> umbranet_dpi::session_plan::SessionPlan {
    let tmp = Temp::new();
    let mut store = Store::open(&tmp.0).unwrap();
    store.apply("add_domain", domain, true).unwrap();
    store.prepare_session(&original_uz1()).unwrap()
}
fn model(domain: &str) -> umbranet_dpi::traffic::offline_uz1_quic::Model {
    umbranet_dpi::traffic::offline_uz1_quic::Model::new(
        uz1_session(domain),
        Config::new(8, 4096, 10, 30, 5).unwrap(),
        GOOGLE_QUIC,
    )
    .unwrap()
}
fn assert_uz1_model(
    candidate: &umbranet_dpi::traffic::synthetic_uz1_udp::Candidate,
    raw: &[u8],
    golden: &[u8],
) {
    use umbranet_dpi::{
        traffic::{packet::parse_ip, synthetic_uz1_udp::Part},
        uz1_plan::Asset,
    };
    assert_eq!(candidate.section_index, 0);
    assert_eq!(candidate.asset, Asset::GoogleQuic);
    assert_eq!(candidate.parts.len(), 12);
    for item in &candidate.parts[..11] {
        let Part::Fake(bytes) = item else {
            panic!("fake expected")
        };
        assert_eq!(bytes, golden);
        assert_eq!(parse_ip(bytes).unwrap().payload, GOOGLE_QUIC);
    }
    assert_eq!(candidate.parts[11], Part::Original(raw.to_vec()));
}

#[test]
fn offline_uz1_pipeline_builds_candidate_for_selected_rfc_v1_v2_only() {
    use umbranet_dpi::traffic::offline_quic_router::Direction;
    let golden_v4 = include_bytes!("fixtures/uz1/udp_fake_scapy_ipv4.bin");
    let golden_v6 = include_bytes!("fixtures/uz1/udp_fake_scapy_ipv6.bin");
    for (base, initial, golden) in [(V4, V1, &golden_v4[..]), (V6, V2, &golden_v6[..])] {
        let raw = packet(base, initial);
        let before = raw.clone();
        let mut m = model("example.com");
        let candidate = m.observe(&raw, Direction::Outbound, 1).unwrap().unwrap();
        assert_uz1_model(&candidate, &raw, golden);
        assert_eq!(raw, before);
        assert_eq!(m.observe(&reverse(&raw), Direction::Inbound, 2), Ok(None));
        let mut not_selected = model("other.example");
        assert_eq!(not_selected.observe(&raw, Direction::Outbound, 1), Ok(None));
    }
    assert!(safety::active_start_guard().is_ok()); // движок включён
    assert!(!safety::udp_target_verified());
}

#[test]
fn offline_uz1_pipeline_split_hello_only_returns_current_second_packet() {
    use umbranet_dpi::traffic::{offline_quic_router::Direction, synthetic_uz1_udp::Part};
    let hello = synthetic_hello(Some("example.com"), false);
    let cut = hello.len() / 2;
    for base in [V4, V6] {
        for reverse_order in [false, true] {
            let left = frame(0, &hello[..cut]);
            let right = frame(cut, &hello[cut..]);
            let (a, b) = if reverse_order {
                (&right, &left)
            } else {
                (&left, &right)
            };
            let first = packet(base, &initial(2, a));
            let second = packet(base, &initial(3, b));
            let mut m = model("example.com");
            assert_eq!(m.observe(&first, Direction::Outbound, 1), Ok(None));
            let c = m.observe(&second, Direction::Outbound, 2).unwrap().unwrap();
            assert_eq!(c.parts.len(), 12);
            assert_eq!(c.parts[11], Part::Original(second.clone()));
            assert_ne!(c.parts[11], Part::Original(first.clone()));
        }
    }
}

#[test]
fn offline_uz1_pipeline_rejects_ech_unknown_and_unselected_even_if_process_selected() {
    use umbranet_dpi::traffic::offline_quic_router::Direction;
    let tmp = Temp::new();
    let mut store = Store::open(&tmp.0).unwrap();
    store.apply("add_domain", "example.com", true).unwrap();
    store.apply("add_process", "client.exe", true).unwrap();
    let plan = store.prepare_session(&original_uz1()).unwrap();
    for hello in [
        synthetic_hello(Some("example.com"), true),
        synthetic_hello(None, false),
        synthetic_hello(Some("other.example"), false),
    ] {
        for base in [V4, V6] {
            let mut m = umbranet_dpi::traffic::offline_uz1_quic::Model::new(
                plan.clone(),
                Config::new(4, 4096, 10, 30, 5).unwrap(),
                GOOGLE_QUIC,
            )
            .unwrap();
            let p = packet(base, &initial(2, &frame(0, &hello)));
            assert_eq!(m.observe(&p, Direction::Outbound, 1), Ok(None));
        }
    }
}

#[test]
fn offline_uz1_pipeline_freezes_plan_and_keeps_streams_isolated() {
    use umbranet_dpi::traffic::offline_quic_router::Direction;
    let tmp = Temp::new();
    let mut store = Store::open(&tmp.0).unwrap();
    store.apply("add_domain", "example.com", true).unwrap();
    let plan = store.prepare_session(&original_uz1()).unwrap();
    let mut m = umbranet_dpi::traffic::offline_uz1_quic::Model::new(
        plan,
        Config::new(4, 4096, 10, 30, 5).unwrap(),
        GOOGLE_QUIC,
    )
    .unwrap();
    store.apply("remove_domain", "example.com", false).unwrap();
    store.apply("add_domain", "other.example", true).unwrap();
    let h = synthetic_hello(Some("example.com"), false);
    let cut = h.len() / 2;
    let first = routed_port(V4, &initial(2, &frame(0, &h[..cut])), 40000, 443);
    let other = routed_port(
        V4,
        &initial(2, &frame(0, &synthetic_hello(Some("other.example"), false))),
        40001,
        443,
    );
    let last = routed_port(V4, &initial(3, &frame(cut, &h[cut..])), 40000, 443);
    assert_eq!(m.observe(&first, Direction::Outbound, 1), Ok(None));
    assert_eq!(m.observe(&other, Direction::Outbound, 2), Ok(None));
    let c = m.observe(&last, Direction::Outbound, 3).unwrap().unwrap();
    assert_eq!(
        c.parts[11],
        umbranet_dpi::traffic::synthetic_uz1_udp::Part::Original(last)
    );
}

#[test]
fn offline_uz1_pipeline_rejects_unknown_plan_changed_template_and_ambiguous_rules() {
    use umbranet_dpi::{
        strategy::Action,
        traffic::offline_uz1_quic::{Error, Model},
    };
    let config = Config::new(4, 4096, 10, 30, 5).unwrap();
    let mut altered = GOOGLE_QUIC.to_vec();
    altered[0] ^= 1;
    assert!(matches!(
        Model::new(uz1_session("example.com"), config, &altered),
        Err(Error::UntrustedAsset)
    ));
    assert!(matches!(
        Model::new(uz1_session("example.com"), config, &[]),
        Err(Error::UntrustedAsset)
    ));
    let tmp = Temp::new();
    let mut store = Store::open(&tmp.0).unwrap();
    store.apply("add_domain", "example.com", true).unwrap();
    assert!(matches!(
        Model::new(
            store.prepare_session(&strategy()).unwrap(),
            config,
            GOOGLE_QUIC
        ),
        Err(Error::UnsupportedPlan)
    ));
    let mut u = original_uz1();
    let [Action::LegacyUz1 { profile }] = u.actions.as_mut_slice() else {
        panic!("legacy expected")
    };
    profile.args.extend(
        [
            "--new",
            "--filter-udp=443",
            "{hostlist}",
            "--dpi-desync=fake",
            "--dpi-desync-repeats=11",
            "--dpi-desync-fake-quic={bin}\\quic_initial_www_google_com.bin",
        ]
        .into_iter()
        .map(String::from),
    );
    assert!(matches!(
        Model::new(store.prepare_session(&u).unwrap(), config, GOOGLE_QUIC),
        Err(Error::UnsupportedPlan)
    ));
    let mut u = original_uz1();
    let [Action::LegacyUz1 { profile }] = u.actions.as_mut_slice() else {
        panic!("legacy expected")
    };
    let repeats = profile
        .args
        .iter_mut()
        .find(|s| s.as_str() == "--dpi-desync-repeats=11")
        .unwrap();
    *repeats = "--dpi-desync-repeats=10".into();
    assert!(matches!(
        Model::new(store.prepare_session(&u).unwrap(), config, GOOGLE_QUIC),
        Err(Error::UnsupportedPlan)
    ));
}

#[test]
fn offline_uz1_pipeline_loss_or_broken_packet_cannot_reuse_past_match() {
    use umbranet_dpi::traffic::{
        offline_quic_router::{Direction, Error as RouterError},
        offline_uz1_quic::Error,
    };
    let raw = packet(V4, V1);
    for mode in 0..2 {
        let mut m = model("example.com");
        assert!(m.observe(&raw, Direction::Outbound, 1).unwrap().is_some());
        if mode == 0 {
            m.invalidate();
        } else {
            let mut broken = raw.clone();
            broken[28] ^= 1;
            assert!(m.observe(&broken, Direction::Outbound, 2).is_err());
        }
        assert_eq!(
            m.observe(&raw, Direction::Outbound, 3),
            Err(Error::Router(RouterError::Table(ConnError::Unavailable)))
        );
    }
}

#[test]
fn offline_uz1_pipeline_conflict_or_non_quic_cannot_produce_a_new_candidate() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction, offline_quic_router::Error as RouterError,
        offline_uz1_quic::Error, quic_crypto::Error as CryptoError,
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let p = packet(V4, &initial(2, &frame(0, &hello)));
    let conflict = packet(V4, &initial(3, &frame(0, b"X")));
    let mut m = model("example.com");
    assert!(m.observe(&p, Direction::Outbound, 1).unwrap().is_some());
    assert_eq!(
        m.observe(&conflict, Direction::Outbound, 2),
        Err(Error::Router(RouterError::Packet(
            adapter::Error::Connection(ConnError::Crypto(CryptoError::ConflictingOverlap))
        )))
    );
    // Тот же ключ находится в карантине; старое совпадение не возвращается.
    assert_eq!(
        m.observe(&p, Direction::Outbound, 3),
        Err(Error::Router(RouterError::Packet(
            adapter::Error::Connection(ConnError::KeyBusy)
        )))
    );

    let mut m = model("example.com");
    assert!(m.observe(&p, Direction::Outbound, 1).unwrap().is_some());
    let unsupported = packet(V4, b"not quic");
    assert!(m.observe(&unsupported, Direction::Outbound, 2).is_err());
    assert!(m.observe(&p, Direction::Outbound, 3).is_err());
}

#[test]
fn offline_uz1_pipeline_ignores_other_port_and_unknown_inbound() {
    use umbranet_dpi::traffic::offline_quic_router::Direction;
    let mut m = model("example.com");
    let other = routed_port(V4, V1, 40000, 444);
    assert_eq!(m.observe(&other, Direction::Outbound, 1), Ok(None));
    assert_eq!(
        m.observe(&reverse(&packet(V4, V1)), Direction::Inbound, 2),
        Ok(None)
    );
    assert!(m
        .observe(&packet(V4, V1), Direction::Outbound, 3)
        .unwrap()
        .is_some());
}

fn buffered(
    flows: usize,
    packets: usize,
    bytes: usize,
    age: u64,
) -> umbranet_dpi::traffic::offline_uz1_buffer::Model {
    use umbranet_dpi::traffic::offline_uz1_buffer::{Limits, Model};
    Model::new(
        uz1_session("example.com"),
        Config::new(8, 4096, 10, 30, 5).unwrap(),
        Limits::new(flows, packets, bytes, age).unwrap(),
        GOOGLE_QUIC,
    )
    .unwrap()
}

#[test]
fn buffered_interleaving_preserves_each_flows_arrival_order_and_current_candidate() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction, offline_uz1_buffer::Outcome, synthetic_uz1_udp::Part,
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let n = hello.len() / 3;
    let mut m = buffered(4, 8, 20000, 5);
    // Куски приходят в намеренно обратном порядке. Номера пакетов при этом
    // возрастают; буфер хранит порядок наблюдения, не сортирует по CRYPTO offset.
    let a1 = routed_port(V4, &initial(2, &frame(2 * n, &hello[2 * n..])), 40000, 443);
    let a2 = routed_port(V4, &initial(3, &frame(n, &hello[n..2 * n])), 40000, 443);
    let a3 = routed_port(V4, &initial(4, &frame(0, &hello[..n])), 40000, 443);
    let b1 = routed_port(V4, &initial(2, &frame(0, &hello[..n])), 40001, 443);
    let b2 = routed_port(V4, &initial(3, &frame(n, &hello[n..])), 40001, 443);
    assert_eq!(m.observe(&a1, Direction::Outbound, 1), Ok(Outcome::Pending));
    assert_eq!(m.observe(&b1, Direction::Outbound, 1), Ok(Outcome::Pending));
    assert_eq!(m.observe(&a2, Direction::Outbound, 2), Ok(Outcome::Pending));
    let Outcome::Selected {
        originals,
        current_candidate,
        ..
    } = m.observe(&b2, Direction::Outbound, 3).unwrap()
    else {
        panic!("selected b")
    };
    assert_eq!(originals, [b1, b2.clone()]);
    assert_eq!(current_candidate.parts[11], Part::Original(b2));
    let Outcome::Selected {
        originals,
        current_candidate,
        ..
    } = m.observe(&a3, Direction::Outbound, 4).unwrap()
    else {
        panic!("selected a")
    };
    assert_eq!(originals, [a1, a2, a3.clone()]);
    assert_eq!(current_candidate.parts[11], Part::Original(a3));
    assert_eq!(current_candidate.parts.len(), 12);
    assert!(safety::active_start_guard().is_ok()); // движок включён
    assert!(!safety::udp_target_verified());
}

#[test]
fn buffered_duplicate_is_preserved_but_counts_towards_packet_limit() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction,
        offline_uz1_buffer::{Error, Outcome},
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let n = hello.len() / 2;
    let first = packet(V6, &initial(2, &frame(0, &hello[..n])));
    let last = packet(V6, &initial(3, &frame(n, &hello[n..])));
    let mut m = buffered(2, 3, 8000, 5);
    assert_eq!(
        m.observe(&first, Direction::Outbound, 1),
        Ok(Outcome::Pending)
    );
    assert_eq!(
        m.observe(&first, Direction::Outbound, 2),
        Ok(Outcome::Pending)
    );
    let Outcome::Selected { originals, .. } = m.observe(&last, Direction::Outbound, 3).unwrap()
    else {
        panic!("selected")
    };
    assert_eq!(originals, [first.clone(), first.clone(), last]);
    let mut m = buffered(2, 1, 8000, 5);
    assert_eq!(
        m.observe(&first, Direction::Outbound, 1),
        Ok(Outcome::Pending)
    );
    assert_eq!(
        m.observe(&first, Direction::Outbound, 2),
        Err(Error::Capacity)
    );
    assert_eq!(m.tick(3), Err(Error::Unavailable));
}

#[test]
fn buffered_rejects_unselected_and_ech_and_aborts_on_incoming() {
    use umbranet_dpi::traffic::{offline_quic_router::Direction, offline_uz1_buffer::Outcome};
    for hello in [
        synthetic_hello(Some("other.example"), false),
        synthetic_hello(Some("example.com"), true),
    ] {
        let p = packet(V4, &initial(2, &frame(0, &hello)));
        let mut m = buffered(2, 4, 8000, 5);
        assert_eq!(
            m.observe(&p, Direction::Outbound, 1),
            Ok(Outcome::Rejected { originals: vec![p] })
        );
    }
    let hello = synthetic_hello(Some("example.com"), false);
    let first = packet(V4, &initial(2, &frame(0, &hello[..10])));
    let mut m = buffered(2, 4, 8000, 5);
    assert_eq!(
        m.observe(&first, Direction::Outbound, 1),
        Ok(Outcome::Pending)
    );
    assert_eq!(
        m.observe(&reverse(&first), Direction::Inbound, 2),
        Ok(Outcome::Aborted {
            originals: vec![first]
        })
    );
}

#[test]
fn buffered_limits_and_timer_fail_closed_without_traffic() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction,
        offline_uz1_buffer::{Error, Limits, Model, Outcome},
    };
    assert!(matches!(Limits::new(0, 1, 1, 1), Err(Error::InvalidLimits)));
    assert!(matches!(
        Limits::new(129, 1, 1, 1),
        Err(Error::InvalidLimits)
    ));
    assert!(matches!(
        Limits::new(1, 33, 1, 1),
        Err(Error::InvalidLimits)
    ));
    assert!(matches!(
        Limits::new(1, 1, 8 * 1024 * 1024 + 1, 1),
        Err(Error::InvalidLimits)
    ));
    let cfg = Config::new(2, 4096, 10, 30, 5).unwrap();
    assert!(matches!(
        Model::new(
            uz1_session("example.com"),
            cfg,
            Limits::new(3, 2, 8000, 5).unwrap(),
            GOOGLE_QUIC
        ),
        Err(Error::InvalidLimits)
    ));
    assert!(matches!(
        Model::new(
            uz1_session("example.com"),
            cfg,
            Limits::new(2, 2, 8000, 10).unwrap(),
            GOOGLE_QUIC
        ),
        Err(Error::InvalidLimits)
    ));
    let hello = synthetic_hello(Some("example.com"), false);
    let partial = packet(V4, &initial(2, &frame(0, &hello[..10])));
    let mut m = buffered(2, 4, 8000, 5);
    assert_eq!(
        m.observe(&partial, Direction::Outbound, 1),
        Ok(Outcome::Pending)
    );
    assert_eq!(m.tick(5), Ok(()));
    assert_eq!(m.tick(6), Err(Error::Expired));
    assert_eq!(
        m.observe(&partial, Direction::Outbound, 7),
        Err(Error::Unavailable)
    );
    let mut m = buffered(2, 4, partial.len() - 1, 5);
    assert_eq!(
        m.observe(&partial, Direction::Outbound, 1),
        Err(Error::Capacity)
    );
    assert_eq!(m.tick(2), Err(Error::Unavailable));
}

#[test]
fn buffered_total_bytes_and_flow_limit_are_enforced_and_released_on_result() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction,
        offline_uz1_buffer::{Error, Outcome},
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let n = hello.len() / 2;
    let a = routed_port(V4, &initial(2, &frame(0, &hello[..n])), 40000, 443);
    let b = routed_port(V4, &initial(2, &frame(0, &hello[..n])), 40001, 443);
    let complete = routed_port(V4, &initial(3, &frame(n, &hello[n..])), 40000, 443);
    let mut m = buffered(1, 4, 10000, 5);
    assert_eq!(m.observe(&a, Direction::Outbound, 1), Ok(Outcome::Pending));
    assert_eq!(m.observe(&b, Direction::Outbound, 2), Err(Error::Capacity));
    assert_eq!(m.tick(3), Err(Error::Unavailable));
    let mut m = buffered(2, 4, a.len() * 2 - 1, 5);
    assert_eq!(m.observe(&a, Direction::Outbound, 1), Ok(Outcome::Pending));
    assert_eq!(m.observe(&b, Direction::Outbound, 2), Err(Error::Capacity));
    let mut m = buffered(1, 4, a.len() + complete.len(), 5);
    assert_eq!(m.observe(&a, Direction::Outbound, 1), Ok(Outcome::Pending));
    assert!(matches!(
        m.observe(&complete, Direction::Outbound, 2),
        Ok(Outcome::Selected { .. })
    ));
    assert_eq!(m.observe(&b, Direction::Outbound, 3), Ok(Outcome::Pending));
}

#[test]
fn buffered_loss_malformed_conflicting_and_backwards_clock_revoke_whole_session() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction,
        offline_uz1_buffer::{Error, Outcome},
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let first = packet(V4, &initial(2, &frame(0, &hello[..10])));
    let conflict = packet(V4, &initial(3, &frame(0, b"X")));
    for mode in 0..4 {
        let mut m = buffered(2, 4, 8000, 5);
        assert_eq!(
            m.observe(&first, Direction::Outbound, 2),
            Ok(Outcome::Pending)
        );
        match mode {
            0 => m.invalidate(),
            1 => {
                let mut broken = first.clone();
                broken[28] ^= 1;
                assert!(m.observe(&broken, Direction::Outbound, 3).is_err());
            }
            2 => assert!(m.observe(&conflict, Direction::Outbound, 3).is_err()),
            _ => assert_eq!(m.tick(1), Err(Error::ClockWentBackwards)),
        }
        assert_eq!(m.tick(4), Err(Error::Unavailable));
    }
}

#[test]
fn buffered_all_split_boundaries_keep_original_arrival_order() {
    use umbranet_dpi::traffic::quic_initial::open_client_initial;
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction, offline_uz1_buffer::Outcome, synthetic_uz1_udp::Part,
    };
    let plain = open_client_initial(V1, 0).unwrap().plaintext;
    let hello = &plain[4..4 + 241];
    for base in [V4, V6] {
        for cut in 1..hello.len() {
            let left = frame(0, &hello[..cut]);
            let right = frame(cut, &hello[cut..]);
            for (a, b) in [(&left, &right), (&right, &left)] {
                let p1 = packet(base, &initial(2, a));
                let p2 = packet(base, &initial(3, b));
                let mut m = buffered(2, 3, 8000, 5);
                assert_eq!(m.observe(&p1, Direction::Outbound, 1), Ok(Outcome::Pending));
                let Outcome::Selected {
                    originals,
                    current_candidate,
                    ..
                } = m.observe(&p2, Direction::Outbound, 2).unwrap()
                else {
                    panic!("missing selection at {cut}")
                };
                assert_eq!(originals, [p1, p2.clone()]);
                assert_eq!(current_candidate.parts[11], Part::Original(p2));
            }
        }
    }
}

#[test]
fn buffered_incomplete_or_no_sni_stays_pending_until_timeout() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction,
        offline_uz1_buffer::{Error, Outcome},
    };
    for hello in [
        synthetic_hello(None, false),
        synthetic_hello(Some("example.com"), false)[..8].to_vec(),
    ] {
        let p = packet(V4, &initial(2, &frame(0, &hello)));
        let mut m = buffered(2, 3, 8000, 5);
        assert_eq!(m.observe(&p, Direction::Outbound, 1), Ok(Outcome::Pending));
        assert_eq!(m.tick(6), Err(Error::Expired));
        assert_eq!(m.tick(7), Err(Error::Unavailable));
    }
}

#[test]
fn buffered_error_in_one_flow_discards_all_pending_flows() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction,
        offline_uz1_buffer::{Error, Outcome},
    };
    let h = synthetic_hello(Some("example.com"), false);
    let n = h.len() / 2;
    let a = routed_port(V4, &initial(2, &frame(0, &h[..n])), 40000, 443);
    let b = routed_port(V6, &initial(2, &frame(0, &h[..n])), 40001, 443);
    let b_last = routed_port(V6, &initial(3, &frame(n, &h[n..])), 40001, 443);
    let mut m = buffered(4, 4, 10000, 5);
    assert_eq!(m.observe(&a, Direction::Outbound, 1), Ok(Outcome::Pending));
    assert_eq!(m.observe(&b, Direction::Outbound, 1), Ok(Outcome::Pending));
    let bad = routed_port(V4, &initial(3, &frame(0, b"X")), 40000, 443);
    assert!(m.observe(&bad, Direction::Outbound, 2).is_err());
    assert_eq!(
        m.observe(&b_last, Direction::Outbound, 3),
        Err(Error::Unavailable)
    );
}

#[test]
fn buffered_stop_discards_pending_aggregates_and_is_idempotent() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction,
        offline_uz1_buffer::{Error, Outcome, StopReport},
    };
    let h = synthetic_hello(Some("example.com"), false);
    let n = h.len() / 2;
    let a = routed_port(V4, &initial(2, &frame(0, &h[..n])), 40000, 443);
    let b = routed_port(V6, &initial(2, &frame(0, &h[..n])), 40001, 443);
    let mut m = buffered(4, 5, 15000, 5);
    assert_eq!(m.observe(&a, Direction::Outbound, 1), Ok(Outcome::Pending));
    assert_eq!(m.observe(&a, Direction::Outbound, 2), Ok(Outcome::Pending));
    assert_eq!(m.observe(&b, Direction::Outbound, 2), Ok(Outcome::Pending));
    assert_eq!(
        m.stop(),
        StopReport {
            already_stopped: false,
            discarded_flows: 2,
            discarded_packets: 3,
            discarded_bytes: a.len() * 2 + b.len()
        }
    );
    assert_eq!(
        m.stop(),
        StopReport {
            already_stopped: true,
            discarded_flows: 0,
            discarded_packets: 0,
            discarded_bytes: 0
        }
    );
    assert_eq!(
        m.observe(&a, Direction::Outbound, 3),
        Err(Error::Unavailable)
    );
    assert_eq!(
        m.observe(&reverse(&b), Direction::Inbound, 3),
        Err(Error::Unavailable)
    );
    assert_eq!(m.tick(3), Err(Error::Unavailable));
}

#[test]
fn buffered_stop_before_start_and_after_completed_outcome() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction,
        offline_uz1_buffer::{Error, Outcome, StopReport},
        synthetic_uz1_udp::Part,
    };
    let empty = StopReport {
        already_stopped: false,
        discarded_flows: 0,
        discarded_packets: 0,
        discarded_bytes: 0,
    };
    let mut first = buffered(2, 3, 8000, 5);
    assert_eq!(first.stop(), empty);
    assert_eq!(
        first.observe(&packet(V4, V1), Direction::Outbound, 1),
        Err(Error::Unavailable)
    );
    let mut second = buffered(2, 3, 8000, 5);
    let p = packet(V4, V1);
    let outcome = second.observe(&p, Direction::Outbound, 1).unwrap();
    let Outcome::Selected {
        originals,
        current_candidate,
        ..
    } = outcome
    else {
        panic!("selection")
    };
    assert_eq!(second.stop(), empty);
    // Уже возвращённые вызывающему копии не отзываются остановкой.
    assert_eq!(originals, [p.clone()]);
    assert_eq!(current_candidate.parts[11], Part::Original(p));
    assert!(safety::active_start_guard().is_ok()); // движок включён
    assert!(!safety::udp_target_verified());
}

#[test]
fn buffered_stop_after_rejected_and_aborted_results_counts_only_still_pending() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction,
        offline_uz1_buffer::{Outcome, StopReport},
    };
    let h = synthetic_hello(Some("example.com"), false);
    let partial = initial(2, &frame(0, &h[..10]));
    let a = routed_port(V4, &partial, 40000, 443);
    let b = routed_port(V4, &partial, 40001, 443);
    let rejected = routed_port(
        V6,
        &initial(2, &frame(0, &synthetic_hello(Some("other.example"), false))),
        40002,
        443,
    );
    let mut m = buffered(4, 4, 10000, 5);
    assert_eq!(m.observe(&a, Direction::Outbound, 1), Ok(Outcome::Pending));
    assert_eq!(m.observe(&b, Direction::Outbound, 1), Ok(Outcome::Pending));
    assert!(matches!(
        m.observe(&rejected, Direction::Outbound, 2),
        Ok(Outcome::Rejected { .. })
    ));
    assert!(matches!(
        m.observe(&reverse(&a), Direction::Inbound, 2),
        Ok(Outcome::Aborted { .. })
    ));
    assert_eq!(
        m.stop(),
        StopReport {
            already_stopped: false,
            discarded_flows: 1,
            discarded_packets: 1,
            discarded_bytes: b.len()
        }
    );
}

#[test]
fn buffered_stop_after_timeout_or_error_reports_no_old_contents() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction,
        offline_uz1_buffer::{Error, Outcome, StopReport},
    };
    let h = synthetic_hello(Some("example.com"), false);
    let first = packet(V4, &initial(2, &frame(0, &h[..10])));
    for mode in 0..4 {
        let mut m = buffered(2, 3, 8000, 5);
        assert_eq!(
            m.observe(&first, Direction::Outbound, 2),
            Ok(Outcome::Pending)
        );
        match mode {
            0 => assert_eq!(m.tick(7), Err(Error::Expired)),
            1 => assert_eq!(m.tick(1), Err(Error::ClockWentBackwards)),
            2 => {
                let mut bad = first.clone();
                bad[28] ^= 1;
                assert!(m.observe(&bad, Direction::Outbound, 3).is_err());
            }
            _ => m.invalidate(),
        }
        assert_eq!(
            m.stop(),
            StopReport {
                already_stopped: true,
                discarded_flows: 0,
                discarded_packets: 0,
                discarded_bytes: 0
            }
        );
        assert_eq!(
            m.observe(&first, Direction::Outbound, 8),
            Err(Error::Unavailable)
        );
    }
}

#[test]
fn buffered_stop_does_not_leak_partial_bytes_into_a_new_model_or_other_model() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction,
        offline_uz1_buffer::{Outcome, StopReport},
        synthetic_uz1_udp::Part,
    };
    let h = synthetic_hello(Some("example.com"), false);
    let cut = h.len() / 2;
    let left = packet(V4, &initial(2, &frame(0, &h[..cut])));
    let right = packet(V4, &initial(3, &frame(cut, &h[cut..])));
    let mut old = buffered(2, 3, 8000, 5);
    let mut independent = buffered(2, 3, 8000, 5);
    assert_eq!(
        old.observe(&left, Direction::Outbound, 1),
        Ok(Outcome::Pending)
    );
    assert_eq!(
        independent.observe(&left, Direction::Outbound, 1),
        Ok(Outcome::Pending)
    );
    assert_eq!(
        old.stop(),
        StopReport {
            already_stopped: false,
            discarded_flows: 1,
            discarded_packets: 1,
            discarded_bytes: left.len()
        }
    );
    let Outcome::Selected { originals, .. } =
        independent.observe(&right, Direction::Outbound, 2).unwrap()
    else {
        panic!("independent flow")
    };
    assert_eq!(originals, [left.clone(), right.clone()]);
    let mut fresh = buffered(2, 3, 8000, 5);
    assert_eq!(
        fresh.observe(&right, Direction::Outbound, 2),
        Ok(Outcome::Pending)
    );
    let Outcome::Selected {
        originals,
        current_candidate,
        ..
    } = fresh.observe(&left, Direction::Outbound, 3).unwrap()
    else {
        panic!("fresh complete")
    };
    assert_eq!(originals, [right, left.clone()]);
    assert_eq!(current_candidate.parts[11], Part::Original(left));
}

#[test]
fn buffered_stop_discards_pending_without_a_timer_call() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction,
        offline_uz1_buffer::{Outcome, StopReport},
    };
    let h = synthetic_hello(Some("example.com"), false);
    let first = packet(V4, &initial(2, &frame(0, &h[..10])));
    let mut m = buffered(2, 3, 8000, 5);
    assert_eq!(
        m.observe(&first, Direction::Outbound, 1),
        Ok(Outcome::Pending)
    );
    // У модели нет фонового таймера и stop не принимает время: он в любом случае
    // отбрасывает то, что ещё содержится в ней на момент вызова.
    assert_eq!(
        m.stop(),
        StopReport {
            already_stopped: false,
            discarded_flows: 1,
            discarded_packets: 1,
            discarded_bytes: first.len()
        }
    );
}

#[test]
fn buffered_stop_after_capacity_failure_does_not_report_discarded_bytes_twice() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction,
        offline_uz1_buffer::{Error, Outcome, StopReport},
    };
    let h = synthetic_hello(Some("example.com"), false);
    let first = packet(V4, &initial(2, &frame(0, &h[..10])));
    let mut m = buffered(1, 1, 8000, 5);
    assert_eq!(
        m.observe(&first, Direction::Outbound, 1),
        Ok(Outcome::Pending)
    );
    assert_eq!(
        m.observe(&first, Direction::Outbound, 2),
        Err(Error::Capacity)
    );
    assert_eq!(
        m.stop(),
        StopReport {
            already_stopped: true,
            discarded_flows: 0,
            discarded_packets: 0,
            discarded_bytes: 0
        }
    );
    assert_eq!(
        m.stop(),
        StopReport {
            already_stopped: true,
            discarded_flows: 0,
            discarded_packets: 0,
            discarded_bytes: 0
        }
    );
}

// ТОЛЬКО тестовый стенд. Он намеренно не сохраняет packet bytes в очереди:
// метки абстрактны и НЕ обозначают fake/original или поведение e1.
// Это последовательная модель без работников и реального ввода-вывода.
mod lifecycle_harness {
    use super::*;
    use umbranet_dpi::traffic::{
        offline_action_queue::{
            Error as QueueError, MockResult, Queue, Snapshot, Status, Ticket, Work,
        },
        offline_quic_router::Direction,
        offline_uz1_buffer::{Error as BufferError, Model, Outcome, StopReport},
    };
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Event {
        Ignored,
        Pending,
        Rejected,
        Aborted,
        Selected(usize),
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        Closed,
        Busy,
        NoQueue,
        Buffer(BufferError),
        Queue(QueueError),
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Stop {
        pub buffer: StopReport,
        pub queue: Option<Snapshot>,
    }
    pub struct Harness {
        buffer: Model,
        queue: Option<Queue>,
        active: bool,
        labels: Vec<u16>,
    }
    impl Harness {
        pub fn new(labels: &[u16]) -> Self {
            Self {
                buffer: buffered(4, 8, 20000, 5),
                queue: None,
                active: true,
                labels: labels.to_vec(),
            }
        }
        fn fail(&mut self) {
            self.active = false;
            self.buffer.invalidate();
            if let Some(q) = &mut self.queue {
                let _ = q.fail_unknown();
            }
        }
        pub fn observe(
            &mut self,
            raw: &[u8],
            direction: Direction,
            now: u64,
        ) -> Result<Event, Error> {
            if !self.active {
                return Err(Error::Closed);
            }
            // Стенд не накапливает вход во время символической работы. Если
            // событие подано в этом состоянии, оно не считается обработанным:
            // закрываем стенд, а не делаем предположение о его сохранности.
            if self
                .queue
                .as_ref()
                .is_some_and(|q| q.snapshot().status != Status::Completed)
            {
                self.fail();
                return Err(Error::Busy);
            }
            let event = match self.buffer.observe(raw, direction, now) {
                Ok(e) => e,
                Err(e) => {
                    self.fail();
                    return Err(Error::Buffer(e));
                }
            };
            Ok(match event {
                Outcome::Ignored => Event::Ignored,
                Outcome::Pending => Event::Pending,
                Outcome::Rejected { .. } => Event::Rejected,
                Outcome::Aborted { .. } => Event::Aborted,
                Outcome::Selected { originals, .. } => {
                    let count = originals.len(); // байты и тестовый кандидат не передаются очереди
                    let q = match Queue::new(&self.labels) {
                        Ok(q) => q,
                        Err(e) => {
                            self.fail();
                            return Err(Error::Queue(e));
                        }
                    };
                    self.queue = Some(q);
                    Event::Selected(count)
                }
            })
        }
        pub fn tick(&mut self, now: u64) -> Result<(), Error> {
            if !self.active {
                return Err(Error::Closed);
            }
            match self.buffer.tick(now) {
                Ok(()) => Ok(()),
                Err(e) => {
                    self.fail();
                    Err(Error::Buffer(e))
                }
            }
        }
        pub fn begin(&mut self) -> Result<Option<Work>, Error> {
            if !self.active {
                return Err(Error::Closed);
            }
            self.queue
                .as_mut()
                .ok_or(Error::NoQueue)?
                .begin()
                .map_err(Error::Queue)
        }
        pub fn finish(&mut self, ticket: Ticket, result: MockResult) -> Result<Snapshot, Error> {
            let result = self
                .queue
                .as_mut()
                .ok_or(Error::NoQueue)?
                .finish(ticket, result);
            match result {
                Ok(s) => {
                    if matches!(s.status, Status::Failed | Status::FailedWaiting) {
                        self.fail();
                    }
                    Ok(s)
                }
                Err(e) => {
                    self.fail();
                    Err(Error::Queue(e))
                }
            }
        }
        pub fn stop(&mut self) -> Stop {
            self.active = false;
            Stop {
                buffer: self.buffer.stop(),
                queue: self.queue.as_mut().map(Queue::stop),
            }
        }
        pub fn lost(&mut self) {
            self.fail();
        }
        pub fn queue_snapshot(&self) -> Option<Snapshot> {
            self.queue.as_ref().map(Queue::snapshot)
        }
    }
}

#[test]
fn lifecycle_stop_waits_for_symbolic_inflight_and_discards_other_pending_buffer() {
    use lifecycle_harness::{Error, Event, Harness};
    use umbranet_dpi::traffic::{
        offline_action_queue::{MockResult, Status},
        offline_quic_router::Direction,
    };
    let h = synthetic_hello(Some("example.com"), false);
    let n = h.len() / 2;
    let a = routed_port(V4, &initial(2, &frame(0, &h[..n])), 40000, 443);
    let b1 = routed_port(V6, &initial(2, &frame(0, &h[..n])), 40001, 443);
    let b2 = routed_port(V6, &initial(3, &frame(n, &h[n..])), 40001, 443);
    let mut m = Harness::new(&[42, 9, 42]);
    assert_eq!(m.observe(&a, Direction::Outbound, 1), Ok(Event::Pending));
    assert_eq!(m.observe(&b1, Direction::Outbound, 1), Ok(Event::Pending));
    assert_eq!(
        m.observe(&b2, Direction::Outbound, 2),
        Ok(Event::Selected(2))
    );
    let work = m.begin().unwrap().unwrap();
    assert_eq!(work.label, 42);
    let stop = m.stop();
    assert_eq!(
        (
            stop.buffer.discarded_flows,
            stop.buffer.discarded_packets,
            stop.buffer.discarded_bytes
        ),
        (1, 1, a.len())
    );
    let q = stop.queue.unwrap();
    assert_eq!(
        (q.status, q.waiting, q.discarded),
        (Status::StopWaiting, 1, 2)
    );
    assert_eq!(m.begin(), Err(Error::Closed));
    assert_eq!(m.observe(&a, Direction::Outbound, 3), Err(Error::Closed));
    let repeated = m.stop();
    assert!(repeated.buffer.already_stopped);
    assert_eq!(repeated.queue.unwrap(), q);
    let q = m.finish(work.ticket, MockResult::Applied).unwrap();
    assert_eq!((q.status, q.applied, q.discarded), (Status::Stopped, 1, 2));
    assert_eq!(m.begin(), Err(Error::Closed));
    assert!(safety::active_start_guard().is_ok()); // движок включён
    assert!(!safety::udp_target_verified());
}

#[test]
fn lifecycle_complete_symbolic_batch_then_process_separate_pending_flow() {
    use lifecycle_harness::{Event, Harness};
    use umbranet_dpi::traffic::{
        offline_action_queue::{MockResult, Status},
        offline_quic_router::Direction,
    };
    let h = synthetic_hello(Some("example.com"), false);
    let n = h.len() / 2;
    let a1 = routed_port(V4, &initial(2, &frame(0, &h[..n])), 40000, 443);
    let a2 = routed_port(V4, &initial(3, &frame(n, &h[n..])), 40000, 443);
    let b = packet(V6, V2);
    let mut m = Harness::new(&[7, 11]);
    assert_eq!(m.observe(&a1, Direction::Outbound, 1), Ok(Event::Pending));
    assert_eq!(
        m.observe(&b, Direction::Outbound, 2),
        Ok(Event::Selected(1))
    );
    let x = m.begin().unwrap().unwrap();
    assert_eq!(x.label, 7);
    assert_eq!(
        m.finish(x.ticket, MockResult::Applied).unwrap().status,
        Status::Ready
    );
    let y = m.begin().unwrap().unwrap();
    assert_eq!(y.label, 11);
    assert_eq!(
        m.finish(y.ticket, MockResult::Applied).unwrap().status,
        Status::Completed
    );
    assert_eq!(
        m.observe(&a2, Direction::Outbound, 3),
        Ok(Event::Selected(2))
    );
    let z = m.begin().unwrap().unwrap();
    assert_ne!(z.ticket, x.ticket);
    let report = m.stop();
    assert_eq!(report.buffer.discarded_packets, 0);
    assert_eq!(report.queue.unwrap().status, Status::StopWaiting);
    assert_eq!(
        m.finish(z.ticket, MockResult::Applied).unwrap().status,
        Status::Stopped
    );
}

#[test]
fn lifecycle_unselected_ech_or_response_do_not_create_symbolic_queue() {
    use lifecycle_harness::{Error, Event, Harness};
    use umbranet_dpi::traffic::offline_quic_router::Direction;
    let mut m = Harness::new(&[21, 22]);
    let unselected = routed_port(
        V4,
        &initial(2, &frame(0, &synthetic_hello(Some("other.example"), false))),
        40000,
        443,
    );
    let ech = routed_port(
        V6,
        &initial(2, &frame(0, &synthetic_hello(Some("example.com"), true))),
        40001,
        443,
    );
    let partial = routed_port(
        V4,
        &initial(
            2,
            &frame(0, &synthetic_hello(Some("example.com"), false)[..10]),
        ),
        40002,
        443,
    );
    assert_eq!(
        m.observe(&unselected, Direction::Outbound, 1),
        Ok(Event::Rejected)
    );
    assert_eq!(m.observe(&ech, Direction::Outbound, 2), Ok(Event::Rejected));
    assert_eq!(
        m.observe(&partial, Direction::Outbound, 3),
        Ok(Event::Pending)
    );
    assert_eq!(
        m.observe(&reverse(&partial), Direction::Inbound, 4),
        Ok(Event::Aborted)
    );
    assert_eq!(m.queue_snapshot(), None);
    assert_eq!(m.begin(), Err(Error::NoQueue));
    let s = m.stop();
    assert_eq!(s.buffer.discarded_packets, 0);
    assert_eq!(s.queue, None);
}

#[test]
fn lifecycle_symbolic_failure_blocks_input_and_clears_pending_buffer() {
    use lifecycle_harness::{Error, Event, Harness};
    use umbranet_dpi::traffic::{
        offline_action_queue::{MockResult, Status},
        offline_quic_router::Direction,
    };
    let h = synthetic_hello(Some("example.com"), false);
    let n = h.len() / 2;
    let a1 = routed_port(V4, &initial(2, &frame(0, &h[..n])), 40000, 443);
    let a2 = routed_port(V4, &initial(3, &frame(n, &h[n..])), 40000, 443);
    let mut m = Harness::new(&[4, 5, 6]);
    assert_eq!(m.observe(&a1, Direction::Outbound, 1), Ok(Event::Pending));
    assert_eq!(
        m.observe(&packet(V6, V2), Direction::Outbound, 2),
        Ok(Event::Selected(1))
    );
    let w = m.begin().unwrap().unwrap();
    let q = m.finish(w.ticket, MockResult::Failed).unwrap();
    assert_eq!((q.status, q.failed, q.discarded), (Status::Failed, 1, 2));
    assert_eq!(m.observe(&a2, Direction::Outbound, 3), Err(Error::Closed));
    assert!(m.stop().buffer.already_stopped);
    // Отдельная новая модель не наследует первую часть ClientHello.
    let mut fresh = Harness::new(&[4]);
    assert_eq!(
        fresh.observe(&a2, Direction::Outbound, 3),
        Ok(Event::Pending)
    );
}

#[test]
fn lifecycle_timeout_during_symbolic_work_remains_failed_waiting_for_ack() {
    use lifecycle_harness::{Error, Event, Harness};
    use umbranet_dpi::traffic::{
        offline_action_queue::{MockResult, Status},
        offline_quic_router::Direction,
        offline_uz1_buffer::Error as BufferError,
    };
    let h = synthetic_hello(Some("example.com"), false);
    let partial = routed_port(V4, &initial(2, &frame(0, &h[..10])), 40000, 443);
    let mut m = Harness::new(&[1, 2]);
    assert_eq!(
        m.observe(&partial, Direction::Outbound, 1),
        Ok(Event::Pending)
    );
    assert_eq!(
        m.observe(&packet(V6, V2), Direction::Outbound, 2),
        Ok(Event::Selected(1))
    );
    let w = m.begin().unwrap().unwrap();
    assert_eq!(m.tick(6), Err(Error::Buffer(BufferError::Expired)));
    let q = m.queue_snapshot().unwrap();
    assert_eq!(
        (q.status, q.waiting, q.discarded),
        (Status::FailedWaiting, 1, 1)
    );
    assert_eq!(m.begin(), Err(Error::Closed));
    assert_eq!(
        m.finish(w.ticket, MockResult::Applied).unwrap().status,
        Status::Failed
    );
    assert_eq!(
        m.observe(&partial, Direction::Outbound, 7),
        Err(Error::Closed)
    );
}

#[test]
fn lifecycle_bad_ticket_and_known_loss_never_fake_successful_stop() {
    use lifecycle_harness::{Error, Event, Harness};
    use umbranet_dpi::traffic::{
        offline_action_queue::{Error as QueueError, MockResult, Queue, Status},
        offline_quic_router::Direction,
    };
    for lost in [false, true] {
        let mut m = Harness::new(&[3, 4]);
        assert_eq!(
            m.observe(&packet(V4, V1), Direction::Outbound, 1),
            Ok(Event::Selected(1))
        );
        let w = m.begin().unwrap().unwrap();
        if lost {
            m.lost();
        } else {
            let mut other = Queue::new(&[9]).unwrap();
            let foreign = other.begin().unwrap().unwrap();
            assert_eq!(
                m.finish(foreign.ticket, MockResult::Applied),
                Err(Error::Queue(QueueError::BadTicket))
            );
        }
        assert_eq!(m.stop().queue.unwrap().status, Status::FailedWaiting);
        assert_eq!(m.begin(), Err(Error::Closed));
        assert_eq!(
            m.finish(w.ticket, MockResult::Applied).unwrap().status,
            Status::Failed
        );
    }
}

#[test]
fn lifecycle_unconsumed_input_during_work_and_invalid_queue_fail_closed() {
    use lifecycle_harness::{Error, Event, Harness};
    use umbranet_dpi::traffic::{
        offline_action_queue::{Error as QueueError, MockResult, Status},
        offline_quic_router::Direction,
    };
    let mut m = Harness::new(&[1, 2]);
    assert_eq!(
        m.observe(&packet(V4, V1), Direction::Outbound, 1),
        Ok(Event::Selected(1))
    );
    let w = m.begin().unwrap().unwrap();
    assert_eq!(
        m.observe(&packet(V6, V2), Direction::Outbound, 2),
        Err(Error::Busy)
    );
    assert_eq!(m.queue_snapshot().unwrap().status, Status::FailedWaiting);
    assert_eq!(
        m.finish(w.ticket, MockResult::Applied).unwrap().status,
        Status::Failed
    );
    let mut m = Harness::new(&vec![0; 257]);
    assert_eq!(
        m.observe(&packet(V4, V1), Direction::Outbound, 1),
        Err(Error::Queue(QueueError::Capacity))
    );
    assert_eq!(
        m.observe(&packet(V4, V1), Direction::Outbound, 2),
        Err(Error::Closed)
    );
}

#[test]
fn lifecycle_stop_before_first_symbolic_action_discards_queue_and_buffer() {
    use lifecycle_harness::{Error, Event, Harness};
    use umbranet_dpi::traffic::{offline_action_queue::Status, offline_quic_router::Direction};
    let h = synthetic_hello(Some("example.com"), false);
    let pending = routed_port(V4, &initial(2, &frame(0, &h[..10])), 40000, 443);
    let mut m = Harness::new(&[20, 21, 22]);
    assert_eq!(
        m.observe(&pending, Direction::Outbound, 1),
        Ok(Event::Pending)
    );
    assert_eq!(
        m.observe(&packet(V6, V2), Direction::Outbound, 2),
        Ok(Event::Selected(1))
    );
    let s = m.stop();
    assert_eq!(
        (s.buffer.discarded_flows, s.buffer.discarded_packets),
        (1, 1)
    );
    let q = s.queue.unwrap();
    assert_eq!((q.status, q.waiting, q.discarded), (Status::Stopped, 0, 3));
    assert_eq!(m.begin(), Err(Error::Closed));
    assert_eq!(m.stop().queue.unwrap(), q);
}

#[test]
fn lifecycle_corrupt_input_clears_buffer_and_never_makes_queue() {
    use lifecycle_harness::{Error, Event, Harness};
    use umbranet_dpi::traffic::offline_quic_router::Direction;
    let h = synthetic_hello(Some("example.com"), false);
    let n = h.len() / 2;
    let first = packet(V4, &initial(2, &frame(0, &h[..n])));
    let mut second = packet(V4, &initial(3, &frame(n, &h[n..])));
    second[28] ^= 1;
    let mut m = Harness::new(&[100]);
    assert_eq!(
        m.observe(&first, Direction::Outbound, 1),
        Ok(Event::Pending)
    );
    assert!(matches!(
        m.observe(&second, Direction::Outbound, 2),
        Err(Error::Buffer(_))
    ));
    assert_eq!(m.queue_snapshot(), None);
    assert_eq!(
        m.observe(&first, Direction::Outbound, 3),
        Err(Error::Closed)
    );
    assert!(m.stop().buffer.already_stopped);
}

#[test]
fn lifecycle_input_while_ready_marks_unstarted_actions_failed_and_discarded() {
    use lifecycle_harness::{Error, Event, Harness};
    use umbranet_dpi::traffic::{offline_action_queue::Status, offline_quic_router::Direction};
    let mut m = Harness::new(&[1, 2]);
    assert_eq!(
        m.observe(&packet(V4, V1), Direction::Outbound, 1),
        Ok(Event::Selected(1))
    );
    assert_eq!(
        m.observe(&packet(V6, V2), Direction::Outbound, 2),
        Err(Error::Busy)
    );
    let q = m.queue_snapshot().unwrap();
    assert_eq!((q.status, q.waiting, q.discarded), (Status::Failed, 0, 2));
    assert_eq!(m.begin(), Err(Error::Closed));
}

#[test]
fn buffer_and_return_contract_hold_stop_then_acknowledge_one_synthetic_record() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction,
        offline_return_contract::{Contract, Error, MockResult, Phase},
        offline_uz1_buffer::Outcome,
    };
    let h = synthetic_hello(Some("example.com"), false);
    let raw = packet(V4, &initial(2, &frame(0, &h[..10])));
    let mut buffer = buffered(2, 3, 8000, 5);
    let mut ledger = Contract::new(4).unwrap();
    // Привязку условной метки к событию вручную задаёт тест: модель не
    // подтверждает ни реальную идентичность пакета, ни владение драйвером.
    let token = ledger.receive(91).unwrap();
    assert_eq!(
        buffer.observe(&raw, Direction::Outbound, 1),
        Ok(Outcome::Pending)
    );
    ledger.hold(token).unwrap();
    let buffer_report = buffer.stop();
    assert_eq!(
        (
            buffer_report.discarded_packets,
            buffer_report.discarded_bytes
        ),
        (1, raw.len())
    );
    assert_eq!(ledger.stop().phase, Phase::Draining);
    let (receipt, label) = ledger.begin_return(token).unwrap();
    assert_eq!(label, 91);
    assert_eq!(
        ledger
            .finish_return(receipt, MockResult::Accepted)
            .unwrap()
            .phase,
        Phase::Stopped
    );
    assert_eq!(ledger.begin_return(token), Err(Error::Closed));
    assert!(safety::active_start_guard().is_ok()); // движок включён
    assert!(!safety::udp_target_verified());
}

#[test]
fn buffer_and_return_contract_do_not_retry_a_mock_already_accepted_original() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction,
        offline_return_contract::{Contract, Error, MockResult, Phase},
        offline_uz1_buffer::Outcome,
    };
    let h = synthetic_hello(Some("example.com"), false);
    let raw = packet(V4, &initial(2, &frame(0, &h[..10])));
    let mut buffer = buffered(2, 3, 8000, 5);
    let mut ledger = Contract::new(4).unwrap();
    let token = ledger.receive(5).unwrap();
    assert_eq!(
        buffer.observe(&raw, Direction::Outbound, 1),
        Ok(Outcome::Pending)
    );
    ledger.hold(token).unwrap();
    // Имитация преждевременного возврата: это не настоящий send и не доставка.
    let (receipt, _) = ledger.begin_return(token).unwrap();
    ledger.finish_return(receipt, MockResult::Accepted).unwrap();
    assert_eq!(ledger.begin_return(token), Err(Error::Duplicate));
    assert_eq!(buffer.stop().discarded_packets, 1);
    assert_eq!(ledger.stop().phase, Phase::Stopped);
}

#[test]
fn buffer_and_return_contract_partial_mock_result_remains_uncertain() {
    use umbranet_dpi::traffic::{
        offline_quic_router::Direction,
        offline_return_contract::{Contract, Error, MockResult, Phase},
        offline_uz1_buffer::Outcome,
    };
    let h = synthetic_hello(Some("example.com"), false);
    let raw = packet(V4, &initial(2, &frame(0, &h[..10])));
    let mut buffer = buffered(2, 3, 8000, 5);
    let mut ledger = Contract::new(4).unwrap();
    let token = ledger.receive(5).unwrap();
    assert_eq!(
        buffer.observe(&raw, Direction::Outbound, 1),
        Ok(Outcome::Pending)
    );
    ledger.hold(token).unwrap();
    let (receipt, _) = ledger.begin_return(token).unwrap();
    let result = ledger.finish_return(receipt, MockResult::Partial).unwrap();
    assert_eq!((result.phase, result.uncertain), (Phase::Blocked, 1));
    assert_eq!(buffer.stop().discarded_packets, 1);
    assert_eq!(ledger.stop().phase, Phase::Blocked);
    assert_eq!(ledger.begin_return(token), Err(Error::Closed));
}

fn accounted_pipeline(
    domain: &str,
    flows: usize,
    packets: usize,
    bytes: usize,
    age: u64,
    max_packets: usize,
) -> umbranet_dpi::traffic::offline_uz1_accounting::Pipeline<u32> {
    use umbranet_dpi::traffic::{offline_uz1_accounting::Pipeline, offline_uz1_buffer::Limits};
    Pipeline::new(
        uz1_session(domain),
        Config::new(8, 4096, 10, 30, 5).unwrap(),
        Limits::new(flows, packets, bytes, age).unwrap(),
        GOOGLE_QUIC,
        max_packets,
        50000,
        50000 + bytes,
    )
    .unwrap()
}

#[test]
fn accounted_pipeline_distinguishes_identical_buffered_packets_and_metadata() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
        },
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let cut = hello.len() / 2;
    let first = packet(V6, &initial(2, &frame(0, &hello[..cut])));
    let last = packet(V6, &initial(3, &frame(cut, &hello[cut..])));
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 8);
    let Outcome::Pending { current: a } = p
        .observe(Packet::new(first.clone(), 101), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Pending { current: b } = p
        .observe(Packet::new(first.clone(), 102), Direction::Outbound, 2)
        .unwrap()
    else {
        panic!()
    };
    assert_ne!(a, b);
    assert_eq!(p.held(a).unwrap().bytes(), p.held(b).unwrap().bytes());
    assert_eq!(
        (
            *p.held(a).unwrap().metadata(),
            *p.held(b).unwrap().metadata()
        ),
        (101, 102)
    );
    assert_eq!(p.begin_return(a), Err(Error::PendingOriginal));
    let Outcome::Selected {
        current: c,
        originals,
        current_candidate,
        ..
    } = p
        .observe(Packet::new(last.clone(), 103), Direction::Outbound, 3)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(originals, [a, b, c]);
    assert_eq!(current_candidate.parts.len(), 12);
    let report = p.stop();
    assert!(report.pending_groups.is_empty());
    // После stop учитывается поздний пакет, без повторного разбора.
    let Outcome::Draining { current: d } = p
        .observe(Packet::new(vec![0xaa], 104), Direction::Inbound, 4)
        .unwrap()
    else {
        panic!()
    };
    p.source_end().unwrap();
    for (id, addr) in [(a, 101), (b, 102), (c, 103), (d, 104)] {
        let t = p.begin_return(id).unwrap();
        assert_eq!(*p.active_packet(t).unwrap().metadata(), addr);
        p.finish_return(t, ResultKind::Accepted).unwrap(); // только mock
    }
    assert!(p.accounted());
    assert!(!safety::udp_target_verified());
    assert!(safety::active_start_guard().is_ok()); // движок включён
}

#[test]
fn accounted_pipeline_keeps_ids_associated_per_interleaved_flow() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::{offline_quic_router::Direction, offline_uz1_accounting::Outcome},
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let n = hello.len() / 2;
    let a1 = routed_port(V4, &initial(2, &frame(0, &hello[..n])), 40000, 443);
    let b1 = routed_port(V4, &initial(2, &frame(0, &hello[..n])), 40001, 443);
    let a2 = routed_port(V4, &initial(3, &frame(n, &hello[n..])), 40000, 443);
    let b2 = routed_port(V4, &initial(3, &frame(n, &hello[n..])), 40001, 443);
    let mut p = accounted_pipeline("example.com", 4, 4, 16000, 5, 8);
    let Outcome::Pending { current: a } = p
        .observe(Packet::new(a1, 11), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Pending { current: b } = p
        .observe(Packet::new(b1, 21), Direction::Outbound, 2)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Selected {
        current: b_end,
        originals: bb,
        ..
    } = p
        .observe(Packet::new(b2, 22), Direction::Outbound, 3)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Selected {
        current: a_end,
        originals: aa,
        ..
    } = p
        .observe(Packet::new(a2, 12), Direction::Outbound, 4)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(aa, [a, a_end]);
    assert_eq!(bb, [b, b_end]);
    for (id, address) in [(a, 11), (a_end, 12), (b, 21), (b_end, 22)] {
        assert_eq!(*p.held(id).unwrap().metadata(), address);
    }
}

#[test]
fn accounted_pipeline_keeps_inbound_packet_separate_from_aborted_outbound() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::{offline_quic_router::Direction, offline_uz1_accounting::Outcome},
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let first = packet(V4, &initial(2, &frame(0, &hello[..10])));
    let incoming = reverse(&first);
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Pending { current: out } = p
        .observe(Packet::new(first, 10), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Aborted {
        current: reply,
        originals,
    } = p
        .observe(Packet::new(incoming.clone(), 20), Direction::Inbound, 2)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(originals, [out]);
    assert_ne!(out, reply);
    assert_eq!(*p.held(out).unwrap().metadata(), 10);
    assert_eq!(*p.held(reply).unwrap().metadata(), 20);
    assert_eq!(p.held(reply).unwrap().bytes(), incoming);
}

#[test]
fn accounted_pipeline_buffer_failure_keeps_owned_originals_but_blocks_retry() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, InputError, Outcome},
            offline_uz1_buffer,
        },
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let first = packet(V4, &initial(2, &frame(0, &hello[..10])));
    let mut p = accounted_pipeline("example.com", 2, 1, 8000, 5, 4);
    let Outcome::Pending { current: a } = p
        .observe(Packet::new(first.clone(), 1), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let b = match p.observe(Packet::new(first.clone(), 2), Direction::Outbound, 2) {
        Err(InputError::Processing {
            token,
            error: Error::Buffer(offline_uz1_buffer::Error::Capacity),
        }) => token,
        other => panic!("unexpected: {other:?}"),
    };
    assert_ne!(a, b);
    assert_eq!(p.held(a).unwrap().bytes(), first);
    assert_eq!(*p.held(b).unwrap().metadata(), 2);
    assert!(p.snapshot().fault);
    assert_eq!(p.begin_return(a), Err(Error::Unavailable));
    let report = p.stop();
    assert_eq!(report.pending_groups, vec![vec![a]]);
    assert_eq!(p.begin_return(a), Err(Error::Unavailable));
    p.source_end().unwrap();
    assert!(!p.accounted());
}

#[test]
fn accounted_pipeline_stop_reports_pending_ids_and_returns_only_on_explicit_mock() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{offline_quic_router::Direction, offline_uz1_accounting::Outcome},
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let first = packet(V4, &initial(2, &frame(0, &hello[..10])));
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Pending { current: a } = p
        .observe(Packet::new(first, 7), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let stop = p.stop();
    assert_eq!(stop.buffer.discarded_packets, 1);
    assert_eq!(stop.pending_groups, vec![vec![a]]);
    let t = p.begin_return(a).unwrap();
    assert_eq!(*p.active_packet(t).unwrap().metadata(), 7);
    // Статус ожидающей отправки не считается завершённым без подтверждения.
    p.source_end().unwrap();
    assert!(!p.accounted());
    p.finish_return(t, ResultKind::Accepted).unwrap();
    assert!(p.stop().pending_groups.is_empty());
    assert!(p.accounted());
}

#[test]
fn accounted_pipeline_timeout_blocks_implicit_return_and_preserves_bytes() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
            offline_uz1_buffer,
        },
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let first = packet(V4, &initial(2, &frame(0, &hello[..10])));
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Pending { current: a } = p
        .observe(Packet::new(first.clone(), 7), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        p.tick(6),
        Err(Error::Buffer(offline_uz1_buffer::Error::Expired))
    );
    assert_eq!(p.held(a).unwrap().bytes(), first);
    assert!(p.snapshot().fault);
    p.stop();
    assert!(p.begin_return(a).is_err());
    assert!(!p.accounted());
}

#[test]
fn accounted_pipeline_capacity_returns_unrecorded_packet_with_metadata() {
    use umbranet_dpi::{
        capture::original_ledger::{self, Packet},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{InputError, Outcome},
        },
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let first = packet(V4, &initial(2, &frame(0, &hello[..10])));
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 1);
    let Outcome::Pending { current: a } = p
        .observe(Packet::new(first.clone(), 1), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    match p.observe(Packet::new(first.clone(), 2), Direction::Outbound, 2) {
        Err(InputError::Reject(e)) => {
            assert_eq!(e.error, original_ledger::Error::Capacity);
            assert_eq!(e.packet.into_parts(), (first, 2));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(*p.held(a).unwrap().metadata(), 1);
    assert!(p.snapshot().rejected_input);
    assert!(!p.accounted());
}

#[test]
fn accounted_pipeline_uncertain_mock_ack_invalidates_buffer_and_keeps_pending() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
        },
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let partial = routed_port(V4, &initial(2, &frame(0, &hello[..10])), 40000, 443);
    let complete = routed_port(V4, V1, 40001, 443);
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Pending { current: a } = p
        .observe(Packet::new(partial.clone(), 7), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Selected {
        current: b, batch, ..
    } = p
        .observe(Packet::new(complete, 8), Direction::Outbound, 2)
        .unwrap()
    else {
        panic!()
    };
    p.decline_batch(batch).unwrap();
    let t = p.begin_return(b).unwrap();
    p.finish_return(t, ResultKind::Unknown).unwrap();
    assert!(p.snapshot().fault);
    assert_eq!(p.snapshot().uncertain, 1);
    assert_eq!(p.tick(3), Err(Error::Unavailable));
    assert_eq!(p.held(a).unwrap().bytes(), partial);
    assert_eq!(p.begin_return(a), Err(Error::Unavailable));
    let stop = p.stop();
    assert_eq!(stop.pending_groups, vec![vec![a]]);
    assert!(!p.accounted());
}

#[test]
fn accounted_pipeline_selected_rejection_and_post_end_input_keep_explicit_ownership() {
    use umbranet_dpi::{
        capture::original_ledger::{self, Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{InputError, Outcome},
        },
    };
    let mut p = accounted_pipeline("other.example", 2, 4, 8000, 5, 4);
    let raw = packet(V4, V1);
    let Outcome::Rejected { current, originals } = p
        .observe(Packet::new(raw.clone(), 3), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(originals, [current]);
    assert_eq!(p.held(current).unwrap().bytes(), raw);
    p.stop();
    p.source_end().unwrap();
    let t = p.begin_return(current).unwrap();
    p.finish_return(t, ResultKind::Accepted).unwrap();
    assert!(p.accounted());
    match p.observe(Packet::new(vec![9], 4), Direction::Inbound, 2) {
        Err(InputError::Reject(e)) => {
            assert_eq!(e.error, original_ledger::Error::Closed);
            assert_eq!(e.packet.into_parts(), (vec![9], 4));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(!p.accounted());
}

#[test]
fn accounted_pipeline_explicitly_transfers_owned_originals_after_buffer_error() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{InputError, Outcome},
        },
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let raw = packet(V4, &initial(2, &frame(0, &hello[..10])));
    let mut p = accounted_pipeline("example.com", 2, 1, 8000, 5, 4);
    let Outcome::Pending { current: a } = p
        .observe(Packet::new(raw.clone(), 11), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let b = match p.observe(Packet::new(raw.clone(), 12), Direction::Outbound, 2) {
        Err(InputError::Processing { token, .. }) => token,
        other => panic!("{other:?}"),
    };
    assert_eq!(p.held_tokens(), vec![a, b]);
    assert_eq!(
        p.take_held_for_review(a).unwrap_err(),
        umbranet_dpi::capture::original_ledger::Error::BadState
    );
    p.stop();
    assert_eq!(
        p.take_held_for_review(a).unwrap().into_parts(),
        (raw.clone(), 11)
    );
    assert_eq!(p.take_held_for_review(b).unwrap().into_parts(), (raw, 12));
    assert!(p.held_tokens().is_empty());
    assert!(p.snapshot().released_for_review);
    assert!(p.stop().pending_groups.is_empty());
    p.source_end().unwrap();
    assert!(!p.accounted());
}

#[test]
fn accounted_pipeline_never_transfers_held_while_another_result_is_uncertain() {
    use umbranet_dpi::{
        capture::original_ledger::{Error, Packet, ResultKind},
        traffic::{offline_quic_router::Direction, offline_uz1_accounting::Outcome},
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let partial = routed_port(V4, &initial(2, &frame(0, &hello[..10])), 40000, 443);
    let complete = routed_port(V4, V1, 40001, 443);
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Pending { current: a } = p
        .observe(Packet::new(partial.clone(), 7), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Selected {
        current: b, batch, ..
    } = p
        .observe(Packet::new(complete, 8), Direction::Outbound, 2)
        .unwrap()
    else {
        panic!()
    };
    p.decline_batch(batch).unwrap();
    let t = p.begin_return(b).unwrap();
    p.stop();
    assert_eq!(p.take_held_for_review(a).unwrap_err(), Error::Busy);
    p.finish_return(t, ResultKind::Partial).unwrap();
    assert_eq!(p.take_held_for_review(a).unwrap_err(), Error::Unresolved);
    assert_eq!(p.take_held_for_review(b).unwrap_err(), Error::Unresolved);
    assert_eq!(p.held(a).unwrap().bytes(), partial);
    assert!(!p.accounted());
}

#[test]
fn accounted_pipeline_owner_can_review_after_caught_external_panic() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::{offline_quic_router::Direction, offline_uz1_accounting::Outcome},
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let raw = packet(V4, &initial(2, &frame(0, &hello[..10])));
    let mut pipeline = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Pending { current } = pipeline
        .observe(Packet::new(raw.clone(), 51), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    // Panic расположен ПОСЛЕ завершённого вызова observe. Это не проверка
    // согласованности при panic внутри observe и не поддержка panic=abort.
    let caught = std::panic::catch_unwind(|| panic!("external test panic"));
    assert!(caught.is_err());
    pipeline.note_loss();
    pipeline.stop();
    assert_eq!(pipeline.held_tokens(), vec![current]);
    assert_eq!(
        pipeline.take_held_for_review(current).unwrap().into_parts(),
        (raw, 51)
    );
    assert!(pipeline.snapshot().fault && pipeline.snapshot().released_for_review);
    assert!(!pipeline.accounted());
}

#[test]
fn combined_packet_budget_requires_sum_of_two_limits_and_checks_overflow() {
    use umbranet_dpi::traffic::{
        offline_uz1_accounting::{Pipeline, SetupError},
        offline_uz1_buffer::Limits,
    };
    let config = Config::new(8, 4096, 10, 30, 5).unwrap();
    let limits = Limits::new(2, 4, 8000, 5).unwrap();
    let setup = |ledger, combined| {
        Pipeline::<u32>::new(
            uz1_session("example.com"),
            config,
            limits,
            GOOGLE_QUIC,
            4,
            ledger,
            combined,
        )
    };
    assert!(matches!(
        setup(8000, 15999),
        Err(SetupError::CombinedPacketCapacity)
    ));
    assert!(matches!(
        setup(8000, 0),
        Err(SetupError::CombinedPacketCapacity)
    ));
    assert!(matches!(
        setup(usize::MAX, usize::MAX),
        Err(SetupError::CombinedPacketCapacity)
    ));
    let model = setup(8000, 16000).unwrap();
    let cap = model.packet_capacity();
    assert_eq!(
        (cap.ledger, cap.buffered, cap.total, cap.limit),
        (0, 0, 0, 16000)
    );
}

#[test]
fn combined_packet_budget_tracks_ledger_and_buffer_through_selection_and_stop() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{offline_quic_router::Direction, offline_uz1_accounting::Outcome},
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let cut = hello.len() / 2;
    let first = packet(V4, &initial(2, &frame(0, &hello[..cut])));
    let last = packet(V4, &initial(3, &frame(cut, &hello[cut..])));
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Pending { current: a } = p
        .observe(Packet::new(first.clone(), 1), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let cap = p.packet_capacity();
    assert!(cap.ledger >= first.len() && cap.buffered >= first.len());
    assert_eq!(cap.total, cap.ledger + cap.buffered);
    assert!(cap.total <= cap.limit);
    let Outcome::Selected {
        current: b,
        originals,
        current_candidate,
        ..
    } = p
        .observe(Packet::new(last.clone(), 2), Direction::Outbound, 2)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(originals, [a, b]);
    let cap = p.packet_capacity();
    assert_eq!(cap.buffered, 0);
    assert!(cap.ledger >= first.len() + last.len());
    assert!(cap.total <= cap.limit);
    // Кандидат уже вышел наружу — его байты не включены в packet_capacity.
    assert_eq!(current_candidate.parts.len(), 12);
    p.stop();
    p.source_end().unwrap();
    for id in [a, b] {
        let ticket = p.begin_return(id).unwrap();
        p.finish_return(ticket, ResultKind::Accepted).unwrap();
    }
    assert_eq!(p.packet_capacity().total, 0);
    assert!(p.accounted());
    assert_eq!(current_candidate.parts.len(), 12); // освобождение учёта не отзывает результат
}

#[test]
fn combined_packet_budget_stop_failure_and_review_preserve_invariants() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
            offline_uz1_buffer,
        },
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let raw = packet(V4, &initial(2, &frame(0, &hello[..10])));
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Pending { current } = p
        .observe(Packet::new(raw.clone(), 99), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let before = p.packet_capacity();
    assert!(before.buffered >= raw.len());
    assert!(before.total <= before.limit);
    assert_eq!(
        p.tick(6),
        Err(Error::Buffer(offline_uz1_buffer::Error::Expired))
    );
    let after = p.packet_capacity();
    assert_eq!(after.buffered, 0);
    assert!(after.ledger >= raw.len());
    assert!(after.total <= after.limit);
    p.stop();
    assert_eq!(
        p.take_held_for_review(current).unwrap().into_parts(),
        (raw, 99)
    );
    assert_eq!(p.packet_capacity().total, 0);
    assert!(!p.accounted());
}

#[test]
fn direct_buffer_capacity_is_released_when_taken_stopped_or_invalidated() {
    use umbranet_dpi::traffic::{offline_quic_router::Direction, offline_uz1_buffer::Outcome};
    let hello = synthetic_hello(Some("example.com"), false);
    let cut = hello.len() / 2;
    let first = packet(V4, &initial(2, &frame(0, &hello[..cut])));
    let last = packet(V4, &initial(3, &frame(cut, &hello[cut..])));
    let mut m = buffered(2, 4, 8000, 5);
    assert_eq!(m.buffered_capacity(), 0);
    assert_eq!(
        m.observe(&first, Direction::Outbound, 1),
        Ok(Outcome::Pending)
    );
    assert!(m.buffered_capacity() >= first.len());
    assert!(matches!(
        m.observe(&last, Direction::Outbound, 2),
        Ok(Outcome::Selected { .. })
    ));
    assert_eq!(m.buffered_capacity(), 0);
    let mut m = buffered(2, 4, 8000, 5);
    m.observe(&first, Direction::Outbound, 1).unwrap();
    m.stop();
    assert_eq!(m.buffered_capacity(), 0);
    let mut m = buffered(2, 4, 8000, 5);
    m.observe(&first, Direction::Outbound, 1).unwrap();
    m.invalidate();
    assert_eq!(m.buffered_capacity(), 0);
}

#[test]
fn combined_packet_budget_rejects_oversized_allocation_without_losing_input() {
    use umbranet_dpi::{
        capture::original_ledger::{self, Packet},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{InputError, Outcome, Pipeline},
            offline_uz1_buffer::Limits,
        },
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let first = packet(V4, &initial(2, &frame(0, &hello[..10])));
    let mut p = Pipeline::new(
        uz1_session("example.com"),
        Config::new(8, 4096, 10, 30, 5).unwrap(),
        Limits::new(2, 4, 8000, 5).unwrap(),
        GOOGLE_QUIC,
        4,
        8000,
        16000,
    )
    .unwrap();
    let Outcome::Pending { current } = p
        .observe(Packet::new(first.clone(), 1u32), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    assert!(p.packet_capacity().total <= 16000);
    let mut excess = Vec::with_capacity(8001);
    excess.push(0xaa);
    let capacity = excess.capacity();
    match p.observe(Packet::new(excess, 2u32), Direction::Outbound, 2) {
        Err(InputError::Reject(e)) => {
            assert_eq!(e.error, original_ledger::Error::Capacity);
            let (bytes, metadata) = e.packet.into_parts();
            assert_eq!(bytes, [0xaa]);
            assert_eq!(bytes.capacity(), capacity);
            assert_eq!(metadata, 2);
        }
        other => panic!("unexpected: {other:?}"),
    }
    let after = p.packet_capacity();
    assert_eq!(after.buffered, 0);
    assert!(after.total <= after.limit);
    assert_eq!(p.held(current).unwrap().bytes(), first);
    assert!(p.snapshot().fault);
    assert!(!p.accounted());
}

#[test]
fn unified_batch_binds_all_buffered_originals_and_waits_through_stop() {
    use umbranet_dpi::{
        capture::original_ledger::{Error as LedgerError, Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
        },
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let cut = hello.len() / 2;
    let first = packet(V4, &initial(2, &frame(0, &hello[..cut])));
    let last = packet(V4, &initial(3, &frame(cut, &hello[cut..])));
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 5);
    let Outcome::Pending { current: a } = p
        .observe(Packet::new(first.clone(), 11), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Pending { current: b } = p
        .observe(Packet::new(first, 12), Direction::Outbound, 2)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Selected {
        batch,
        current: c,
        originals,
        current_candidate,
    } = p
        .observe(Packet::new(last, 13), Direction::Outbound, 3)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(originals, [a, b, c]);
    assert_eq!(p.begin_return(a), Err(Error::PendingOriginal));
    let ticket = p.begin_batch(batch, &current_candidate, 3).unwrap();
    assert_eq!(p.snapshot().batch, 3);
    for (id, meta) in [(a, 11), (b, 12), (c, 13)] {
        assert_eq!(*p.batch_original(ticket, id).unwrap().metadata(), meta);
    }
    p.stop();
    p.source_end().unwrap();
    assert!(!p.accounted());
    assert_eq!(p.take_held_for_review(a).unwrap_err(), LedgerError::Busy);
    p.finish_batch(batch, ticket, ResultKind::Accepted).unwrap();
    assert!(p.accounted()); // имитация подтверждения всей группы, не доставка
}

#[test]
fn unified_batch_uncertain_mock_result_blocks_all_related_originals() {
    use umbranet_dpi::{
        capture::original_ledger::{Error as LedgerError, Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
        },
    };
    for result in [ResultKind::Error, ResultKind::Partial, ResultKind::Unknown] {
        let hello = synthetic_hello(Some("example.com"), false);
        let cut = hello.len() / 2;
        let a = packet(V4, &initial(2, &frame(0, &hello[..cut])));
        let b = packet(V4, &initial(3, &frame(cut, &hello[cut..])));
        let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
        let Outcome::Pending { current: first } = p
            .observe(Packet::new(a, 1), Direction::Outbound, 1)
            .unwrap()
        else {
            panic!()
        };
        let Outcome::Selected {
            batch,
            current: second,
            current_candidate,
            ..
        } = p
            .observe(Packet::new(b, 2), Direction::Outbound, 2)
            .unwrap()
        else {
            panic!()
        };
        let ticket = p.begin_batch(batch, &current_candidate, 3).unwrap();
        p.stop();
        p.finish_batch(batch, ticket, result).unwrap();
        assert_eq!(p.snapshot().uncertain, 2);
        assert_eq!(p.begin_return(first), Err(Error::Unavailable));
        assert_eq!(
            p.take_held_for_review(second).unwrap_err(),
            LedgerError::Unresolved
        );
        p.source_end().unwrap();
        assert!(!p.accounted());
    }
}

#[test]
fn unified_batch_detects_changed_candidate_before_any_group_is_started() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
            synthetic_uz1_udp::Part,
        },
    };
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let raw = packet(V4, V1);
    let Outcome::Selected {
        batch,
        current,
        mut current_candidate,
        ..
    } = p
        .observe(Packet::new(raw.clone(), 7), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let Part::Fake(bytes) = &mut current_candidate.parts[0] else {
        panic!()
    };
    bytes[0] ^= 1;
    assert_eq!(
        p.begin_batch(batch, &current_candidate, 3),
        Err(Error::CandidateChanged)
    );
    assert_eq!((p.snapshot().batch, p.snapshot().held), (0, 1));
    assert!(p.snapshot().fault);
    p.stop();
    assert_eq!(
        p.take_held_for_review(current).unwrap().into_parts(),
        (raw, 7)
    );
    assert!(!p.accounted());
}

#[test]
fn unified_batch_bad_ticket_does_not_erase_inflight_group() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
        },
    };
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let mut other = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Selected {
        batch,
        current,
        current_candidate,
        ..
    } = p
        .observe(Packet::new(packet(V4, V1), 10), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Selected {
        batch: other_batch,
        current_candidate: other_candidate,
        ..
    } = other
        .observe(Packet::new(packet(V4, V1), 20), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let ticket = p.begin_batch(batch, &current_candidate, 3).unwrap();
    let wrong = other.begin_batch(other_batch, &other_candidate, 3).unwrap();
    assert_eq!(
        p.finish_batch(batch, wrong, ResultKind::Accepted),
        Err(Error::BadBatch)
    );
    assert_eq!(p.snapshot().batch, 1);
    assert_eq!(*p.batch_original(ticket, current).unwrap().metadata(), 10);
    p.stop();
    p.finish_batch(batch, ticket, ResultKind::Accepted).unwrap();
    p.source_end().unwrap();
    assert!(p.snapshot().fault);
    assert!(!p.accounted());
}

#[test]
fn unified_batch_can_be_declined_or_discarded_before_start_without_actions() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
        },
    };
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Selected {
        batch,
        current,
        current_candidate,
        ..
    } = p
        .observe(Packet::new(packet(V4, V1), 1), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(p.begin_return(current), Err(Error::PendingOriginal));
    p.decline_batch(batch).unwrap();
    assert_eq!(
        p.begin_batch(batch, &current_candidate, 3),
        Err(Error::BadBatch)
    );
    let t = p.begin_return(current).unwrap();
    p.finish_return(t, ResultKind::Accepted).unwrap();
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Selected {
        batch,
        current,
        current_candidate,
        ..
    } = p
        .observe(Packet::new(packet(V4, V1), 2), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    p.stop();
    assert_eq!(
        p.begin_batch(batch, &current_candidate, 3),
        Err(Error::Unavailable)
    );
    let t = p.begin_return(current).unwrap();
    p.finish_return(t, ResultKind::Accepted).unwrap();
    p.source_end().unwrap();
    assert!(p.accounted());
}

fn mock_batch_fixture() -> (
    umbranet_dpi::traffic::offline_uz1_accounting::Pipeline<u32>,
    umbranet_dpi::traffic::offline_uz1_accounting::BatchId,
    umbranet_dpi::traffic::synthetic_uz1_udp::Candidate,
    Vec<umbranet_dpi::capture::original_ledger::Token>,
) {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::{offline_quic_router::Direction, offline_uz1_accounting::Outcome},
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let n = hello.len() / 2;
    let first = packet(V4, &initial(2, &frame(0, &hello[..n])));
    let last = packet(V4, &initial(3, &frame(n, &hello[n..])));
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Pending { current: a } = p
        .observe(Packet::new(first, 111), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Selected {
        batch,
        current: b,
        originals,
        current_candidate,
    } = p
        .observe(Packet::new(last, 222), Direction::Outbound, 2)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(originals, [a, b]);
    (p, batch, current_candidate, originals)
}
fn mock_action_plan(
    candidate: &umbranet_dpi::traffic::synthetic_uz1_udp::Candidate,
    originals: &[umbranet_dpi::capture::original_ledger::Token],
) -> Vec<umbranet_dpi::traffic::offline_uz1_accounting::MockAction> {
    use umbranet_dpi::traffic::{offline_uz1_accounting::MockAction, synthetic_uz1_udp::Part};
    let mut plan: Vec<_> = candidate
        .parts
        .iter()
        .enumerate()
        .filter_map(|(i, p)| matches!(p, Part::Fake(_)).then_some(MockAction::Fake(i)))
        .collect();
    plan.extend(originals.iter().copied().map(MockAction::Original));
    plan
}

#[test]
fn mock_runner_executes_explicit_orders_and_preserves_each_original_metadata() {
    use umbranet_dpi::traffic::offline_uz1_accounting::{MockAction, MockStepResult};
    for reverse in [false, true] {
        let (mut p, batch, candidate, originals) = mock_batch_fixture();
        let mut plan = mock_action_plan(&candidate, &originals);
        if reverse {
            plan.reverse();
        } // искусственные варианты, не утверждение о e1
        let mut seen = Vec::new();
        let report = p
            .run_mock_batch(batch, &candidate, &plan, 3, |view| {
                match view.action {
                    MockAction::Original(id) if id == originals[0] => {
                        assert_eq!(*view.metadata, 111)
                    }
                    MockAction::Original(id) if id == originals[1] => {
                        assert_eq!(*view.metadata, 222)
                    }
                    MockAction::Fake(_) => assert_eq!(*view.metadata, 222), // учебная гипотеза
                    _ => panic!("unexpected original"),
                }
                assert!(!view.bytes.is_empty());
                seen.push(view.action);
                MockStepResult::Applied
            })
            .unwrap();
        assert_eq!(seen, plan);
        assert_eq!(
            (report.attempted, report.applied, report.failure),
            (13, 13, None)
        );
        assert_eq!(p.snapshot().batch, 0);
        assert_eq!(p.snapshot().held, 0);
        assert!(!p.accounted());
        p.stop();
        p.source_end().unwrap();
        assert!(p.accounted());
    }
}

#[test]
fn mock_runner_prevalidates_whole_plan_and_permits_correction_before_any_action() {
    use umbranet_dpi::traffic::offline_uz1_accounting::{Error, MockAction, MockStepResult};
    let (mut p, batch, candidate, originals) = mock_batch_fixture();
    let plan = mock_action_plan(&candidate, &originals);
    let mut invalid = plan.clone();
    invalid.pop();
    let mut calls = 0;
    assert_eq!(
        p.run_mock_batch(batch, &candidate, &invalid, 3, |_| {
            calls += 1;
            MockStepResult::Applied
        }),
        Err(Error::InvalidPlan)
    );
    let mut duplicate = plan.clone();
    *duplicate.last_mut().unwrap() = MockAction::Original(originals[0]);
    assert_eq!(
        p.run_mock_batch(batch, &candidate, &duplicate, 3, |_| {
            calls += 1;
            MockStepResult::Applied
        }),
        Err(Error::InvalidPlan)
    );
    let mut wrong_fake = plan.clone();
    wrong_fake[0] = MockAction::Fake(candidate.parts.len() + 1);
    assert_eq!(
        p.run_mock_batch(batch, &candidate, &wrong_fake, 3, |_| {
            calls += 1;
            MockStepResult::Applied
        }),
        Err(Error::InvalidPlan)
    );
    assert_eq!(calls, 0);
    assert_eq!((p.snapshot().held, p.snapshot().batch), (2, 0));
    assert!(!p.snapshot().fault);
    assert!(p
        .run_mock_batch(batch, &candidate, &plan, 3, |_| MockStepResult::Applied)
        .unwrap()
        .failure
        .is_none());
}

#[test]
fn mock_runner_any_failure_position_makes_entire_group_uncertain_without_retry() {
    use umbranet_dpi::traffic::offline_uz1_accounting::{MockFailure, MockStepResult};
    for position in 0..13 {
        for (response, failure) in [
            (MockStepResult::Error, MockFailure::Error),
            (MockStepResult::Partial, MockFailure::Partial),
            (MockStepResult::Unknown, MockFailure::Unknown),
        ] {
            let (mut p, batch, candidate, originals) = mock_batch_fixture();
            let plan = mock_action_plan(&candidate, &originals);
            let mut calls = 0;
            let report = p
                .run_mock_batch(batch, &candidate, &plan, 3, |_| {
                    let i = calls;
                    calls += 1;
                    if i == position {
                        response
                    } else {
                        MockStepResult::Applied
                    }
                })
                .unwrap();
            assert_eq!(report.failure, Some((position, failure)));
            assert_eq!(
                (calls, report.attempted, report.applied),
                (position + 1, position + 1, position)
            );
            assert_eq!(p.snapshot().uncertain, 2);
            assert!(p.snapshot().fault);
            assert!(p.begin_return(originals[0]).is_err());
            p.stop();
            p.source_end().unwrap();
            assert!(!p.accounted());
        }
    }
}

#[test]
fn mock_runner_stop_before_or_during_batch_does_not_cancel_started_work() {
    use umbranet_dpi::traffic::offline_uz1_accounting::{Error, MockStepResult};
    let (mut p, batch, candidate, originals) = mock_batch_fixture();
    let plan = mock_action_plan(&candidate, &originals);
    let before = p.mock_stop_handle();
    assert!(!before.request_stop());
    let mut calls = 0;
    assert_eq!(
        p.run_mock_batch(batch, &candidate, &plan, 3, |_| {
            calls += 1;
            MockStepResult::Applied
        }),
        Err(Error::Unavailable)
    );
    assert_eq!(calls, 0);
    assert_eq!(p.snapshot().held, 2);
    assert!(p.snapshot().stop_requested);
    let (mut p, batch, candidate, originals) = mock_batch_fixture();
    let plan = mock_action_plan(&candidate, &originals);
    let flag = p.mock_stop_handle();
    let mut calls = 0;
    let report = p
        .run_mock_batch(batch, &candidate, &plan, 3, |_| {
            calls += 1;
            if calls == 1 {
                assert!(flag.request_stop());
            }
            MockStepResult::Applied
        })
        .unwrap();
    assert_eq!(calls, plan.len());
    assert!(report.stop_observed);
    assert!(p.snapshot().stop_requested);
    p.source_end().unwrap();
    assert!(p.accounted());
}

#[test]
fn mock_runner_catches_callback_panic_and_keeps_all_originals_uncertain() {
    use umbranet_dpi::traffic::offline_uz1_accounting::{MockFailure, MockStepResult};
    let (mut p, batch, candidate, originals) = mock_batch_fixture();
    let plan = mock_action_plan(&candidate, &originals);
    let mut calls = 0;
    let report = p
        .run_mock_batch(batch, &candidate, &plan, 3, |_| {
            calls += 1;
            if calls == 3 {
                panic!("mock callback panic")
            }
            MockStepResult::Applied
        })
        .unwrap();
    assert_eq!(report.failure, Some((2, MockFailure::Panic)));
    assert_eq!(calls, 3);
    assert_eq!(p.snapshot().uncertain, 2);
    assert!(p.snapshot().fault);
    assert!(p.begin_return(originals[0]).is_err());
}

#[test]
fn mock_gate_covers_manual_batch_and_late_completion_after_stop() {
    use umbranet_dpi::{
        capture::original_ledger::ResultKind, traffic::offline_uz1_accounting::Error,
    };
    // Внешний stop до ручного begin не меняет ledger в другом потоке,
    // но блокирует начало и обрабатывается при попытке начать.
    let (mut p, batch, candidate, originals) = mock_batch_fixture();
    let handle = p.mock_stop_handle();
    assert!(!std::thread::spawn(move || handle.request_stop())
        .join()
        .unwrap());
    assert!(!p.snapshot().stop_requested);
    assert_eq!(p.begin_batch(batch, &candidate, 3), Err(Error::Unavailable));
    assert!(p.snapshot().stop_requested);
    assert_eq!(p.snapshot().held, originals.len());
    assert_eq!(p.snapshot().batch, 0);

    // Если резервирование победило, stop не уничтожает настоящий ticket.
    let (mut p, batch, candidate, originals) = mock_batch_fixture();
    let handle = p.mock_stop_handle();
    let ticket = p.begin_batch(batch, &candidate, 3).unwrap();
    assert!(std::thread::spawn(move || handle.request_stop())
        .join()
        .unwrap());
    assert_eq!(p.snapshot().batch, originals.len());
    p.finish_batch(batch, ticket, ResultKind::Accepted).unwrap();
    assert!(p.snapshot().stop_requested);
    assert_eq!(p.snapshot().batch, 0);
    p.source_end().unwrap();
    assert!(p.accounted());
}

#[test]
fn mock_gate_stop_concurrent_with_callback_failure_keeps_group_uncertain() {
    use std::sync::mpsc;
    use umbranet_dpi::traffic::offline_uz1_accounting::{MockFailure, MockStepResult};
    let (mut p, batch, candidate, originals) = mock_batch_fixture();
    let plan = mock_action_plan(&candidate, &originals);
    let handle = p.mock_stop_handle();
    let (started_tx, started_rx) = mpsc::channel();
    let (stopped_tx, stopped_rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        started_rx.recv().unwrap();
        assert!(handle.request_stop());
        stopped_tx.send(()).unwrap();
    });
    let mut calls = 0;
    let report = p
        .run_mock_batch(batch, &candidate, &plan, 3, |_| {
            calls += 1;
            started_tx.send(()).unwrap();
            stopped_rx.recv().unwrap();
            MockStepResult::Unknown
        })
        .unwrap();
    worker.join().unwrap();
    assert_eq!(calls, 1);
    assert_eq!(report.failure, Some((0, MockFailure::Unknown)));
    assert!(report.stop_observed);
    assert!(p.snapshot().stop_requested);
    assert_eq!(p.snapshot().uncertain, originals.len());
    assert!(p.snapshot().fault);
    p.source_end().unwrap();
    assert!(!p.accounted());
}

#[test]
fn accounted_quic_candidate_age_starts_with_first_original_and_expiry_keeps_all() {
    use umbranet_dpi::{
        capture::original_ledger::ResultKind,
        traffic::offline_uz1_accounting::{Error, MockStepResult},
    };
    for (now, stale) in [(2, false), (5, false), (6, true)] {
        let (mut p, batch, candidate, ids) = mock_batch_fixture();
        let saved: Vec<_> = ids
            .iter()
            .map(|id| {
                let packet = p.held(*id).unwrap();
                (packet.bytes().to_vec(), *packet.metadata())
            })
            .collect();
        let plan = mock_action_plan(&candidate, &ids);
        let mut calls = 0;
        let outcome = p.run_mock_batch(batch, &candidate, &plan, now, |_| {
            calls += 1;
            MockStepResult::Applied
        });
        if stale {
            assert_eq!(outcome, Err(Error::CandidateStale));
            assert_eq!(calls, 0);
            assert_eq!(p.snapshot().held, 2);
            assert!(!p.snapshot().fault);
            assert_eq!(p.begin_batch(batch, &candidate, now), Err(Error::BadBatch));
            for (id, expected) in ids.iter().zip(&saved) {
                assert_eq!(p.held(*id).unwrap().bytes(), expected.0);
                assert_eq!(*p.held(*id).unwrap().metadata(), expected.1);
                let t = p.begin_return(*id).unwrap();
                p.finish_return(t, ResultKind::Accepted).unwrap();
            }
        } else {
            assert!(outcome.unwrap().failure.is_none());
            assert_eq!(calls, plan.len());
        }
        p.stop();
        p.source_end().unwrap();
        assert!(p.accounted()); // локальный mock, не доставка
    }
}

#[test]
fn accounted_quic_single_initial_age_boundary_ipv4_ipv6_v1_v2() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
        },
    };
    for base in [V4, V6] {
        for initial in [V1, V2] {
            for (now, stale) in [(5, false), (6, true)] {
                let raw = packet(base, initial);
                let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
                let Outcome::Selected {
                    batch,
                    current,
                    current_candidate,
                    ..
                } = p
                    .observe(Packet::new(raw.clone(), 77), Direction::Outbound, 1)
                    .unwrap()
                else {
                    panic!()
                };
                let outcome = p.begin_batch(batch, &current_candidate, now);
                if stale {
                    assert_eq!(outcome, Err(Error::CandidateStale));
                    assert_eq!(p.held(current).unwrap().bytes(), raw);
                    assert_eq!(*p.held(current).unwrap().metadata(), 77);
                    let t = p.begin_return(current).unwrap();
                    p.finish_return(t, ResultKind::Accepted).unwrap();
                } else {
                    let t = outcome.unwrap();
                    assert_eq!(p.batch_original(t, current).unwrap().bytes(), raw);
                    p.finish_batch(batch, t, ResultKind::Accepted).unwrap();
                }
                p.stop();
                p.source_end().unwrap();
                assert!(p.accounted());
            }
        }
    }
}

#[test]
fn accounted_quic_later_same_flow_event_stales_only_old_candidate() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
        },
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let n = hello.len() / 2;
    for inbound in [false, true] {
        let (mut p, batch, candidate, ids) = mock_batch_fixture();
        let old: Vec<_> = ids
            .iter()
            .map(|id| p.held(*id).unwrap().bytes().to_vec())
            .collect();
        let late = if inbound {
            reverse(&old[1])
        } else {
            packet(V4, &initial(4, &frame(0, &hello[..n])))
        };
        let outcome = p
            .observe(
                Packet::new(late.clone(), 333),
                if inbound {
                    Direction::Inbound
                } else {
                    Direction::Outbound
                },
                3,
            )
            .unwrap();
        let late_id = match outcome {
            Outcome::Ignored { current } | Outcome::Selected { current, .. } => current,
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(
            p.begin_batch(batch, &candidate, 3),
            Err(Error::CandidateStale)
        );
        assert!(!p.snapshot().fault);
        for (id, raw) in ids.iter().zip(&old) {
            assert_eq!(p.held(*id).unwrap().bytes(), raw);
        }
        assert_eq!(p.held(late_id).unwrap().bytes(), late);
        p.stop(); // отзывает и возможный новый кандидат; никаких mock действий
        for id in ids.iter().copied().chain([late_id]) {
            let t = p.begin_return(id).unwrap();
            p.finish_return(t, ResultKind::Accepted).unwrap();
        }
        p.source_end().unwrap();
        assert!(p.accounted());
    }
}

#[test]
fn accounted_quic_later_other_flow_does_not_invalidate_candidate() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{offline_quic_router::Direction, offline_uz1_accounting::Outcome},
    };
    let (mut p, batch, candidate, ids) = mock_batch_fixture();
    let other = routed_port(V4, V1, 40001, 443);
    let Outcome::Selected {
        batch: other_batch,
        current,
        ..
    } = p
        .observe(Packet::new(other.clone(), 55), Direction::Outbound, 3)
        .unwrap()
    else {
        panic!()
    };
    let t = p.begin_batch(batch, &candidate, 3).unwrap();
    assert_eq!(p.snapshot().batch, ids.len());
    p.finish_batch(batch, t, ResultKind::Accepted).unwrap();
    p.decline_batch(other_batch).unwrap();
    assert_eq!(p.held(current).unwrap().bytes(), other);
    let t = p.begin_return(current).unwrap();
    p.finish_return(t, ResultKind::Accepted).unwrap();
    p.stop();
    p.source_end().unwrap();
    assert!(p.accounted());
}

#[test]
fn accounted_quic_begin_backwards_time_faults_without_losing_originals() {
    use umbranet_dpi::traffic::{
        offline_uz1_accounting::Error, offline_uz1_buffer::Error as BufferError,
    };
    let (mut p, batch, candidate, ids) = mock_batch_fixture();
    let saved: Vec<_> = ids
        .iter()
        .map(|id| p.held(*id).unwrap().bytes().to_vec())
        .collect();
    assert_eq!(
        p.begin_batch(batch, &candidate, 1),
        Err(Error::Buffer(BufferError::ClockWentBackwards))
    );
    assert!(p.snapshot().fault);
    assert_eq!(p.begin_batch(batch, &candidate, 2), Err(Error::Unavailable));
    p.stop();
    for (id, raw) in ids.iter().zip(saved) {
        assert_eq!(p.take_held_for_review(*id).unwrap().bytes(), raw);
    }
    p.source_end().unwrap();
    assert!(!p.accounted());
}

#[test]
fn accounted_quic_begin_advances_clock_and_active_batch_can_finish_after_fault() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, InputError},
            offline_uz1_buffer::Error as BufferError,
        },
    };
    let (mut p, batch, candidate, ids) = mock_batch_fixture();
    let ticket = p.begin_batch(batch, &candidate, 4).unwrap();
    let later = routed_port(V4, V1, 40001, 443);
    let result = p
        .observe(Packet::new(later.clone(), 17), Direction::Outbound, 3)
        .unwrap_err();
    let InputError::Processing { token, error } = result else {
        panic!()
    };
    assert_eq!(error, Error::Buffer(BufferError::ClockWentBackwards));
    assert_eq!(p.held(token).unwrap().bytes(), later);
    for id in &ids {
        assert!(p.batch_original(ticket, *id).is_ok());
    }
    p.finish_batch(batch, ticket, ResultKind::Accepted).unwrap();
    p.stop();
    assert_eq!(
        p.take_held_for_review(token).unwrap().into_parts(),
        (later, 17)
    );
    p.source_end().unwrap();
    assert!(!p.accounted());
}

#[test]
fn accounted_quic_expired_other_pending_flow_faults_before_begin_and_keeps_originals() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
            offline_uz1_buffer::Error as BufferError,
        },
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let pending = routed_port(V4, &initial(2, &frame(0, &hello[..10])), 40001, 443);
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Pending { current: waiting } = p
        .observe(Packet::new(pending.clone(), 88), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let raw = packet(V4, V1);
    let Outcome::Selected {
        batch,
        current,
        current_candidate,
        ..
    } = p
        .observe(Packet::new(raw.clone(), 99), Direction::Outbound, 2)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        p.begin_batch(batch, &current_candidate, 6),
        Err(Error::Buffer(BufferError::Expired))
    );
    assert!(p.snapshot().fault);
    assert_eq!(p.snapshot().batch, 0);
    assert_eq!(p.held(waiting).unwrap().bytes(), pending);
    assert_eq!(p.held(current).unwrap().bytes(), raw);
    p.stop();
    assert_eq!(
        p.take_held_for_review(waiting).unwrap().into_parts(),
        (pending, 88)
    );
    assert_eq!(
        p.take_held_for_review(current).unwrap().into_parts(),
        (raw, 99)
    );
    p.source_end().unwrap();
    assert!(!p.accounted());
}

#[test]
fn accounted_quic_recheck_still_respects_atomic_stop_vs_begin() {
    use std::sync::{Arc, Barrier};
    use umbranet_dpi::{
        capture::original_ledger::ResultKind, traffic::offline_uz1_accounting::Error,
    };
    for _ in 0..40 {
        let (mut p, batch, candidate, ids) = mock_batch_fixture();
        let handle = p.mock_stop_handle();
        let start = Arc::new(Barrier::new(2));
        let done = Arc::new(Barrier::new(2));
        let a = start.clone();
        let b = done.clone();
        let worker = std::thread::spawn(move || {
            a.wait();
            let result = p.begin_batch(batch, &candidate, 2);
            b.wait();
            (p, result)
        });
        start.wait();
        let was_reserved = handle.request_stop();
        done.wait();
        let (mut p, result) = worker.join().unwrap();
        assert_eq!(result.is_ok(), was_reserved);
        match result {
            Ok(ticket) => {
                for id in &ids {
                    assert!(p.batch_original(ticket, *id).is_ok());
                }
                p.finish_batch(batch, ticket, ResultKind::Accepted).unwrap();
            }
            Err(Error::Unavailable) => {
                assert!(p.snapshot().stop_requested);
                for id in &ids {
                    let t = p.begin_return(*id).unwrap();
                    p.finish_return(t, ResultKind::Accepted).unwrap();
                }
            }
            other => panic!("unexpected: {other:?}"),
        }
        p.source_end().unwrap();
        assert!(p.accounted());
    }
}

#[test]
fn udp_order_barrier_blocks_new_same_flow_until_older_original_resolved() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, MockStepResult, Outcome},
        },
    };
    let hello = synthetic_hello(Some("example.com"), false);
    for base in [V4, V6] {
        let first = packet(base, &initial(2, &frame(0, &hello)));
        let second = packet(base, &initial(3, &frame(0, &hello)));
        let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
        let Outcome::Selected {
            batch: old_batch,
            current: old,
            current_candidate: old_candidate,
            ..
        } = p
            .observe(Packet::new(first.clone(), 10), Direction::Outbound, 1)
            .unwrap()
        else {
            panic!()
        };
        let Outcome::Selected {
            batch: new_batch,
            current: new,
            current_candidate: new_candidate,
            ..
        } = p
            .observe(Packet::new(second.clone(), 20), Direction::Outbound, 2)
            .unwrap()
        else {
            panic!()
        };
        let plan = mock_action_plan(&new_candidate, &[new]);
        let mut calls = 0;
        assert_eq!(
            p.run_mock_batch(new_batch, &new_candidate, &plan, 2, |_| {
                calls += 1;
                MockStepResult::Applied
            }),
            Err(Error::EarlierHeld { token: old })
        );
        assert_eq!(calls, 0);
        assert_eq!((p.snapshot().held, p.snapshot().batch), (2, 0));
        assert!(!p.snapshot().fault);
        assert_eq!(p.held(old).unwrap().bytes(), first);
        assert_eq!(p.held(new).unwrap().bytes(), second);
        assert_eq!(
            p.begin_batch(old_batch, &old_candidate, 2),
            Err(Error::CandidateStale)
        );
        let ticket = p.begin_return(old).unwrap();
        assert_eq!(p.active_packet(ticket).unwrap().bytes(), first);
        assert_eq!(*p.active_packet(ticket).unwrap().metadata(), 10);
        p.finish_return(ticket, ResultKind::Accepted).unwrap();
        let report = p
            .run_mock_batch(new_batch, &new_candidate, &plan, 2, |_| {
                calls += 1;
                MockStepResult::Applied
            })
            .unwrap();
        assert!(report.failure.is_none());
        assert_eq!(calls, plan.len());
        p.stop();
        p.source_end().unwrap();
        assert!(p.accounted());
    }
}

#[test]
fn udp_order_barrier_interleaved_groups_require_explicit_decline() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
        },
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let cut = hello.len() / 2;
    let a1 = routed_port(V4, &initial(2, &frame(0, &hello[..cut])), 40000, 443);
    let b1 = routed_port(V4, &initial(2, &frame(0, &hello[..cut])), 40001, 443);
    let a2 = routed_port(V4, &initial(3, &frame(cut, &hello[cut..])), 40000, 443);
    let b2 = routed_port(V4, &initial(3, &frame(cut, &hello[cut..])), 40001, 443);
    let mut p = accounted_pipeline("example.com", 4, 4, 16000, 5, 8);
    let Outcome::Pending { current: ai } = p
        .observe(Packet::new(a1.clone(), 11), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Pending { current: bi } = p
        .observe(Packet::new(b1.clone(), 21), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Selected {
        batch: ab,
        current: ae,
        current_candidate: ac,
        ..
    } = p
        .observe(Packet::new(a2.clone(), 12), Direction::Outbound, 2)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Selected {
        batch: bb,
        current: be,
        current_candidate: bc,
        ..
    } = p
        .observe(Packet::new(b2.clone(), 22), Direction::Outbound, 3)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        p.begin_batch(ab, &ac, 3),
        Err(Error::EarlierHeld { token: bi })
    );
    assert_eq!(
        p.begin_batch(bb, &bc, 3),
        Err(Error::EarlierHeld { token: ai })
    );
    assert_eq!((p.snapshot().held, p.snapshot().batch), (4, 0));
    assert!(!p.snapshot().fault);
    // Разрешение искусственного конфликта вызывающим: отказаться от A и
    // явно имитировать возврат его двух оригиналов. Это не доказательство доставки.
    p.decline_batch(ab).unwrap();
    for (id, bytes, meta) in [(ai, a1, 11), (ae, a2, 12)] {
        let t = p.begin_return(id).unwrap();
        assert_eq!(p.active_packet(t).unwrap().bytes(), bytes);
        assert_eq!(*p.active_packet(t).unwrap().metadata(), meta);
        p.finish_return(t, ResultKind::Accepted).unwrap();
    }
    let t = p.begin_batch(bb, &bc, 3).unwrap();
    assert_eq!(p.batch_original(t, bi).unwrap().bytes(), b1);
    assert_eq!(p.batch_original(t, be).unwrap().bytes(), b2);
    p.finish_batch(bb, t, ResultKind::Accepted).unwrap();
    p.stop();
    p.source_end().unwrap();
    assert!(p.accounted());
}

#[test]
fn udp_order_barrier_ignores_later_held_but_blocks_earlier_other_flow() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
        },
    };
    let (mut p, batch, candidate, ids) = mock_batch_fixture();
    let later = routed_port(V4, V1, 40001, 443);
    let Outcome::Selected {
        batch: other_batch,
        current: other,
        current_candidate: other_candidate,
        ..
    } = p
        .observe(Packet::new(later, 44), Direction::Outbound, 3)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        p.begin_batch(other_batch, &other_candidate, 3),
        Err(Error::EarlierHeld { token: ids[0] })
    );
    let t = p.begin_batch(batch, &candidate, 3).unwrap();
    p.finish_batch(batch, t, ResultKind::Accepted).unwrap();
    let t = p.begin_batch(other_batch, &other_candidate, 3).unwrap();
    assert_eq!(*p.batch_original(t, other).unwrap().metadata(), 44);
    p.finish_batch(other_batch, t, ResultKind::Accepted)
        .unwrap();
    p.stop();
    p.source_end().unwrap();
    assert!(p.accounted());
}

#[test]
fn udp_order_barrier_waiting_candidate_expires_and_is_not_started() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
        },
    };
    let first = routed_port(V4, V1, 40001, 443);
    let second = packet(V4, V1);
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Selected {
        batch: a,
        current: old,
        ..
    } = p
        .observe(Packet::new(first, 1), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Selected {
        batch: b,
        current: new,
        current_candidate: candidate,
        ..
    } = p
        .observe(Packet::new(second.clone(), 2), Direction::Outbound, 2)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        p.begin_batch(b, &candidate, 2),
        Err(Error::EarlierHeld { token: old })
    );
    p.decline_batch(a).unwrap();
    let t = p.begin_return(old).unwrap();
    p.finish_return(t, ResultKind::Accepted).unwrap();
    assert_eq!(p.begin_batch(b, &candidate, 7), Err(Error::CandidateStale));
    assert_eq!(p.held(new).unwrap().bytes(), second);
    let t = p.begin_return(new).unwrap();
    p.finish_return(t, ResultKind::Accepted).unwrap();
    p.stop();
    p.source_end().unwrap();
    assert!(p.accounted());
}

#[test]
fn udp_order_barrier_unknown_earlier_result_prevents_retry() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
        },
    };
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Selected {
        batch: a,
        current: old,
        ..
    } = p
        .observe(
            Packet::new(routed_port(V4, V1, 40001, 443), 1),
            Direction::Outbound,
            1,
        )
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Selected {
        batch: b,
        current: new,
        current_candidate: candidate,
        ..
    } = p
        .observe(Packet::new(packet(V4, V1), 2), Direction::Outbound, 2)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        p.begin_batch(b, &candidate, 2),
        Err(Error::EarlierHeld { token: old })
    );
    p.decline_batch(a).unwrap();
    let t = p.begin_return(old).unwrap();
    p.finish_return(t, ResultKind::Unknown).unwrap();
    assert_eq!(p.begin_batch(b, &candidate, 2), Err(Error::Unavailable));
    assert_eq!(p.snapshot().uncertain, 1);
    assert!(p.held(new).is_ok());
    p.stop();
    p.source_end().unwrap();
    assert!(!p.accounted());
}

#[test]
fn udp_order_barrier_pending_older_flow_may_require_stop_and_explicit_drain() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
        },
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let first = routed_port(V4, &initial(2, &frame(0, &hello[..10])), 40001, 443);
    let second = packet(V4, V1);
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Pending { current: old } = p
        .observe(Packet::new(first.clone(), 7), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Selected {
        batch,
        current: new,
        current_candidate,
        ..
    } = p
        .observe(Packet::new(second.clone(), 8), Direction::Outbound, 2)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        p.begin_batch(batch, &current_candidate, 2),
        Err(Error::EarlierHeld { token: old })
    );
    assert_eq!(p.begin_return(old), Err(Error::PendingOriginal));
    assert_eq!(p.held(old).unwrap().bytes(), first);
    assert_eq!(p.held(new).unwrap().bytes(), second);
    let stopped = p.stop();
    assert_eq!(stopped.pending_groups, vec![vec![old]]);
    for (id, raw, meta) in [(old, first, 7), (new, second, 8)] {
        let t = p.begin_return(id).unwrap();
        assert_eq!(p.active_packet(t).unwrap().bytes(), raw);
        assert_eq!(*p.active_packet(t).unwrap().metadata(), meta);
        p.finish_return(t, ResultKind::Accepted).unwrap();
    }
    p.source_end().unwrap();
    assert!(p.accounted());
}

#[test]
fn udp_order_barrier_is_not_a_global_fifo_for_mock_returns() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{offline_quic_router::Direction, offline_uz1_accounting::Outcome},
    };
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Selected {
        batch: a,
        current: first,
        ..
    } = p
        .observe(
            Packet::new(routed_port(V4, V1, 40001, 443), 1),
            Direction::Outbound,
            1,
        )
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Selected {
        batch: b,
        current: second,
        ..
    } = p
        .observe(Packet::new(packet(V4, V1), 2), Direction::Outbound, 2)
        .unwrap()
    else {
        panic!()
    };
    p.decline_batch(a).unwrap();
    p.decline_batch(b).unwrap();
    // Демонстрация ограничения: API mock-возврата НЕ принуждает к FIFO.
    for id in [second, first] {
        let t = p.begin_return(id).unwrap();
        p.finish_return(t, ResultKind::Accepted).unwrap();
    }
    p.stop();
    p.source_end().unwrap();
    assert!(p.accounted());
}

#[test]
fn udp_abandon_pending_unblocks_other_flow_without_stop_or_losing_original() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
        },
    };
    for base in [V4, V6] {
        let hello = synthetic_hello(Some("example.com"), false);
        let old_raw = routed_port(base, &initial(2, &frame(0, &hello[..10])), 40001, 443);
        let other_raw = packet(base, V1);
        let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
        let Outcome::Pending { current: old } = p
            .observe(Packet::new(old_raw.clone(), 71), Direction::Outbound, 1)
            .unwrap()
        else {
            panic!()
        };
        let Outcome::Selected {
            batch,
            current,
            current_candidate,
            ..
        } = p
            .observe(Packet::new(other_raw.clone(), 72), Direction::Outbound, 2)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(
            p.begin_batch(batch, &current_candidate, 2),
            Err(Error::EarlierHeld { token: old })
        );
        assert_eq!(p.begin_return(old), Err(Error::PendingOriginal));
        assert_eq!(p.abandon_pending(old, 2), Ok(vec![old]));
        assert_eq!(p.packet_capacity().buffered, 0);
        assert_eq!(p.held(old).unwrap().bytes(), old_raw);
        assert_eq!(*p.held(old).unwrap().metadata(), 71);
        assert!(!p.snapshot().stop_requested && !p.snapshot().fault);
        let t = p.begin_return(old).unwrap();
        assert_eq!(p.active_packet(t).unwrap().bytes(), old_raw);
        p.finish_return(t, ResultKind::Accepted).unwrap();
        let t = p.begin_batch(batch, &current_candidate, 2).unwrap();
        assert_eq!(p.batch_original(t, current).unwrap().bytes(), other_raw);
        p.finish_batch(batch, t, ResultKind::Accepted).unwrap();
        p.stop();
        p.source_end().unwrap();
        assert!(p.accounted());
    }
}

#[test]
fn udp_abandon_pending_suppresses_same_tuple_even_after_quarantine_and_keeps_metadata() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
        },
    };
    for base in [V4, V6] {
        let hello = synthetic_hello(Some("example.com"), false);
        let partial = packet(base, &initial(2, &frame(0, &hello[..10])));
        let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 8);
        let Outcome::Pending { current: a } = p
            .observe(Packet::new(partial.clone(), 1), Direction::Outbound, 1)
            .unwrap()
        else {
            panic!()
        };
        let Outcome::Pending { current: b } = p
            .observe(Packet::new(partial.clone(), 2), Direction::Outbound, 2)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(p.abandon_pending(b, 2), Err(Error::PendingNotFound));
        assert_eq!(p.abandon_pending(a, 2), Ok(vec![a, b]));
        for (id, meta) in [(a, 1), (b, 2)] {
            assert_eq!(p.held(id).unwrap().bytes(), partial);
            assert_eq!(*p.held(id).unwrap().metadata(), meta);
        }
        assert_eq!(p.abandon_pending(a, 2), Err(Error::PendingNotFound));
        let later = packet(base, V1); // даже полный Initial не становится кандидатом
        let reply = reverse(&later);
        let Outcome::Ignored { current: c } = p
            .observe(Packet::new(later.clone(), 3), Direction::Outbound, 100)
            .unwrap()
        else {
            panic!()
        };
        let Outcome::Ignored { current: d } = p
            .observe(Packet::new(reply.clone(), 4), Direction::Inbound, 101)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(p.held(c).unwrap().bytes(), later);
        assert_eq!(p.held(d).unwrap().bytes(), reply);
        p.stop();
        for id in [a, b, c, d] {
            let t = p.begin_return(id).unwrap();
            p.finish_return(t, ResultKind::Accepted).unwrap();
        }
        p.source_end().unwrap();
        assert!(p.accounted());
    }
}

#[test]
fn udp_abandon_pending_suppression_budget_is_bounded_and_preserves_pending() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
            offline_uz1_buffer::Error as BufferError,
        },
    };
    let h = synthetic_hello(Some("example.com"), false);
    let part = initial(2, &frame(0, &h[..10]));
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 8);
    for (port, time) in [(40001, 1), (40002, 2)] {
        let raw = routed_port(V4, &part, port, 443);
        let Outcome::Pending { current } = p
            .observe(Packet::new(raw, port as u32), Direction::Outbound, time)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(p.abandon_pending(current, time), Ok(vec![current]));
        let t = p.begin_return(current).unwrap();
        p.finish_return(t, ResultKind::Accepted).unwrap();
    }
    // Карантин таблицы истёк, но список подавленных пятёрок не вытесняется.
    let raw = routed_port(V4, &part, 40003, 443);
    let Outcome::Pending { current } = p
        .observe(Packet::new(raw.clone(), 3), Direction::Outbound, 8)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        p.abandon_pending(current, 8),
        Err(Error::Buffer(BufferError::SuppressionCapacity))
    );
    assert!(!p.snapshot().fault);
    assert_eq!(p.held(current).unwrap().bytes(), raw);
    assert!(p.packet_capacity().buffered > 0);
    assert_eq!(p.begin_return(current), Err(Error::PendingOriginal));
    let stop = p.stop();
    assert_eq!(stop.pending_groups, vec![vec![current]]);
    let t = p.begin_return(current).unwrap();
    p.finish_return(t, ResultKind::Accepted).unwrap();
    p.source_end().unwrap();
    assert!(p.accounted());
}

#[test]
fn udp_abandon_pending_timeout_and_backwards_clock_fail_closed() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
            offline_uz1_buffer::Error as BufferError,
        },
    };
    let h = synthetic_hello(Some("example.com"), false);
    let raw = packet(V4, &initial(2, &frame(0, &h[..10])));
    for (now, expected) in [
        (0, BufferError::ClockWentBackwards),
        (6, BufferError::Expired),
    ] {
        let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
        let Outcome::Pending { current } = p
            .observe(Packet::new(raw.clone(), 55), Direction::Outbound, 1)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(
            p.abandon_pending(current, now),
            Err(Error::Buffer(expected))
        );
        assert!(p.snapshot().fault);
        assert_eq!(p.held(current).unwrap().bytes(), raw);
        assert_eq!(*p.held(current).unwrap().metadata(), 55);
        assert_eq!(p.begin_return(current), Err(Error::Unavailable));
        p.stop();
        assert_eq!(
            p.take_held_for_review(current).unwrap().into_parts(),
            (raw.clone(), 55)
        );
        p.source_end().unwrap();
        assert!(!p.accounted());
    }
}

#[test]
fn udp_abandon_pending_rejects_foreign_anchor_active_return_and_stop() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
        },
    };
    let h = synthetic_hello(Some("example.com"), false);
    let raw = packet(V4, &initial(2, &frame(0, &h[..10])));
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 6);
    let mut other = accounted_pipeline("example.com", 2, 4, 8000, 5, 6);
    let Outcome::Pending { current: old } = p
        .observe(Packet::new(raw.clone(), 1), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Pending { current: foreign } = other
        .observe(Packet::new(raw.clone(), 2), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(p.abandon_pending(foreign, 1), Err(Error::PendingNotFound));
    let Outcome::Selected {
        batch,
        current: newer,
        ..
    } = p
        .observe(
            Packet::new(routed_port(V4, V1, 40001, 443), 3),
            Direction::Outbound,
            2,
        )
        .unwrap()
    else {
        panic!()
    };
    p.decline_batch(batch).unwrap();
    let t = p.begin_return(newer).unwrap();
    assert_eq!(p.abandon_pending(old, 2), Err(Error::Busy));
    assert_eq!(p.held(old).unwrap().bytes(), raw);
    p.finish_return(t, ResultKind::Accepted).unwrap();
    let stop = p.mock_stop_handle();
    stop.request_stop();
    assert_eq!(p.abandon_pending(old, 2), Err(Error::Unavailable));
    assert!(p.snapshot().stop_requested);
    let t = p.begin_return(old).unwrap();
    p.finish_return(t, ResultKind::Accepted).unwrap();
    p.source_end().unwrap();
    assert!(p.accounted());
}

#[test]
fn udp_abandon_pending_leaves_interleaved_other_flow_reassembly_intact() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{Error, Outcome},
        },
    };
    let hello = synthetic_hello(Some("example.com"), false);
    let n = hello.len() / 2;
    let a = routed_port(V4, &initial(2, &frame(0, &hello[..10])), 40001, 443);
    let b1 = routed_port(V4, &initial(2, &frame(0, &hello[..n])), 40002, 443);
    let b2 = routed_port(V4, &initial(3, &frame(n, &hello[n..])), 40002, 443);
    let mut p = accounted_pipeline("example.com", 3, 4, 8000, 5, 8);
    let Outcome::Pending { current: ai } = p
        .observe(Packet::new(a.clone(), 1), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    let Outcome::Pending { current: bi } = p
        .observe(Packet::new(b1.clone(), 2), Direction::Outbound, 2)
        .unwrap()
    else {
        panic!()
    };
    let buffered_before = p.packet_capacity().buffered;
    assert_eq!(p.abandon_pending(ai, 2), Ok(vec![ai]));
    assert!(p.packet_capacity().buffered > 0 && p.packet_capacity().buffered < buffered_before);
    let Outcome::Selected {
        batch,
        current: be,
        originals,
        current_candidate,
    } = p
        .observe(Packet::new(b2.clone(), 3), Direction::Outbound, 3)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(originals, vec![bi, be]);
    assert_eq!(
        p.begin_batch(batch, &current_candidate, 3),
        Err(Error::EarlierHeld { token: ai })
    );
    let t = p.begin_return(ai).unwrap();
    p.finish_return(t, ResultKind::Accepted).unwrap();
    let t = p.begin_batch(batch, &current_candidate, 3).unwrap();
    assert_eq!(p.batch_original(t, bi).unwrap().bytes(), b1);
    assert_eq!(p.batch_original(t, be).unwrap().bytes(), b2);
    p.finish_batch(batch, t, ResultKind::Accepted).unwrap();
    p.stop();
    p.source_end().unwrap();
    assert!(p.accounted());
}

#[test]
fn udp_abandon_pending_still_rejects_malformed_late_input_fail_closed() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::{
            offline_quic_router::Direction,
            offline_uz1_accounting::{InputError, Outcome},
        },
    };
    let h = synthetic_hello(Some("example.com"), false);
    let raw = packet(V4, &initial(2, &frame(0, &h[..10])));
    let mut p = accounted_pipeline("example.com", 2, 4, 8000, 5, 4);
    let Outcome::Pending { current } = p
        .observe(Packet::new(raw.clone(), 1), Direction::Outbound, 1)
        .unwrap()
    else {
        panic!()
    };
    p.abandon_pending(current, 1).unwrap();
    let mut bad = raw.clone();
    bad[10] ^= 1;
    let InputError::Processing {
        token: bad_token, ..
    } = p
        .observe(Packet::new(bad.clone(), 2), Direction::Outbound, 2)
        .unwrap_err()
    else {
        panic!()
    };
    assert!(p.snapshot().fault);
    assert_eq!(p.held(current).unwrap().bytes(), raw);
    assert_eq!(p.held(bad_token).unwrap().bytes(), bad);
    p.stop();
    assert_eq!(*p.take_held_for_review(current).unwrap().metadata(), 1);
    assert_eq!(*p.take_held_for_review(bad_token).unwrap().metadata(), 2);
    p.source_end().unwrap();
    assert!(!p.accounted());
}
