use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
use aes::Aes128;
use aes_gcm::{
    aead::{AeadInPlace, KeyInit as AeadKeyInit},
    Aes128Gcm, Nonce,
};
use umbranet_dpi::{
    flow::tracker::{FlowKey, Transport},
    safety,
    traffic::{
        application::Evidence,
        quic_connections::{Config, Connections, Error},
        quic_initial::open_client_initial,
    },
};
const V1: &[u8] = include_bytes!("fixtures/uz1/quic_rfc9001_client_initial.bin");
const V2: &[u8] = include_bytes!("fixtures/uz1/quic_rfc9369_client_initial.bin");
fn key(port: u16) -> FlowKey {
    FlowKey::new(
        format!("192.0.2.1:{port}").parse().unwrap(),
        "198.51.100.2:443".parse().unwrap(),
        Transport::Udp,
    )
    .unwrap()
}
fn config(slots: usize) -> Config {
    Config::new(slots, 4096, 10, 30, 5).unwrap()
}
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
fn hello() -> Vec<u8> {
    let p = open_client_initial(V1, 0).unwrap();
    assert_eq!(&p.plaintext[..4], &[6, 0, 0x40, 0xf1]);
    assert_eq!(initial(2, &p.plaintext), V1);
    p.plaintext[4..4 + 241].to_vec()
}

#[test]
fn isolates_split_hello_for_multiple_flows_and_out_of_order_packets() {
    let h = hello();
    let cut = 100;
    let first = initial(3, &frame(0, &h[..cut]));
    let second = initial(4, &frame(cut, &h[cut..]));
    let mut table = Connections::new(config(4));
    let (a, b) = (key(50001), key(50002));
    let ta = table.open(a.clone(), &first, 1).unwrap();
    let tb = table.open(b.clone(), &second, 2).unwrap();
    assert_eq!(table.evidence(&a, ta, 2), Ok(Evidence::Unknown));
    assert_eq!(table.evidence(&b, tb, 2), Ok(Evidence::Unknown));
    table.insert(&a, ta, &second, 3).unwrap();
    assert_eq!(
        table.evidence(&a, ta, 3),
        Ok(Evidence::TlsServerName("example.com".into()))
    );
    assert_eq!(table.evidence(&b, tb, 3), Ok(Evidence::Unknown));
    table.insert(&b, tb, &first, 4).unwrap();
    assert_eq!(
        table.evidence(&b, tb, 4),
        Ok(Evidence::TlsServerName("example.com".into()))
    );
    assert!(safety::active_start_guard().is_ok()); // движок включён
    assert!(!safety::udp_target_verified());
}

#[test]
fn duplicate_idempotent_but_conflicting_packet_number_revokes_only_one_flow() {
    let h = hello();
    let a = key(51001);
    let b = key(51002);
    let mut table = Connections::new(config(4));
    let original = initial(3, &frame(0, &h));
    let ta = table.open(a.clone(), &original, 1).unwrap();
    let tb = table.open(b.clone(), &original, 1).unwrap();
    table.insert(&a, ta, &original, 2).unwrap();
    let mut different = h.clone();
    *different.last_mut().unwrap() ^= 1;
    let conflict = initial(3, &frame(0, &different));
    assert_eq!(
        table.insert(&a, ta, &conflict, 3),
        Err(Error::DuplicateNumber)
    );
    assert_eq!(table.evidence(&a, ta, 3), Err(Error::NotFound));
    assert_eq!(
        table.evidence(&b, tb, 3),
        Ok(Evidence::TlsServerName("example.com".into()))
    );
}

#[test]
fn tuple_and_session_reuse_never_accepts_stale_token() {
    let a = key(52001);
    let mut table = Connections::new(config(2));
    let old = table.open(a.clone(), V1, 1).unwrap();
    assert_eq!(table.open(a.clone(), V1, 2), Err(Error::KeyBusy));
    table.close(&a, old, 2).unwrap();
    assert_eq!(table.open(a.clone(), V1, 6), Err(Error::KeyBusy));
    let new = table.open(a.clone(), V1, 7).unwrap();
    assert_eq!(table.evidence(&a, old, 7), Err(Error::StaleToken));
    assert_eq!(table.close(&a, old, 7), Err(Error::StaleToken));
    assert!(table.evidence(&a, new, 7).is_ok());
    let mut other = Connections::new(config(2));
    let token = other.open(a.clone(), V1, 1).unwrap();
    assert_ne!(new, token);
    assert_eq!(other.evidence(&a, new, 1), Err(Error::StaleToken));
}

#[test]
fn reject_changed_connection_auth_failure_and_coalesced_without_cross_contamination() {
    let (a, b) = (key(53001), key(53002));
    let mut table = Connections::new(config(3));
    let ta = table.open(a.clone(), V1, 1).unwrap();
    let tb = table.open(b.clone(), V1, 1).unwrap();
    assert_eq!(table.insert(&a, ta, V2, 2), Err(Error::ConnectionChanged));
    assert!(table.evidence(&b, tb, 2).is_ok());
    let mut broken = V1.to_vec();
    broken[100] ^= 1;
    assert!(table.insert(&b, tb, &broken, 3).is_err());
    assert_eq!(table.evidence(&b, tb, 3), Err(Error::NotFound));
    let mut coalesced = V1.to_vec();
    coalesced.extend_from_slice(b"xx");
    assert_eq!(table.open(key(53003), &coalesced, 4), Err(Error::Coalesced));
}

#[test]
fn bounded_capacity_timeouts_and_loss_fail_closed() {
    assert!(matches!(
        Config::new(0, 1024, 1, 1, 1),
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        Config::new(1024, 65535, 1, 1, 1),
        Err(Error::InvalidConfig)
    ));
    let (a, b) = (key(54001), key(54002));
    let mut table = Connections::new(config(1));
    let t = table.open(a.clone(), V1, 1).unwrap();
    assert_eq!(table.open(b.clone(), V1, 2), Err(Error::Capacity));
    assert_eq!(table.evidence(&a, t, 11), Err(Error::NotFound));
    assert_eq!(table.open(b.clone(), V1, 12), Err(Error::Capacity));
    let new = table.open(b.clone(), V1, 16).unwrap();
    assert_eq!(table.evidence(&b, new, 15), Err(Error::ClockWentBackwards));
    assert_eq!(table.evidence(&b, new, 16), Err(Error::Unavailable));
    let mut table = Connections::new(config(1));
    let t = table.open(a.clone(), V1, 1).unwrap();
    table.invalidate();
    assert_eq!(table.evidence(&a, t, 2), Err(Error::Unavailable));
}

#[test]
fn packet_history_limit_retires_without_silent_eviction() {
    let a = key(55001);
    let mut table = Connections::new(config(1));
    let t = table.open(a.clone(), &initial(0, &[1]), 1).unwrap();
    for n in 1..64 {
        table.insert(&a, t, &initial(n, &[1]), 1).unwrap();
    }
    assert_eq!(
        table.insert(&a, t, &initial(64, &[1]), 1),
        Err(Error::TooManyPackets)
    );
    assert_eq!(table.evidence(&a, t, 1), Err(Error::NotFound));
}

#[test]
fn valid_changed_scid_or_conflicting_crypto_retires_flow() {
    let h = hello();
    let key = key(56001);
    let mut flows = Connections::new(config(1));
    let first = initial_with_scid(2, &frame(0, &h), &[1, 2, 3, 4]);
    let token = flows.open(key.clone(), &first, 1).unwrap();
    let other = initial_with_scid(3, &[1], &[1, 2, 3, 5]);
    // Сама защита валидна, но идентификатор изменился.
    assert!(open_client_initial(&other, 3).is_ok());
    assert_eq!(
        flows.insert(&key, token, &other, 2),
        Err(Error::ConnectionChanged)
    );
    assert_eq!(flows.evidence(&key, token, 2), Err(Error::NotFound));

    let mut flows = Connections::new(config(1));
    let token = flows
        .open(key.clone(), &initial(2, &frame(0, &h)), 1)
        .unwrap();
    let conflict = initial(3, &frame(0, b"broken"));
    assert!(matches!(
        flows.insert(&key, token, &conflict, 2),
        Err(Error::Crypto(_))
    ));
    assert_eq!(flows.evidence(&key, token, 2), Err(Error::NotFound));
}
