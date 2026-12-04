use std::collections::{BTreeMap, BTreeSet};
use umbranet_dpi::{
    safety,
    selection::Snapshot,
    strategy::Strategy,
    traffic::{
        application::Evidence,
        classifier::Match,
        quic_crypto::{CryptoPrefix, Error, MAX_CRYPTO_BYTES},
    },
};

// Синтетический TLS handshake без TLS record: так выглядит CRYPTO в QUIC.
fn hello(host: &str, ech: bool) -> Vec<u8> {
    let mut names = vec![0];
    names.extend_from_slice(&(host.len() as u16).to_be_bytes());
    names.extend_from_slice(host.as_bytes());
    let mut sni = (names.len() as u16).to_be_bytes().to_vec();
    sni.extend_from_slice(&names);
    let mut ext = vec![0, 0];
    ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    ext.extend_from_slice(&sni);
    if ech {
        ext.extend_from_slice(&[0xfe, 0x0d, 0, 1, 0]);
    }
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0; 32]);
    body.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let len = body.len() as u32;
    let mut handshake = vec![1, (len >> 16) as u8, (len >> 8) as u8, len as u8];
    handshake.extend_from_slice(&body);
    handshake
}
fn var(n: u64) -> Vec<u8> {
    if n < (1 << 6) {
        vec![n as u8]
    } else if n < (1 << 14) {
        ((n as u16) | 0x4000).to_be_bytes().to_vec()
    } else if n < (1 << 30) {
        ((n as u32) | 0x80000000).to_be_bytes().to_vec()
    } else {
        (n | 0xc000000000000000).to_be_bytes().to_vec()
    }
}
fn crypto(offset: usize, data: &[u8]) -> Vec<u8> {
    let mut frame = vec![6];
    frame.extend(var(offset as u64));
    frame.extend(var(data.len() as u64));
    frame.extend(data);
    frame
}
fn snapshot(domain: &str) -> Snapshot {
    Snapshot {
        services: BTreeSet::new(),
        domains: BTreeSet::from([domain.into()]),
        manual_domains: BTreeSet::new(),
        manual_processes: BTreeSet::new(),
        service_processes: BTreeMap::new(),
        strategy: Strategy::from_json(
            r#"{"version":1,"id":"pass","name":"Pass","actions":["pass_through"]}"#,
        )
        .unwrap(),
    }
}

#[test]
fn crypto_frames_reassemble_every_boundary_and_reverse_arrival() {
    let h = hello("sub.example.com", false);
    let targets = snapshot("example.com");
    for cut in 1..h.len() {
        let mut stream = CryptoPrefix::new(1024).unwrap();
        stream.insert_plaintext(&crypto(cut, &h[cut..])).unwrap();
        assert_eq!(stream.target_candidate(&targets), Ok(Match::Unknown));
        stream.insert_plaintext(&crypto(0, &h[..cut])).unwrap();
        assert_eq!(
            stream.evidence(),
            Ok(Evidence::TlsServerName("sub.example.com".into()))
        );
        assert_eq!(
            stream.target_candidate(&targets),
            Ok(Match::Domain("example.com".into()))
        );
        assert_eq!(
            stream.target_candidate(&snapshot("other.example")),
            Ok(Match::Unknown)
        );
        stream.insert_plaintext(&crypto(0, &h)).unwrap();
    }
    assert!(safety::active_start_guard().is_ok()); // движок включён
    assert!(!safety::udp_target_verified());
}

#[test]
fn ech_and_ambiguous_or_partial_input_never_match_outer_name() {
    let h = hello("example.com", true);
    let mut stream = CryptoPrefix::new(1024).unwrap();
    for i in 0..h.len() {
        stream.insert_plaintext(&crypto(i, &h[i..i + 1])).unwrap();
        if i + 1 < h.len() {
            assert_eq!(
                stream.target_candidate(&snapshot("example.com")),
                Ok(Match::Unknown)
            );
        }
    }
    assert_eq!(stream.evidence(), Ok(Evidence::EncryptedClientHello));
    assert_eq!(
        stream.target_candidate(&snapshot("example.com")),
        Ok(Match::Unknown)
    );
    let mut wrong_type = h;
    wrong_type[0] = 2;
    let mut stream = CryptoPrefix::new(1024).unwrap();
    stream.insert_plaintext(&crypto(0, &wrong_type)).unwrap();
    assert_eq!(stream.evidence(), Ok(Evidence::Unknown));
}

#[test]
fn conflicting_overlap_or_bad_frame_revokes_previous_evidence() {
    let h = hello("example.com", false);
    for extra in [crypto(0, b"X"), vec![6, 0], vec![0x40], vec![0x1c]] {
        let mut stream = CryptoPrefix::new(1024).unwrap();
        stream.insert_plaintext(&crypto(0, &h)).unwrap();
        assert!(matches!(
            stream.evidence().unwrap(),
            Evidence::TlsServerName(_)
        ));
        assert!(stream.insert_plaintext(&extra).is_err());
        assert_eq!(stream.evidence(), Err(Error::Poisoned));
        assert_eq!(
            stream.insert_plaintext(&crypto(0, &h)),
            Err(Error::Poisoned)
        );
    }
    let mut stream = CryptoPrefix::new(128).unwrap();
    let mut two = crypto(0, b"abc");
    two.extend(crypto(2, b"X"));
    assert_eq!(
        stream.insert_plaintext(&two),
        Err(Error::ConflictingOverlap)
    );
    assert_eq!(stream.evidence(), Err(Error::Poisoned));
}

#[test]
fn parse_padding_ping_and_ack_and_reject_invalid_ack() {
    let h = hello("example.com", false);
    let mut packet = vec![0; 1200];
    packet.push(1); // PING
    packet.extend([2, 10, 0, 1, 2, 1, 2]); // ACK: 8..10 then 3..5
    packet.extend([3, 0, 0, 0, 0, 0, 0, 0]); // ACK_ECN with 3 counters
    packet.extend(crypto(0, &h));
    let mut stream = CryptoPrefix::new(1024).unwrap();
    stream.insert_plaintext(&packet).unwrap();
    assert_eq!(
        stream.evidence(),
        Ok(Evidence::TlsServerName("example.com".into()))
    );
    for invalid in [
        vec![2, 3, 0, 0, 4],
        vec![2, 3, 0, 1, 2, 1, 0],
        vec![3, 0, 0, 0, 0, 0, 0],
        vec![2, 1, 0, 0x40, 65, 0],
    ] {
        let mut stream = CryptoPrefix::new(1024).unwrap();
        assert!(stream.insert_plaintext(&invalid).is_err(), "{invalid:?}");
        assert_eq!(stream.evidence(), Err(Error::Poisoned));
    }
}

#[test]
fn bounded_frames_offsets_and_short_random_inputs_do_not_panic() {
    assert!(matches!(CryptoPrefix::new(0), Err(Error::InvalidLimit)));
    assert!(matches!(
        CryptoPrefix::new(MAX_CRYPTO_BYTES + 1),
        Err(Error::InvalidLimit)
    ));
    let mut s = CryptoPrefix::new(8).unwrap();
    assert_eq!(
        s.insert_plaintext(&crypto(8, b"x")),
        Err(Error::OutsideWindow)
    );
    let mut s = CryptoPrefix::new(128).unwrap();
    assert_eq!(s.insert_plaintext(&vec![1; 257]), Err(Error::TooLarge));
    let mut s = CryptoPrefix::new(128).unwrap();
    assert_eq!(s.insert_plaintext(&vec![0; 65536]), Err(Error::TooLarge));
    let mut state = 0x98765432u32;
    for size in 0..160 {
        for _ in 0..12 {
            let mut input = vec![0; size];
            for b in &mut input {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                *b = state as u8;
            }
            let old = input.clone();
            let result = std::panic::catch_unwind(|| {
                let mut stream = CryptoPrefix::new(512).unwrap();
                let _ = stream.insert_plaintext(&input);
                let _ = stream.evidence();
            });
            assert!(result.is_ok());
            assert_eq!(input, old);
        }
    }
}
