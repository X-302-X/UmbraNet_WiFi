use umbranet_dpi::{
    safety,
    traffic::{
        application::Evidence,
        quic_crypto::CryptoPrefix,
        quic_initial::{open_client_initial, Error, Version},
    },
};
const V1: &[u8] = include_bytes!("fixtures/uz1/quic_rfc9001_client_initial.bin");
const V2: &[u8] = include_bytes!("fixtures/uz1/quic_rfc9369_client_initial.bin");

#[test]
fn rfc_vectors_decrypt_and_extract_synthetic_client_hello_for_both_versions() {
    for (input, version) in [(V1, Version::V1), (V2, Version::V2)] {
        let before = input.to_vec();
        let packet = open_client_initial(input, 0).unwrap();
        assert_eq!(packet.version, version);
        assert_eq!(packet.packet_number, 2);
        assert_eq!(
            packet.connection_id,
            [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]
        );
        assert_eq!(packet.consumed, 1200);
        assert_eq!(packet.plaintext.len(), 1162);
        assert_eq!(&packet.plaintext[..4], &[0x06, 0, 0x40, 0xf1]);
        let mut stream = CryptoPrefix::new(4096).unwrap();
        stream.insert_plaintext(&packet.plaintext).unwrap();
        assert_eq!(
            stream.evidence(),
            Ok(Evidence::TlsServerName("example.com".into()))
        );
        assert_eq!(input, before);
        let mut coalesced = input.to_vec();
        coalesced.extend_from_slice(&[1, 2, 3]);
        let packet = open_client_initial(&coalesced, 0).unwrap();
        assert_eq!(packet.consumed, 1200); // trailing coalesced data is not silently treated as decrypted
    }
    assert!(safety::active_start_guard().is_ok()); // движок включён
    assert!(!safety::udp_target_verified());
}

#[test]
fn tampering_truncation_and_unsupported_versions_never_yield_plaintext() {
    for input in [V1, V2] {
        for size in 0..input.len() {
            assert!(open_client_initial(&input[..size], 0).is_err());
        }
        for at in [5, 8, 21, 50, 1199] {
            let mut packet = input.to_vec();
            packet[at] ^= 1;
            assert!(open_client_initial(&packet, 0).is_err(), "offset {at}");
        }
        let mut wrong_version = input.to_vec();
        wrong_version[4] ^= 0x11;
        assert!(matches!(
            open_client_initial(&wrong_version, 0),
            Err(Error::Unsupported)
        ));
        assert!(matches!(
            open_client_initial(input, 1u64 << 62),
            Err(Error::InvalidPacketNumber)
        ));
    }
}

#[test]
fn random_inputs_are_bounded_and_never_panic() {
    assert!(matches!(
        open_client_initial(&vec![0; 65536], 0),
        Err(Error::TooLarge)
    ));
    let mut seed = 0xa7cd8093u32;
    for len in 0..180 {
        for _ in 0..16 {
            let mut bytes = vec![0; len];
            for x in &mut bytes {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                *x = seed as u8;
            }
            let before = bytes.clone();
            assert!(std::panic::catch_unwind(|| open_client_initial(&bytes, 0)).is_ok());
            assert_eq!(bytes, before);
        }
    }
}

#[test]
fn offline_rfc_initial_matches_selected_target_then_builds_uz1_candidate() {
    use std::collections::{BTreeMap, BTreeSet};
    use umbranet_dpi::{
        selection::Snapshot,
        strategy::{Action, Strategy},
        traffic::{
            classifier::Match,
            synthetic_uz1_udp::{udp_candidate, Part},
        },
        uz1_plan::{Asset, Uz1Plan},
    };
    fn sum(data: &[u8]) -> u16 {
        let mut s = 0u32;
        for pair in data.chunks(2) {
            s += ((pair[0] as u32) << 8) | u32::from(*pair.get(1).unwrap_or(&0));
            s = (s & 0xffff) + (s >> 16);
        }
        while s >> 16 != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        !(s as u16)
    }
    let mut ip = vec![0u8; 28 + V1.len()];
    ip[0] = 0x45;
    let ip_len = ip.len() as u16;
    ip[2..4].copy_from_slice(&ip_len.to_be_bytes());
    ip[4..6].copy_from_slice(&123u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&[192, 0, 2, 1]);
    ip[16..20].copy_from_slice(&[198, 51, 100, 2]);
    ip[20..22].copy_from_slice(&40000u16.to_be_bytes());
    ip[22..24].copy_from_slice(&443u16.to_be_bytes());
    ip[24..26].copy_from_slice(&((8 + V1.len()) as u16).to_be_bytes());
    ip[28..].copy_from_slice(V1);
    let mut pseudo = ip[12..20].to_vec();
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&((8 + V1.len()) as u16).to_be_bytes());
    pseudo.extend_from_slice(&ip[20..]);
    let udp_sum = sum(&pseudo);
    ip[26..28].copy_from_slice(&(if udp_sum == 0 { 0xffff } else { udp_sum }).to_be_bytes());
    let ip_sum = sum(&ip[..20]);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    let before = ip.clone();
    let decrypted = open_client_initial(&ip[28..], 0).unwrap();
    let mut crypto = CryptoPrefix::new(4096).unwrap();
    crypto.insert_plaintext(&decrypted.plaintext).unwrap();
    let strategy =
        Strategy::from_profile_json(include_str!("../../../strtegs_Uz/uz1.json")).unwrap();
    let snapshot = |domain: &str| Snapshot {
        services: BTreeSet::new(),
        domains: BTreeSet::from([domain.into()]),
        manual_domains: BTreeSet::new(),
        manual_processes: BTreeSet::new(),
        service_processes: BTreeMap::new(),
        strategy: strategy.clone(),
    };
    assert_eq!(
        crypto.target_candidate(&snapshot("example.com")),
        Ok(Match::Domain("example.com".into()))
    );
    assert_eq!(
        crypto.target_candidate(&snapshot("other.example")),
        Ok(Match::Unknown)
    );
    let [Action::LegacyUz1 { profile }] = strategy.actions.as_slice() else {
        panic!("Uz1")
    };
    let plan = Uz1Plan::parse(profile).unwrap();
    let fake = include_bytes!("fixtures/uz1/quic_initial_www_google_com.bin");
    // Условие выбора здесь только в тесте, никакой live-маршрутизации нет.
    if matches!(
        crypto.target_candidate(&snapshot("example.com")),
        Ok(Match::Domain(_))
    ) {
        let candidate = udp_candidate(&plan, 0, &ip, Asset::GoogleQuic, |a| {
            if a == Asset::GoogleQuic {
                Some(&fake[..])
            } else {
                None
            }
        })
        .unwrap();
        assert_eq!(candidate.parts.len(), 12);
        assert_eq!(candidate.parts[11], Part::Original(before.clone()));
        for part in &candidate.parts[..11] {
            let Part::Fake(p) = part else { panic!("fake") };
            assert_eq!(p, include_bytes!("fixtures/uz1/udp_fake_scapy_ipv4.bin"));
        }
    } else {
        panic!("синтетическая цель должна совпасть")
    }
    assert_eq!(ip, before);
}
