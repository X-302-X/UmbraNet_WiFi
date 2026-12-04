use umbranet_dpi::{
    safety,
    strategy::{Action, Strategy},
    traffic::{
        packet::parse_ip,
        synthetic_uz1_udp::{udp_candidate, Error, Part},
    },
    uz1_plan::{Asset, Protocol, Uz1Plan},
};

const V4: &str = "4500001f007b000040118e1cc0000201c63364029c4001bb000bb142616263";
const V6: &str = "60000000000b114020010db800000000000000000000000120010db80000000000000000000000029c4001bb000b4205616263";
const FAKE: &[u8] = include_bytes!("fixtures/uz1/quic_initial_www_google_com.bin");
fn bytes(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|x| u8::from_str_radix(std::str::from_utf8(x).unwrap(), 16).unwrap())
        .collect()
}
fn plan() -> Uz1Plan {
    let s = Strategy::from_profile_json(include_str!("../../../strtegs_Uz/uz1.json")).unwrap();
    let [Action::LegacyUz1 { profile }] = s.actions.as_slice() else {
        panic!("Ожидался Uz1")
    };
    Uz1Plan::parse(profile).unwrap()
}
fn asset(a: Asset) -> Option<&'static [u8]> {
    (a == Asset::GoogleQuic).then_some(FAKE)
}
fn run(raw: &[u8]) -> Result<umbranet_dpi::traffic::synthetic_uz1_udp::Candidate, Error> {
    udp_candidate(&plan(), 0, raw, Asset::GoogleQuic, asset)
}

#[test]
fn original_uz1_udp_candidate_matches_scapy_golden_packets() {
    let plan = plan();
    assert_eq!(plan.matching_sections(Protocol::Udp, 443), [0]);
    assert_eq!(plan.sections[0].repeats, 11);
    for (raw, expected) in [
        (
            bytes(V4),
            &include_bytes!("fixtures/uz1/udp_fake_scapy_ipv4.bin")[..],
        ),
        (
            bytes(V6),
            &include_bytes!("fixtures/uz1/udp_fake_scapy_ipv6.bin")[..],
        ),
    ] {
        let before = raw.clone();
        let candidate = run(&raw).unwrap();
        assert_eq!(candidate.parts.len(), 12);
        for part in &candidate.parts[..11] {
            let Part::Fake(fake) = part else {
                panic!("Ожидался fake")
            };
            assert_eq!(fake, expected); // Суммы и все байты независимо посчитаны Scapy.
            assert_eq!(parse_ip(fake).unwrap().payload, FAKE);
        }
        assert_eq!(candidate.parts[11], Part::Original(before.clone()));
        assert_eq!(raw, before);
    }
    assert!(safety::active_start_guard().is_ok()); // движок включён
    assert!(!safety::udp_target_verified());
}

#[test]
fn reject_wrong_sections_assets_lengths_checksums_and_fragments() {
    let p = plan();
    let raw = bytes(V4);
    assert_eq!(
        udp_candidate(&p, 1, &raw, Asset::GoogleQuic, asset),
        Err(Error::Section)
    );
    assert_eq!(
        udp_candidate(&p, 0, &raw, Asset::Stun, asset),
        Err(Error::AssetChoice)
    );
    assert_eq!(
        udp_candidate(&p, 0, &raw, Asset::GoogleQuic, |_| None),
        Err(Error::AssetMissing)
    );
    assert_eq!(
        udp_candidate(&p, 0, &raw, Asset::GoogleQuic, |_| Some(&[])),
        Err(Error::InvalidPayload)
    );
    let oversized = vec![0; 65508];
    assert_eq!(
        udp_candidate(&p, 0, &raw, Asset::GoogleQuic, |_| Some(&oversized)),
        Err(Error::InvalidPayload)
    );
    let mut wrong_port = raw.clone();
    wrong_port[22..24].copy_from_slice(&22u16.to_be_bytes());
    // checksum проверяется раньше выбора порта.
    assert!(run(&wrong_port).is_err());
    for index in [10, 12, 26, 28] {
        let mut damaged = raw.clone();
        damaged[index] ^= 1;
        assert!(run(&damaged).is_err(), "повреждение байта {index}");
    }
    let mut zero_sum = raw.clone();
    zero_sum[26..28].fill(0);
    assert_eq!(run(&zero_sum), Err(Error::UdpChecksum));
    let mut trailing = raw.clone();
    trailing.push(0);
    assert_eq!(run(&trailing), Err(Error::InvalidLength));
    let mut wrong_len = raw.clone();
    wrong_len[24..26].copy_from_slice(&10u16.to_be_bytes());
    assert_eq!(run(&wrong_len), Err(Error::InvalidLength));
    let mut fragment = raw.clone();
    fragment[6] |= 0x20;
    assert!(run(&fragment).is_err());
    for n in 0..raw.len() {
        assert!(run(&raw[..n]).is_err());
    }
    let mut v6 = bytes(V6);
    v6[46..48].fill(0);
    assert_eq!(run(&v6), Err(Error::UdpChecksum));
}

#[test]
fn supported_maximum_lengths_are_checked_before_u16_conversion() {
    let plan = plan();
    for (raw, maximum) in [(bytes(V4), 65507), (bytes(V6), 65527)] {
        let payload = vec![0x63; maximum];
        let result = udp_candidate(&plan, 0, &raw, Asset::GoogleQuic, |_| Some(&payload)).unwrap();
        let Part::Fake(fake) = &result.parts[0] else {
            panic!("Ожидался fake")
        };
        assert_eq!(parse_ip(fake).unwrap().payload.len(), maximum);
        let over = vec![0x63; maximum + 1];
        assert_eq!(
            udp_candidate(&plan, 0, &raw, Asset::GoogleQuic, |_| Some(&over)),
            Err(Error::InvalidPayload)
        );
    }
}

#[test]
fn arbitrary_short_inputs_never_panic_or_modify_the_input() {
    let plan = plan();
    let mut seed = 0x12345678u32;
    for len in 0..128 {
        for _ in 0..32 {
            let mut raw = Vec::with_capacity(len);
            for _ in 0..len {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                raw.push(seed as u8);
            }
            let before = raw.clone();
            let outcome = std::panic::catch_unwind(|| {
                udp_candidate(&plan, 0, &raw, Asset::GoogleQuic, asset)
            });
            assert!(outcome.is_ok());
            assert_eq!(raw, before);
        }
    }
}
