use umbranet_dpi::traffic::{
    application::Evidence,
    connections::{Config, Connections, Error as ConnectionError},
    offline_tcp::{self as adapter, Direction, Error, Handle},
    packet::{parse_ip, PacketError, Protocol},
    stream::StreamError,
};

#[derive(Clone, Copy)]
struct Tcp<'a> {
    seq: u32,
    ack: u32,
    flags: u8,
    options: &'a [u8],
    payload: &'a [u8],
}
fn tcp(seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Tcp<'_> {
    Tcp {
        seq,
        ack,
        flags,
        options: &[],
        payload,
    }
}
// Независимый построитель тестовых checksum, не вызывает проверяемый модуль.
fn fixture_sum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in bytes.chunks(2) {
        sum += (u32::from(pair[0]) << 8) | u32::from(*pair.get(1).unwrap_or(&0));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
fn seal(ip: &mut [u8]) {
    let v6 = ip[0] >> 4 == 6;
    let header = if v6 { 40 } else { ((ip[0] & 15) as usize) * 4 };
    let total = if v6 {
        40 + u16::from_be_bytes([ip[4], ip[5]]) as usize
    } else {
        u16::from_be_bytes([ip[2], ip[3]]) as usize
    };
    ip[header + 16..header + 18].fill(0);
    let mut pseudo = vec![];
    if v6 {
        pseudo.extend_from_slice(&ip[8..40]);
        pseudo.extend_from_slice(&((total - header) as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 6]);
    } else {
        pseudo.extend_from_slice(&ip[12..20]);
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&((total - header) as u16).to_be_bytes());
    }
    pseudo.extend_from_slice(&ip[header..total]);
    ip[header + 16..header + 18].copy_from_slice(&fixture_sum(&pseudo).to_be_bytes());
    if !v6 {
        ip[10..12].fill(0);
        let sum = fixture_sum(&ip[..header]);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
    }
}
fn packet(v6: bool, outgoing: bool, spec: Tcp<'_>) -> Vec<u8> {
    assert_eq!(spec.options.len() % 4, 0);
    let (src_port, dst_port) = if outgoing {
        (40000u16, 443u16)
    } else {
        (443, 40000)
    };
    let mut t = vec![0; 20];
    t[0..2].copy_from_slice(&src_port.to_be_bytes());
    t[2..4].copy_from_slice(&dst_port.to_be_bytes());
    t[4..8].copy_from_slice(&spec.seq.to_be_bytes());
    t[8..12].copy_from_slice(&spec.ack.to_be_bytes());
    t[12] = (((20 + spec.options.len()) / 4) as u8) << 4;
    t[13] = spec.flags;
    t[14..16].copy_from_slice(&1234u16.to_be_bytes());
    t.extend_from_slice(spec.options);
    t.extend_from_slice(spec.payload);
    let mut ip = vec![0; if v6 { 40 } else { 20 }];
    if v6 {
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&(t.len() as u16).to_be_bytes());
        ip[6] = 6;
        ip[8] = 0x20;
        ip[9] = 1;
        ip[23] = if outgoing { 1 } else { 2 };
        ip[24] = 0x20;
        ip[25] = 1;
        ip[39] = if outgoing { 2 } else { 1 };
    } else {
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + t.len()) as u16).to_be_bytes());
        ip[9] = 6;
        ip[12..16].copy_from_slice(if outgoing {
            &[192, 0, 2, 1]
        } else {
            &[198, 51, 100, 2]
        });
        ip[16..20].copy_from_slice(if outgoing {
            &[198, 51, 100, 2]
        } else {
            &[192, 0, 2, 1]
        });
    }
    ip.extend_from_slice(&t);
    seal(&mut ip);
    ip
}
fn table() -> Connections {
    Connections::new(Config::new(3, 512, 10, 30, 5).unwrap())
}
fn handshake(c: &mut Connections, v6: bool) -> Handle {
    let h = adapter::open(c, &packet(v6, true, tcp(100, 0, 2, b"")), 1).unwrap();
    adapter::syn_ack(c, &h, &packet(v6, false, tcp(500, 101, 0x12, b"")), 2).unwrap();
    adapter::client_ack(c, &h, &packet(v6, true, tcp(101, 501, 0x10, b"")), 3).unwrap();
    h
}
fn hello(ech: bool) -> Vec<u8> {
    let host = b"example.com";
    let mut names = vec![0, 0, host.len() as u8];
    names.extend_from_slice(host);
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
    let mut hs = vec![1, 0, 0, body.len() as u8];
    hs.extend_from_slice(&body);
    let mut record = vec![22, 3, 1];
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

#[test]
fn extracts_fields_options_and_respects_ip_total_length() {
    for v6 in [false, true] {
        let mut raw = packet(
            v6,
            true,
            Tcp {
                seq: 0x01020304,
                ack: 0xa0b0c0d0,
                flags: 0x18,
                options: &[2, 4, 5, 6],
                payload: b"ABC",
            },
        );
        raw.extend_from_slice(b"ignored trailing bytes");
        let p = parse_ip(&raw).unwrap();
        let t = p.tcp.unwrap();
        assert_eq!(p.protocol, Protocol::Tcp);
        assert_eq!(
            (t.sequence, t.acknowledgment, t.flags, t.window),
            (0x01020304, 0xa0b0c0d0, 0x18, 1234)
        );
        assert_eq!(t.options, &[2, 4, 5, 6]);
        assert_eq!(p.payload, b"ABC");
    }
}

#[test]
fn ipv4_and_ipv6_synthetic_handshakes_reassemble_http_and_close() {
    for v6 in [false, true] {
        let mut c = table();
        let h = handshake(&mut c, v6);
        let data = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        adapter::payload(
            &mut c,
            &h,
            &packet(v6, true, tcp(111, 501, 0x18, &data[10..])),
            4,
        )
        .unwrap();
        assert_eq!(adapter::evidence(&mut c, &h, 4), Ok(Evidence::Unknown));
        let first = packet(v6, true, tcp(101, 501, 0x10, &data[..10]));
        adapter::payload(&mut c, &h, &first, 5).unwrap();
        adapter::payload(&mut c, &h, &first, 5).unwrap();
        assert_eq!(
            adapter::evidence(&mut c, &h, 5),
            Ok(Evidence::HttpHost("example.com".into()))
        );
        adapter::close(
            &mut c,
            &h,
            &packet(v6, false, tcp(501, 101, 0x11, b"")),
            Direction::Inbound,
            6,
        )
        .unwrap();
        assert_eq!(
            adapter::evidence(&mut c, &h, 6),
            Err(Error::Connection(ConnectionError::NotFound))
        );
    }
}

#[test]
fn synthetic_tls_and_ech_at_every_tcp_split() {
    for ech in [false, true] {
        let bytes = hello(ech);
        for split in 1..bytes.len() {
            let mut c = table();
            let h = handshake(&mut c, false);
            adapter::payload(
                &mut c,
                &h,
                &packet(
                    false,
                    true,
                    tcp(101 + split as u32, 501, 0x18, &bytes[split..]),
                ),
                4,
            )
            .unwrap();
            assert_eq!(adapter::evidence(&mut c, &h, 4), Ok(Evidence::Unknown));
            adapter::payload(
                &mut c,
                &h,
                &packet(false, true, tcp(101, 501, 0x18, &bytes[..split])),
                5,
            )
            .unwrap();
            let expected = if ech {
                Evidence::EncryptedClientHello
            } else {
                Evidence::TlsServerName("example.com".into())
            };
            assert_eq!(adapter::evidence(&mut c, &h, 5), Ok(expected));
        }
    }
}

#[test]
fn incorrect_ack_and_duplicate_data_conflict_retire_flow() {
    let mut c = table();
    let h = adapter::open(&mut c, &packet(false, true, tcp(100, 0, 2, b"")), 1).unwrap();
    assert_eq!(
        adapter::syn_ack(
            &mut c,
            &h,
            &packet(false, false, tcp(500, 99, 0x12, b"")),
            2
        ),
        Err(Error::Connection(ConnectionError::InvalidHandshake))
    );
    let mut c = table();
    let h = handshake(&mut c, false);
    adapter::payload(
        &mut c,
        &h,
        &packet(false, true, tcp(101, 501, 0x18, b"abc")),
        4,
    )
    .unwrap();
    assert_eq!(
        adapter::payload(
            &mut c,
            &h,
            &packet(false, true, tcp(102, 501, 0x18, b"x")),
            5
        ),
        Err(Error::Connection(ConnectionError::Prefix(
            StreamError::ConflictingOverlap
        )))
    );
    assert_eq!(
        adapter::evidence(&mut c, &h, 5),
        Err(Error::Connection(ConnectionError::NotFound))
    );
}

#[test]
fn mismatch_of_tuple_and_direction_never_changes_other_flow() {
    let mut c = table();
    let h = handshake(&mut c, false);
    let mut wrong = packet(false, true, tcp(101, 501, 0x10, b"x"));
    wrong[21] ^= 1;
    seal(&mut wrong);
    assert_eq!(
        adapter::payload(&mut c, &h, &wrong, 4),
        Err(Error::FlowMismatch)
    );
    let wrong_direction = packet(false, false, tcp(101, 501, 0x10, b"x"));
    assert_eq!(
        adapter::payload(&mut c, &h, &wrong_direction, 4),
        Err(Error::FlowMismatch)
    );
    assert_eq!(adapter::evidence(&mut c, &h, 4), Ok(Evidence::Unknown));
}

#[test]
fn unsupported_flags_retire_matching_flow_and_do_not_yield_evidence() {
    for flags in [0, 2, 4, 0x11, 0x30, 0x50, 0x90] {
        let mut c = table();
        let h = handshake(&mut c, false);
        assert_eq!(
            adapter::payload(
                &mut c,
                &h,
                &packet(false, true, tcp(101, 501, flags, b"x")),
                4
            ),
            Err(Error::UnexpectedTcpShape)
        );
        assert_eq!(
            adapter::evidence(&mut c, &h, 4),
            Err(Error::Connection(ConnectionError::NotFound))
        );
    }
}

#[test]
fn truncated_fragmented_and_unsupported_packets_disable_model() {
    let base = packet(false, true, tcp(101, 501, 0x18, b"x"));
    let mut fragmented = base.clone();
    fragmented[6] = 0x20;
    let mut bad_offset = base.clone();
    bad_offset[32] = 0x40;
    let mut reserved = base.clone();
    reserved[32] |= 1;
    let mut urgent = base.clone();
    urgent[39] = 1;
    let tcp_options = packet(
        false,
        true,
        Tcp {
            options: &[30, 4, 0, 0],
            ..tcp(101, 501, 0x18, b"x")
        },
    );
    for bad in [
        &base[..19],
        &fragmented[..],
        &bad_offset[..],
        &reserved[..],
        &urgent[..],
        &tcp_options[..],
    ] {
        let mut c = table();
        let h = handshake(&mut c, false);
        assert!(adapter::payload(&mut c, &h, bad, 4).is_err());
        assert!(!c.is_available());
        assert_eq!(
            adapter::evidence(&mut c, &h, 4),
            Err(Error::Connection(ConnectionError::Unavailable))
        );
    }
    assert_eq!(parse_ip(&fragmented), Err(PacketError::Fragmented));
    assert_eq!(parse_ip(&bad_offset), Err(PacketError::Invalid));
}

#[test]
fn delayed_handles_do_not_affect_reused_tuple() {
    let mut c = table();
    let old = handshake(&mut c, false);
    adapter::close(
        &mut c,
        &old,
        &packet(false, true, tcp(101, 501, 0x14, b"")),
        Direction::Outbound,
        4,
    )
    .unwrap();
    let new = adapter::open(&mut c, &packet(false, true, tcp(200, 0, 2, b"")), 9).unwrap();
    assert_eq!(
        adapter::syn_ack(
            &mut c,
            &old,
            &packet(false, false, tcp(500, 101, 0x12, b"")),
            9
        ),
        Err(Error::Connection(ConnectionError::StaleToken))
    );
    adapter::syn_ack(
        &mut c,
        &new,
        &packet(false, false, tcp(600, 201, 0x12, b"")),
        9,
    )
    .unwrap();
    adapter::client_ack(
        &mut c,
        &new,
        &packet(false, true, tcp(201, 601, 0x10, b"")),
        9,
    )
    .unwrap();
    assert_eq!(adapter::evidence(&mut c, &new, 9), Ok(Evidence::Unknown));
}

#[test]
fn arbitrary_short_packets_do_not_panic() {
    let mut seed = 0x12345678u32;
    for len in 0..500 {
        let mut bytes = vec![0; len % 140];
        for b in &mut bytes {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            *b = seed as u8;
        }
        let _ = parse_ip(&bytes);
        let mut c = table();
        let _ = adapter::open(&mut c, &bytes, 0);
    }
}

#[test]
fn unsupported_ip_options_ipv6_extensions_and_reserved_ip_flag_are_rejected() {
    let mut options = packet(false, true, tcp(100, 0, 2, b""));
    options[0] = 0x46;
    options.splice(20..20, [1, 1, 1, 1]);
    let len = options.len() as u16;
    options[2..4].copy_from_slice(&len.to_be_bytes());
    let mut reserved = packet(false, true, tcp(100, 0, 2, b""));
    reserved[6] = 0x80;
    let mut extension = packet(true, true, tcp(100, 0, 2, b""));
    extension[6] = 44;
    let mut udp = packet(false, true, tcp(100, 0, 2, b""));
    udp[9] = 17;
    for bytes in [options, reserved, extension, udp] {
        let mut c = table();
        assert!(adapter::open(&mut c, &bytes, 0).is_err());
        assert!(!c.is_available());
    }
}

#[test]
fn syn_payload_final_ack_payload_and_wrong_close_shape_do_not_create_evidence() {
    let mut c = table();
    let early = packet(false, true, tcp(100, 0, 2, b"early data"));
    assert_eq!(
        adapter::open(&mut c, &early, 0),
        Err(Error::UnexpectedTcpShape)
    );
    assert!(!c.is_available());
    let mut c = table();
    let h = adapter::open(&mut c, &packet(false, true, tcp(100, 0, 2, b"")), 1).unwrap();
    adapter::syn_ack(
        &mut c,
        &h,
        &packet(false, false, tcp(500, 101, 0x12, b"")),
        2,
    )
    .unwrap();
    assert_eq!(
        adapter::client_ack(
            &mut c,
            &h,
            &packet(false, true, tcp(101, 501, 0x10, b"data")),
            3
        ),
        Err(Error::UnexpectedTcpShape)
    );
    assert_eq!(
        adapter::evidence(&mut c, &h, 3),
        Err(Error::Connection(ConnectionError::NotFound))
    );
    let mut c = table();
    let h = handshake(&mut c, false);
    assert_eq!(
        adapter::close(
            &mut c,
            &h,
            &packet(false, true, tcp(101, 501, 0x15, b"")),
            Direction::Outbound,
            4
        ),
        Err(Error::UnexpectedTcpShape)
    );
    assert_eq!(
        adapter::evidence(&mut c, &h, 4),
        Err(Error::Connection(ConnectionError::NotFound))
    );
}

#[test]
fn all_shorter_captures_fail_and_backward_time_invalidates() {
    let raw = packet(false, true, tcp(100, 0, 2, b""));
    for len in 0..raw.len() {
        let mut c = table();
        assert!(adapter::open(&mut c, &raw[..len], 1).is_err());
        assert!(!c.is_available());
    }
    let mut c = table();
    let h = handshake(&mut c, false);
    assert_eq!(
        adapter::payload(
            &mut c,
            &h,
            &packet(false, true, tcp(101, 501, 0x18, b"x")),
            2
        ),
        Err(Error::Connection(ConnectionError::ClockWentBackwards))
    );
    assert!(!c.is_available());
}

#[test]
fn common_tcp_options_work_through_synthetic_handshake_and_data() {
    let syn_options = [
        2, 4, 5, 180, 4, 2, 8, 10, 0, 0, 0, 9, 0, 0, 0, 0, 1, 3, 3, 7,
    ];
    let timestamp = [1, 1, 8, 10, 0, 0, 0, 10, 0, 0, 0, 9];
    for v6 in [false, true] {
        let mut c = table();
        let syn = packet(
            v6,
            true,
            Tcp {
                options: &syn_options,
                ..tcp(100, 0, 2, b"")
            },
        );
        let h = adapter::open(&mut c, &syn, 1).unwrap();
        let syn_ack = packet(
            v6,
            false,
            Tcp {
                options: &syn_options,
                ..tcp(500, 101, 0x12, b"")
            },
        );
        adapter::syn_ack(&mut c, &h, &syn_ack, 2).unwrap();
        let ack = packet(
            v6,
            true,
            Tcp {
                options: &timestamp,
                ..tcp(101, 501, 0x10, b"")
            },
        );
        adapter::client_ack(&mut c, &h, &ack, 3).unwrap();
        let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let data = packet(
            v6,
            true,
            Tcp {
                options: &timestamp,
                ..tcp(101, 501, 0x18, request)
            },
        );
        adapter::payload(&mut c, &h, &data, 4).unwrap();
        assert_eq!(
            adapter::evidence(&mut c, &h, 4),
            Ok(Evidence::HttpHost("example.com".into()))
        );
    }
}

#[test]
fn checksum_and_option_failures_invalidate_the_offline_model() {
    use umbranet_dpi::traffic::{checksum::ChecksumError, tcp_options::OptionError};
    for v6 in [false, true] {
        let mut c = table();
        let h = handshake(&mut c, v6);
        let mut data = packet(v6, true, tcp(101, 501, 0x18, b"abc"));
        *data.last_mut().unwrap() ^= 1;
        assert_eq!(
            adapter::payload(&mut c, &h, &data, 4),
            Err(Error::Checksum(ChecksumError::Tcp))
        );
        assert!(!c.is_available());
        let mut c = table();
        let h = handshake(&mut c, v6);
        let invalid = packet(
            v6,
            true,
            Tcp {
                options: &[2, 4, 5, 180],
                ..tcp(101, 501, 0x18, b"x")
            },
        );
        assert_eq!(
            adapter::payload(&mut c, &h, &invalid, 4),
            Err(Error::TcpOptions(OptionError::WrongContext))
        );
        assert!(!c.is_available());
    }
    let mut c = table();
    let h = handshake(&mut c, false);
    let mut data = packet(false, true, tcp(101, 501, 0x18, b"x"));
    data[8] ^= 1;
    assert_eq!(
        adapter::payload(&mut c, &h, &data, 4),
        Err(Error::Checksum(ChecksumError::Ipv4Header))
    );
    assert!(!c.is_available());
}

#[test]
fn split_fixture_round_trip_and_selected_domain_classification_are_offline_only() {
    use umbranet_dpi::{
        catalog::Catalog,
        selection::Selection,
        strategy::Strategy,
        traffic::{
            classifier::{classify, Match},
            synthetic_split::split_fixture,
        },
    };
    let catalog = Catalog::from_json(include_str!("../services.json")).unwrap();
    let strategy =
        Strategy::from_json(include_str!("../../../strtegs_Uz/pass-through.json")).unwrap();
    let mut selected = Selection::default();
    selected.add_domain("example.com").unwrap();
    let snapshot = selected.snapshot(&catalog, &strategy).unwrap();
    for ech in [false, true] {
        for v6 in [false, true] {
            let mut c = table();
            let h = handshake(&mut c, v6);
            let raw = packet(v6, true, tcp(101, 501, 0x18, &hello(ech)));
            let segments = split_fixture(&raw, &[1, 12]).unwrap();
            for segment in segments.iter().rev() {
                adapter::payload(&mut c, &h, segment.bytes(), 4).unwrap();
            }
            let result = adapter::evidence(&mut c, &h, 4).unwrap();
            if ech {
                assert_eq!(result, Evidence::EncryptedClientHello);
                assert_eq!(classify(&snapshot, &result, None), Match::Unknown);
            } else {
                assert_eq!(result, Evidence::TlsServerName("example.com".into()));
                assert_eq!(
                    classify(&snapshot, &result, None),
                    Match::Domain("example.com".into())
                );
                let empty = Selection::default().snapshot(&catalog, &strategy).unwrap();
                assert_eq!(classify(&empty, &result, None), Match::Unknown);
            }
        }
    }
}

#[test]
fn initial_payload_ack_must_match_observed_syn_ack_and_revokes_candidate() {
    for v6 in [false, true] {
        for bad_ack in [0, 500, 502, u32::MAX] {
            let mut c = table();
            let h = handshake(&mut c, v6);
            let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
            adapter::payload(
                &mut c,
                &h,
                &packet(v6, true, tcp(101, 501, 0x18, request)),
                4,
            )
            .unwrap();
            assert_eq!(
                adapter::evidence(&mut c, &h, 4),
                Ok(Evidence::HttpHost("example.com".into()))
            );
            assert_eq!(
                adapter::payload(
                    &mut c,
                    &h,
                    &packet(v6, true, tcp(101, bad_ack, 0x18, request)),
                    5
                ),
                Err(Error::Connection(ConnectionError::UnexpectedAck))
            );
            assert_eq!(
                adapter::evidence(&mut c, &h, 5),
                Err(Error::Connection(ConnectionError::NotFound))
            );
            assert!(c.is_available()); // quarantine only that tuple
        }
    }
}

#[test]
fn server_isn_wraparound_and_stale_handle_cannot_retire_new_flow() {
    for v6 in [false, true] {
        let mut c = table();
        let old = adapter::open(&mut c, &packet(v6, true, tcp(100, 0, 2, b"")), 1).unwrap();
        adapter::syn_ack(
            &mut c,
            &old,
            &packet(v6, false, tcp(u32::MAX, 101, 0x12, b"")),
            2,
        )
        .unwrap();
        adapter::client_ack(&mut c, &old, &packet(v6, true, tcp(101, 0, 0x10, b"")), 3).unwrap();
        let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        adapter::payload(
            &mut c,
            &old,
            &packet(v6, true, tcp(101, 0, 0x18, request)),
            4,
        )
        .unwrap();
        assert_eq!(
            adapter::evidence(&mut c, &old, 4),
            Ok(Evidence::HttpHost("example.com".into()))
        );
        adapter::close(
            &mut c,
            &old,
            &packet(v6, true, tcp(101, 0, 0x14, b"")),
            Direction::Outbound,
            5,
        )
        .unwrap();
        let new = adapter::open(&mut c, &packet(v6, true, tcp(200, 0, 2, b"")), 10).unwrap();
        adapter::syn_ack(
            &mut c,
            &new,
            &packet(v6, false, tcp(600, 201, 0x12, b"")),
            10,
        )
        .unwrap();
        adapter::client_ack(
            &mut c,
            &new,
            &packet(v6, true, tcp(201, 601, 0x10, b"")),
            10,
        )
        .unwrap();
        assert_eq!(
            adapter::payload(
                &mut c,
                &old,
                &packet(v6, true, tcp(201, 999, 0x18, request)),
                10
            ),
            Err(Error::Connection(ConnectionError::StaleToken))
        );
        adapter::payload(
            &mut c,
            &new,
            &packet(v6, true, tcp(201, 601, 0x18, request)),
            10,
        )
        .unwrap();
        assert_eq!(
            adapter::evidence(&mut c, &new, 10),
            Ok(Evidence::HttpHost("example.com".into()))
        );
    }
}

#[test]
fn trailing_bytes_in_packet_are_not_flow_evidence() {
    for v6 in [false, true] {
        let mut c = table();
        let h = handshake(&mut c, v6);
        let mut data = packet(
            v6,
            true,
            tcp(
                101,
                501,
                0x18,
                b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            ),
        );
        data.push(0);
        assert_eq!(
            adapter::payload(&mut c, &h, &data, 4),
            Err(Error::UnsupportedPacket)
        );
        assert!(!c.is_available());
        assert_eq!(
            adapter::evidence(&mut c, &h, 4),
            Err(Error::Connection(ConnectionError::Unavailable))
        );
    }
}

#[test]
fn mismatched_ack_quarantines_only_its_tuple_not_other_connections() {
    fn with_local_port(mut raw: Vec<u8>, v6: bool, outgoing: bool, port: u16) -> Vec<u8> {
        let offset = (if v6 { 40 } else { 20 }) + if outgoing { 0 } else { 2 };
        raw[offset..offset + 2].copy_from_slice(&port.to_be_bytes());
        seal(&mut raw);
        raw
    }
    for v6 in [false, true] {
        let mut c = table();
        let first = handshake(&mut c, v6);
        let p = |out, spec| with_local_port(packet(v6, out, spec), v6, out, 40001);
        let second = adapter::open(&mut c, &p(true, tcp(200, 0, 2, b"")), 3).unwrap();
        adapter::syn_ack(&mut c, &second, &p(false, tcp(600, 201, 0x12, b"")), 3).unwrap();
        adapter::client_ack(&mut c, &second, &p(true, tcp(201, 601, 0x10, b"")), 3).unwrap();
        let selected = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        adapter::payload(
            &mut c,
            &first,
            &packet(v6, true, tcp(101, 501, 0x18, selected)),
            4,
        )
        .unwrap();
        adapter::payload(&mut c, &second, &p(true, tcp(201, 601, 0x18, selected)), 4).unwrap();
        assert_eq!(
            adapter::payload(
                &mut c,
                &first,
                &packet(v6, true, tcp(101, 502, 0x18, selected)),
                5
            ),
            Err(Error::Connection(ConnectionError::UnexpectedAck))
        );
        assert_eq!(
            adapter::evidence(&mut c, &first, 5),
            Err(Error::Connection(ConnectionError::NotFound))
        );
        assert_eq!(
            adapter::evidence(&mut c, &second, 5),
            Ok(Evidence::HttpHost("example.com".into()))
        );
        assert_eq!(
            adapter::open(&mut c, &packet(v6, true, tcp(300, 0, 2, b"")), 5),
            Err(Error::Connection(ConnectionError::KeyBusy))
        );
    }
}

fn observed_handshake(c: &mut Connections, v6: bool) {
    use adapter::Observation::Tracking;
    assert_eq!(
        adapter::observe(
            c,
            &packet(v6, true, tcp(100, 0, 2, b"")),
            Direction::Outbound,
            1
        ),
        Ok(Tracking)
    );
    assert_eq!(
        adapter::observe(
            c,
            &packet(v6, false, tcp(500, 101, 0x12, b"")),
            Direction::Inbound,
            2
        ),
        Ok(Tracking)
    );
    assert_eq!(
        adapter::observe(
            c,
            &packet(v6, true, tcp(101, 501, 0x10, b"")),
            Direction::Outbound,
            3
        ),
        Ok(Tracking)
    );
}

#[test]
fn automatic_packet_routing_collects_only_contiguous_selected_domain_candidate() {
    use adapter::Observation::{Candidate, Tracking, Untracked};
    use umbranet_dpi::{
        catalog::Catalog,
        selection::Selection,
        strategy::Strategy,
        traffic::classifier::{classify, Match},
    };
    let catalog = Catalog::from_json(include_str!("../services.json")).unwrap();
    let strategy =
        Strategy::from_json(include_str!("../../../strtegs_Uz/pass-through.json")).unwrap();
    let mut selected = Selection::default();
    selected.add_domain("example.com").unwrap();
    let snapshot = selected.snapshot(&catalog, &strategy).unwrap();
    for v6 in [false, true] {
        let mut c = table();
        let req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let early = packet(v6, true, tcp(101, 501, 0x18, req));
        assert_eq!(
            adapter::observe(&mut c, &early, Direction::Outbound, 0),
            Ok(Untracked)
        );
        observed_handshake(&mut c, v6);
        let tail = packet(v6, true, tcp(111, 501, 0x18, &req[10..]));
        assert!(matches!(
            adapter::observe(&mut c, &tail, Direction::Outbound, 4),
            Ok(Candidate {
                evidence: Evidence::Unknown,
                ..
            })
        ));
        let head = packet(v6, true, tcp(101, 501, 0x18, &req[..10]));
        let result = adapter::observe(&mut c, &head, Direction::Outbound, 5).unwrap();
        let Candidate {
            key,
            token,
            evidence,
        } = result
        else {
            panic!("expected evidence");
        };
        assert_eq!(c.evidence(&key, token, 5), Ok(evidence.clone()));
        assert_eq!(
            classify(&snapshot, &evidence, None),
            Match::Domain("example.com".into())
        );
        assert_eq!(
            classify(
                &Selection::default().snapshot(&catalog, &strategy).unwrap(),
                &evidence,
                None
            ),
            Match::Unknown
        );
        let close = packet(v6, false, tcp(501, 101, 0x11, b""));
        assert_eq!(
            adapter::observe(&mut c, &close, Direction::Inbound, 6),
            Ok(adapter::Observation::Closed)
        );
        assert_eq!(c.evidence(&key, token, 6), Err(ConnectionError::NotFound));
        assert_eq!(
            adapter::observe(&mut c, &head, Direction::Outbound, 6),
            Ok(Untracked)
        );
        assert_eq!(
            adapter::observe(
                &mut c,
                &packet(v6, true, tcp(300, 0, 2, b"")),
                Direction::Outbound,
                6
            ),
            Err(Error::Connection(ConnectionError::KeyBusy))
        );
        assert_eq!(
            adapter::observe(
                &mut c,
                &packet(v6, true, tcp(300, 0, 2, b"")),
                Direction::Outbound,
                11
            ),
            Ok(Tracking)
        );
    }
}

#[test]
fn automatic_router_rejects_wrong_ack_conflicts_and_unmodelled_inbound_data() {
    use adapter::Observation::{Candidate, Untracked};
    for v6 in [false, true] {
        for bad in [
            packet(v6, true, tcp(101, 502, 0x18, b"x")),
            packet(v6, false, tcp(501, 101, 0x18, b"server data")),
        ] {
            let direction = if bad == packet(v6, true, tcp(101, 502, 0x18, b"x")) {
                Direction::Outbound
            } else {
                Direction::Inbound
            };
            let mut c = table();
            observed_handshake(&mut c, v6);
            assert!(adapter::observe(&mut c, &bad, direction, 4).is_err());
            let data = packet(v6, true, tcp(101, 501, 0x18, b"x"));
            assert_eq!(
                adapter::observe(&mut c, &data, Direction::Outbound, 4),
                Ok(Untracked)
            );
        }
        let mut c = table();
        observed_handshake(&mut c, v6);
        assert!(matches!(
            adapter::observe(
                &mut c,
                &packet(v6, true, tcp(101, 501, 0x18, b"abc")),
                Direction::Outbound,
                4
            ),
            Ok(Candidate {
                evidence: Evidence::Unknown,
                ..
            })
        ));
        assert_eq!(
            adapter::observe(
                &mut c,
                &packet(v6, true, tcp(102, 501, 0x18, b"X")),
                Direction::Outbound,
                5
            ),
            Err(Error::Connection(ConnectionError::Prefix(
                StreamError::ConflictingOverlap
            )))
        );
    }
}

#[test]
fn automatic_router_rejects_duplicate_syn_and_source_loss_disables_all() {
    use adapter::Observation::{Tracking, Untracked};
    let mut c = table();
    let syn = packet(false, true, tcp(100, 0, 2, b""));
    assert_eq!(
        adapter::observe(&mut c, &syn, Direction::Outbound, 1),
        Ok(Tracking)
    );
    assert_eq!(
        adapter::observe(&mut c, &syn, Direction::Outbound, 2),
        Err(Error::Connection(ConnectionError::KeyBusy))
    );
    let syn_ack = packet(false, false, tcp(500, 101, 0x12, b""));
    assert_eq!(
        adapter::observe(&mut c, &syn_ack, Direction::Inbound, 2),
        Ok(Untracked)
    );
    c.invalidate(); // observer must signal lost/uncertain capture
    assert_eq!(
        adapter::observe(&mut c, &syn, Direction::Outbound, 3),
        Err(Error::Connection(ConnectionError::Unavailable))
    );
}

#[test]
fn automatic_router_ech_and_invalid_capture_never_become_domain_evidence() {
    use adapter::Observation::Candidate;
    for v6 in [false, true] {
        let mut c = table();
        observed_handshake(&mut c, v6);
        let ech = packet(v6, true, tcp(101, 501, 0x18, &hello(true)));
        assert!(matches!(
            adapter::observe(&mut c, &ech, Direction::Outbound, 4),
            Ok(Candidate {
                evidence: Evidence::EncryptedClientHello,
                ..
            })
        ));
        let mut truncated = ech.clone();
        truncated.pop();
        assert!(adapter::observe(&mut c, &truncated, Direction::Outbound, 5).is_err());
        assert!(!c.is_available());
        assert_eq!(
            adapter::observe(&mut c, &ech, Direction::Outbound, 5),
            Err(Error::Connection(ConnectionError::Unavailable))
        );
    }
}

#[test]
fn automatic_router_scopes_candidates_to_distinct_flow_tokens_and_plan() {
    use adapter::Observation::Candidate;
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };
    use umbranet_dpi::{store::Store, strategy::Strategy, traffic::classifier::Match};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "umbra-router-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).unwrap();
    let mut store = Store::open(&dir).unwrap();
    store.apply("add_domain", "example.com", true).unwrap();
    let strategy =
        Strategy::from_json(include_str!("../../../strtegs_Uz/pass-through.json")).unwrap();
    let plan = store.prepare_session(&strategy).unwrap();
    for v6 in [false, true] {
        let mut c = table();
        observed_handshake(&mut c, v6);
        let second_packet = |out: bool, spec: Tcp<'_>| {
            let mut p = packet(v6, out, spec);
            let offset = (if v6 { 40 } else { 20 }) + if out { 0 } else { 2 };
            p[offset..offset + 2].copy_from_slice(&40001u16.to_be_bytes());
            seal(&mut p);
            p
        };
        adapter::observe(
            &mut c,
            &second_packet(true, tcp(200, 0, 2, b"")),
            Direction::Outbound,
            3,
        )
        .unwrap();
        adapter::observe(
            &mut c,
            &second_packet(false, tcp(600, 201, 0x12, b"")),
            Direction::Inbound,
            3,
        )
        .unwrap();
        adapter::observe(
            &mut c,
            &second_packet(true, tcp(201, 601, 0x10, b"")),
            Direction::Outbound,
            3,
        )
        .unwrap();
        let selected = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let other = b"GET / HTTP/1.1\r\nHost: other.example\r\n\r\n";
        let Candidate {
            key: k1, token: t1, ..
        } = adapter::observe(
            &mut c,
            &packet(v6, true, tcp(101, 501, 0x18, selected)),
            Direction::Outbound,
            4,
        )
        .unwrap()
        else {
            panic!()
        };
        let Candidate {
            key: k2, token: t2, ..
        } = adapter::observe(
            &mut c,
            &second_packet(true, tcp(201, 601, 0x18, other)),
            Direction::Outbound,
            4,
        )
        .unwrap()
        else {
            panic!()
        };
        assert_ne!(k1, k2);
        assert_ne!(t1, t2);
        assert_eq!(
            plan.offline_tcp_candidate(&mut c, &k1, t1, 4),
            Ok(Match::Domain("example.com".into()))
        );
        assert_eq!(
            plan.offline_tcp_candidate(&mut c, &k2, t2, 4),
            Ok(Match::Unknown)
        );
        assert_eq!(
            plan.offline_tcp_candidate(&mut c, &k2, t1, 4),
            Err(ConnectionError::StaleToken)
        );
        assert!(adapter::observe(
            &mut c,
            &packet(v6, true, tcp(101, 501, 0x18, b"X")),
            Direction::Outbound,
            5
        )
        .is_err());
        assert_eq!(
            plan.offline_tcp_candidate(&mut c, &k1, t1, 5),
            Err(ConnectionError::NotFound)
        );
        assert_eq!(
            plan.offline_tcp_candidate(&mut c, &k2, t2, 5),
            Ok(Match::Unknown)
        );
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn automatic_router_capacity_never_evicts_or_crosses_connections() {
    use adapter::Observation::{Candidate, Tracking};
    let mut c = table();
    observed_handshake(&mut c, false);
    for port in [40001u16, 40002] {
        let mut syn = packet(false, true, tcp(200, 0, 2, b""));
        syn[20..22].copy_from_slice(&port.to_be_bytes());
        seal(&mut syn);
        assert_eq!(
            adapter::observe(&mut c, &syn, Direction::Outbound, 3),
            Ok(Tracking)
        );
    }
    let mut fourth = packet(false, true, tcp(200, 0, 2, b""));
    fourth[20..22].copy_from_slice(&40003u16.to_be_bytes());
    seal(&mut fourth);
    assert_eq!(
        adapter::observe(&mut c, &fourth, Direction::Outbound, 4),
        Err(Error::Connection(ConnectionError::Capacity))
    );
    let req = packet(
        false,
        true,
        tcp(
            101,
            501,
            0x18,
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ),
    );
    assert!(matches!(
        adapter::observe(&mut c, &req, Direction::Outbound, 4),
        Ok(Candidate {
            evidence: Evidence::HttpHost(_),
            ..
        })
    ));
}

#[test]
fn automatic_router_never_reuses_an_expired_flow_for_payload() {
    use adapter::Observation::Untracked;
    let mut c = table();
    observed_handshake(&mut c, false);
    let data = packet(
        false,
        true,
        tcp(
            101,
            501,
            0x18,
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ),
    );
    assert_eq!(
        adapter::observe(&mut c, &data, Direction::Outbound, 13),
        Ok(Untracked)
    );
    assert_eq!(
        adapter::observe(&mut c, &data, Direction::Outbound, 12),
        Err(Error::Connection(ConnectionError::ClockWentBackwards))
    );
    assert!(!c.is_available());
}

#[test]
fn offline_timestamp_fixture_changes_only_tsval_and_checksum() {
    use umbranet_dpi::traffic::synthetic_timestamp::{replace_tsval_fixture, Error};
    for v6 in [false, true] {
        // NOP,NOP,TS(10): TSval=0x10203040, TSecr=0x50607080.
        let options = [1, 1, 8, 10, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let raw = packet(
            v6,
            true,
            Tcp {
                options: &options,
                ..tcp(101, 501, 0x18, b"example")
            },
        );
        let out = replace_tsval_fixture(&raw, 0).unwrap();
        let p = parse_ip(out.bytes()).unwrap();
        assert_eq!(p.payload, b"example");
        assert_eq!(
            p.tcp.unwrap().options,
            &[1, 1, 8, 10, 0, 0, 0, 0, 0x50, 0x60, 0x70, 0x80]
        );
        let ip_len = if v6 { 40 } else { 20 };
        let mut expected = raw.clone();
        expected[ip_len + 24..ip_len + 28].fill(0);
        seal(&mut expected); // Independent fixture checksum calculation.
        assert_eq!(out.bytes(), expected);
        let no_ts = packet(v6, true, tcp(101, 501, 0x18, b"example"));
        assert_eq!(replace_tsval_fixture(&no_ts, 0), Err(Error::NoTimestamp));
        let mut bad_sum = raw.clone();
        *bad_sum.last_mut().unwrap() ^= 1;
        assert!(matches!(
            replace_tsval_fixture(&bad_sum, 0),
            Err(Error::Checksum(_))
        ));
        let mut trailing = raw.clone();
        trailing.push(0);
        assert_eq!(replace_tsval_fixture(&trailing, 0), Err(Error::Unsupported));
        let bad_opt = [8, 9, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0];
        let malformed = packet(
            v6,
            true,
            Tcp {
                options: &bad_opt,
                ..tcp(101, 501, 0x18, b"abc")
            },
        );
        assert!(matches!(
            replace_tsval_fixture(&malformed, 0),
            Err(Error::Options(_))
        ));
    }
}

#[test]
fn offline_timestamp_rejects_syn_duplicate_ts_and_never_panics_on_short_inputs() {
    use umbranet_dpi::traffic::synthetic_timestamp::{replace_tsval_fixture, Error};
    let options = [1, 1, 8, 10, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    let syn = packet(
        false,
        true,
        Tcp {
            options: &options,
            ..tcp(100, 0, 0x02, b"data")
        },
    );
    assert_eq!(replace_tsval_fixture(&syn, 0), Err(Error::Unsupported));
    let duplicate = [8, 10, 0, 0, 0, 1, 0, 0, 0, 1, 8, 10, 0, 0, 0, 2, 0, 0, 0, 2];
    let raw = packet(
        false,
        true,
        Tcp {
            options: &duplicate,
            ..tcp(101, 501, 0x18, b"x")
        },
    );
    assert!(matches!(
        replace_tsval_fixture(&raw, 0),
        Err(Error::Options(_))
    ));
    let mut seed = 0x4321_8765u32;
    for len in 0..256 {
        let mut input = vec![0; len];
        for byte in &mut input {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            *byte = (seed >> 24) as u8;
        }
        let before = input.clone();
        let _ = replace_tsval_fixture(&input, 0);
        assert_eq!(input, before);
    }
}

#[test]
fn uz1_fake_fixture_uses_ts_zero_or_bad_checksum_without_touching_original() {
    use umbranet_dpi::traffic::checksum::verify_tcp;
    use umbranet_dpi::traffic::synthetic_uz1_fake::{fake_fixture, Variant};
    let fake = include_bytes!("fixtures/uz1/tls_clienthello_www_google_com.bin");
    let opts = [1, 1, 8, 10, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    for v6 in [false, true] {
        for has_ts in [false, true] {
            let ip = if v6 { 40 } else { 20 };
            let options: &[u8] = if has_ts { &opts } else { &[] };
            let mut raw = packet(
                v6,
                true,
                Tcp {
                    options,
                    ..tcp(101, 501, 0x18, b"real application data")
                },
            );
            if !v6 {
                raw[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
                seal(&mut raw);
            }
            let input = raw.clone();
            let output = fake_fixture(&raw, fake, true).unwrap();
            assert_eq!(raw, input);
            let p = parse_ip(output.bytes()).unwrap();
            assert_eq!(p.payload, fake);
            assert_eq!(p.tcp.unwrap().sequence, 101);
            assert_eq!(p.tcp.unwrap().acknowledgment, 501);
            if !v6 {
                assert_eq!(&output.bytes()[4..6], &[0, 0]);
            }
            let mut expected = input[..ip + 20 + options.len()].to_vec();
            expected.extend_from_slice(fake);
            let total = if v6 {
                expected.len() - 40
            } else {
                expected.len()
            };
            if v6 {
                expected[4..6].copy_from_slice(&(total as u16).to_be_bytes());
            } else {
                expected[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                expected[4..6].fill(0);
            }
            if has_ts {
                expected[ip + 24..ip + 28].fill(0);
            }
            seal(&mut expected); // independent test checksum implementation
            if has_ts {
                assert_eq!(output.variant(), Variant::TimestampZero);
                assert_eq!(&p.tcp.unwrap().options[8..12], &opts[8..12]);
                assert!(verify_tcp(output.bytes()).is_ok());
            } else {
                assert_eq!(output.variant(), Variant::BadChecksum);
                expected[ip + 16] ^= 1;
                assert!(verify_tcp(output.bytes()).is_err());
            }
            assert_eq!(output.bytes(), expected);
        }
    }
}

#[test]
fn uz1_fake_fixture_rejects_malformed_unsupported_and_oversized() {
    use umbranet_dpi::traffic::synthetic_uz1_fake::{fake_fixture, Error};
    for v6 in [false, true] {
        let raw = packet(v6, true, tcp(101, 501, 0x18, b"x"));
        assert_eq!(fake_fixture(&raw, &[], false), Err(Error::InvalidPayload));
        assert_eq!(
            fake_fixture(&raw, &[1; 65535], false),
            Err(Error::InvalidPayload)
        );
        let mut bad = raw.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(matches!(
            fake_fixture(&bad, b"x", false),
            Err(Error::Checksum(_))
        ));
        let mut tail = raw.clone();
        tail.push(0);
        assert_eq!(fake_fixture(&tail, b"x", false), Err(Error::Unsupported));
        let options = [8, 9, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0];
        let malformed = packet(
            v6,
            true,
            Tcp {
                options: &options,
                ..tcp(101, 501, 0x18, b"x")
            },
        );
        assert!(matches!(
            fake_fixture(&malformed, b"x", false),
            Err(Error::Options(_))
        ));
    }
    let mut seed = 0xa17d4c35u32;
    for n in 0..256 {
        let mut input = vec![0; n];
        for byte in &mut input {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            *byte = (seed >> 24) as u8;
        }
        let before = input.clone();
        let _ = fake_fixture(&input, b"x", false);
        assert_eq!(input, before);
    }
}

#[test]
fn offline_split_preserves_timestamp_in_each_segment_and_reassembles() {
    use umbranet_dpi::traffic::synthetic_split::{
        split_fixture, split_timestamp_fixture, SplitError,
    };
    let opts = [1, 1, 8, 10, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    for v6 in [false, true] {
        let input = packet(
            v6,
            true,
            Tcp {
                options: &opts,
                ..tcp(u32::MAX, 501, 0x18, b"abcd")
            },
        );
        assert_eq!(split_fixture(&input, &[1]), Err(SplitError::Unsupported));
        let fragments = split_timestamp_fixture(&input, &[1, 3]).unwrap();
        assert_eq!(fragments.len(), 3);
        let mut joined = vec![];
        for (i, (fragment, offset)) in fragments.iter().zip([0u32, 1, 3]).enumerate() {
            let parsed = parse_ip(fragment.bytes()).unwrap();
            assert_eq!(parsed.tcp.unwrap().options, opts);
            assert_eq!(parsed.tcp.unwrap().sequence, u32::MAX.wrapping_add(offset));
            assert_eq!(parsed.tcp.unwrap().flags, if i == 2 { 0x18 } else { 0x10 });
            let mut expected = fragment.bytes().to_vec();
            seal(&mut expected);
            assert_eq!(fragment.bytes(), expected);
            joined.extend_from_slice(parsed.payload);
        }
        assert_eq!(joined, b"abcd");
        let no_ts = packet(v6, true, tcp(101, 501, 0x18, b"abcd"));
        assert_eq!(
            split_timestamp_fixture(&no_ts, &[1]),
            Err(SplitError::Unsupported)
        );
        let sack = [
            1, 1, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8, 5, 10, 0, 0, 0, 1, 0, 0, 0, 2, 1, 1,
        ];
        let with_sack = packet(
            v6,
            true,
            Tcp {
                options: &sack,
                ..tcp(101, 501, 0x18, b"abcd")
            },
        );
        assert_eq!(
            split_timestamp_fixture(&with_sack, &[1]),
            Err(SplitError::Unsupported)
        );
    }
}

#[test]
fn offline_uz1_overlap_primitive_preserves_data_and_checksums() {
    use umbranet_dpi::traffic::synthetic_split::{
        prepend_overlap_fixture, split_fixture, split_timestamp_fixture, SplitError,
    };
    let google = include_bytes!("fixtures/uz1/tls_clienthello_www_google_com.bin");
    let max = include_bytes!("fixtures/uz1/tls_clienthello_max_ru.bin");
    let ts = [1, 1, 8, 10, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    for v6 in [false, true] {
        for options in [&[][..], &ts[..]] {
            for pattern in [&google[..], &max[..]] {
                for seq in [0u32, 1, u32::MAX] {
                    let original = packet(
                        v6,
                        true,
                        Tcp {
                            options,
                            ..tcp(seq, 501, 0x18, b"real-data")
                        },
                    );
                    let before = original.clone();
                    let split = if options.is_empty() {
                        split_fixture(&original, &[1])
                    } else {
                        split_timestamp_fixture(&original, &[1])
                    }
                    .unwrap();
                    let first_before = split[0].bytes().to_vec();
                    let output = prepend_overlap_fixture(&split[0], pattern).unwrap();
                    let parsed = parse_ip(output.bytes()).unwrap();
                    let header = parsed.tcp.unwrap();
                    assert_eq!(header.sequence, seq.wrapping_sub(pattern.len() as u32));
                    assert_eq!(header.options, options);
                    assert_eq!(header.flags, 0x10);
                    assert_eq!(&parsed.payload[..pattern.len()], pattern);
                    assert_eq!(&parsed.payload[pattern.len()..], b"r");
                    // Модель: при известном ожидаемом seq prefix до него отбрасывается.
                    let mut receiver = parsed.payload[pattern.len()..].to_vec();
                    receiver.extend_from_slice(parse_ip(split[1].bytes()).unwrap().payload);
                    assert_eq!(receiver, b"real-data");
                    let mut independently_sealed = output.bytes().to_vec();
                    seal(&mut independently_sealed);
                    assert_eq!(output.bytes(), independently_sealed);
                    assert_eq!(original, before);
                    assert_eq!(split[0].bytes(), first_before);
                    assert_eq!(
                        prepend_overlap_fixture(&split[0], &[]),
                        Err(SplitError::InvalidOverlap)
                    );
                    assert_eq!(
                        prepend_overlap_fixture(&split[0], &vec![0; 65536]),
                        Err(SplitError::InvalidOverlap)
                    );
                }
            }
        }
    }
}

fn uz1_test_plan() -> umbranet_dpi::uz1_plan::Uz1Plan {
    use umbranet_dpi::strategy::{Action, Strategy};
    let profile =
        Strategy::from_profile_json(include_str!("../../../strtegs_Uz/uz1.json")).unwrap();
    let [Action::LegacyUz1 { profile }] = profile.actions.as_slice() else {
        panic!("Ожидался оригинальный Uz1")
    };
    umbranet_dpi::uz1_plan::Uz1Plan::parse(profile).unwrap()
}
fn uz1_test_asset(asset: umbranet_dpi::uz1_plan::Asset) -> Option<&'static [u8]> {
    use umbranet_dpi::uz1_plan::Asset;
    Some(match asset {
        Asset::GoogleTls => include_bytes!("fixtures/uz1/tls_clienthello_www_google_com.bin"),
        Asset::MaxTls => include_bytes!("fixtures/uz1/tls_clienthello_max_ru.bin"),
        Asset::Stun => include_bytes!("fixtures/uz1/stun.bin"),
        Asset::GoogleQuic => include_bytes!("fixtures/uz1/quic_initial_www_google_com.bin"),
    })
}

#[test]
fn offline_uz1_tcp_candidate_uses_explicit_section_and_original_profile_parameters() {
    use umbranet_dpi::traffic::synthetic_uz1::{tcp_candidate, FakeChoice, OverlapScenario, Part};
    use umbranet_dpi::traffic::synthetic_uz1_fake::Variant;
    use umbranet_dpi::uz1_plan::{Asset, Protocol};
    let plan = uz1_test_plan();
    assert_eq!(plan.matching_sections(Protocol::Tcp, 443), [1, 2]);
    let options = [1, 1, 8, 10, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    for v6 in [false, true] {
        for opts in [&[][..], &options[..]] {
            let raw = packet(
                v6,
                true,
                Tcp {
                    options: opts,
                    ..tcp(u32::MAX, 501, 0x18, b"test data")
                },
            );
            let before = raw.clone();
            // Каждый вариант выбирается тестом; e1 приоритеты здесь не определяем.
            for (index, choice, pattern_asset) in [
                (1, FakeChoice::Tls(Asset::GoogleTls), Asset::GoogleTls),
                (2, FakeChoice::Tls(Asset::Stun), Asset::MaxTls),
                (2, FakeChoice::Tls(Asset::MaxTls), Asset::MaxTls),
                (2, FakeChoice::Http(Asset::MaxTls), Asset::MaxTls),
            ] {
                for mode in [
                    OverlapScenario::WithoutOverlap,
                    OverlapScenario::ExperimentalPrefix,
                ] {
                    let candidate =
                        tcp_candidate(&plan, index, &raw, choice, mode, uz1_test_asset).unwrap();
                    assert_eq!(candidate.parts.len(), 10); // 8 fake + 2 части по split-pos=1
                    assert_eq!(
                        (
                            candidate.section_index,
                            candidate.fake_choice,
                            candidate.overlap_scenario
                        ),
                        (index, choice, mode)
                    );
                    let asset = match choice {
                        FakeChoice::Tls(a) | FakeChoice::Http(a) => a,
                        _ => unreachable!("в этом тесте cycling не выбирается"),
                    };
                    for part in &candidate.parts[..8] {
                        let Part::Fake(fake) = part else {
                            panic!("Ожидался fake")
                        };
                        let pkt = parse_ip(fake.bytes()).unwrap();
                        assert_eq!(pkt.payload, uz1_test_asset(asset).unwrap());
                        assert_eq!(
                            fake.variant(),
                            if opts.is_empty() {
                                Variant::BadChecksum
                            } else {
                                Variant::TimestampZero
                            }
                        );
                        if !v6 && index == 1 {
                            assert_eq!(&fake.bytes()[4..6], &[0, 0]);
                        }
                    }
                    let Part::Segment(first) = &candidate.parts[8] else {
                        panic!("Ожидался сегмент")
                    };
                    let Part::Segment(second) = &candidate.parts[9] else {
                        panic!("Ожидался сегмент")
                    };
                    let a = parse_ip(first.bytes()).unwrap();
                    let b = parse_ip(second.bytes()).unwrap();
                    let prefix = if mode == OverlapScenario::ExperimentalPrefix {
                        uz1_test_asset(pattern_asset).unwrap()
                    } else {
                        &[]
                    };
                    assert_eq!(&a.payload[..prefix.len()], prefix);
                    assert_eq!(
                        a.tcp.unwrap().sequence,
                        u32::MAX.wrapping_sub(prefix.len() as u32)
                    );
                    assert_eq!(b.tcp.unwrap().sequence, 0);
                    assert_eq!(
                        [&a.payload[prefix.len()..], b.payload].concat(),
                        b"test data"
                    );
                    for segment in [first, second] {
                        let mut sealed = segment.bytes().to_vec();
                        seal(&mut sealed);
                        assert_eq!(segment.bytes(), sealed);
                    }
                }
            }
            assert_eq!(raw, before);
        }
    }
}

#[test]
fn offline_uz1_tcp_candidate_rejects_unknown_selection_and_unsupported_input() {
    use umbranet_dpi::traffic::synthetic_uz1::{
        tcp_candidate, Error as CandidateError, FakeChoice, OverlapScenario,
    };
    use umbranet_dpi::uz1_plan::Asset;
    let plan = uz1_test_plan();
    let raw = packet(false, true, tcp(100, 501, 0x18, b"hello"));
    let call =
        |index, choice, mode| tcp_candidate(&plan, index, &raw, choice, mode, uz1_test_asset);
    assert_eq!(
        call(
            0,
            FakeChoice::Tls(Asset::GoogleTls),
            OverlapScenario::WithoutOverlap
        ),
        Err(CandidateError::Section)
    );
    assert_eq!(
        call(
            100,
            FakeChoice::Tls(Asset::GoogleTls),
            OverlapScenario::WithoutOverlap
        ),
        Err(CandidateError::Section)
    );
    assert_eq!(
        call(
            1,
            FakeChoice::Tls(Asset::MaxTls),
            OverlapScenario::WithoutOverlap
        ),
        Err(CandidateError::AssetChoice)
    );
    assert_eq!(
        call(
            1,
            FakeChoice::Http(Asset::GoogleTls),
            OverlapScenario::WithoutOverlap
        ),
        Err(CandidateError::AssetChoice)
    );
    assert_eq!(
        tcp_candidate(
            &plan,
            1,
            &raw,
            FakeChoice::Tls(Asset::GoogleTls),
            OverlapScenario::WithoutOverlap,
            |_| None
        ),
        Err(CandidateError::AssetMissing)
    );
    assert_eq!(
        tcp_candidate(
            &plan,
            2,
            &raw,
            FakeChoice::Tls(Asset::Stun),
            OverlapScenario::ExperimentalPrefix,
            |a| if a == Asset::MaxTls {
                Some(&b"bad"[..])
            } else {
                uz1_test_asset(a)
            }
        ),
        Err(CandidateError::OverlapPatternLength)
    );
    let mut damaged = raw.clone();
    damaged[0] = 0;
    assert!(tcp_candidate(
        &plan,
        1,
        &damaged,
        FakeChoice::Tls(Asset::GoogleTls),
        OverlapScenario::WithoutOverlap,
        uz1_test_asset
    )
    .is_err());
    let mut wrong_port = raw.clone();
    wrong_port[22..24].copy_from_slice(&22u16.to_be_bytes());
    seal(&mut wrong_port);
    assert_eq!(
        tcp_candidate(
            &plan,
            1,
            &wrong_port,
            FakeChoice::Tls(Asset::GoogleTls),
            OverlapScenario::WithoutOverlap,
            uz1_test_asset
        ),
        Err(CandidateError::Section)
    );
}

#[test]
fn offline_uz1_explicit_cycle_tests_both_duplicate_tls_templates() {
    use umbranet_dpi::traffic::synthetic_uz1::{tcp_candidate, FakeChoice, OverlapScenario, Part};
    use umbranet_dpi::uz1_plan::Asset;
    let plan = uz1_test_plan();
    let raw = packet(false, true, tcp(100, 501, 0x18, b"hello"));
    for start in [Asset::Stun, Asset::MaxTls] {
        let candidate = tcp_candidate(
            &plan,
            2,
            &raw,
            FakeChoice::TlsCycleFrom(start),
            OverlapScenario::WithoutOverlap,
            uz1_test_asset,
        )
        .unwrap();
        for (i, part) in candidate.parts[..8].iter().enumerate() {
            let Part::Fake(fake) = part else {
                panic!("Ожидался fake")
            };
            let expected = if i % 2 == 0 {
                start
            } else if start == Asset::Stun {
                Asset::MaxTls
            } else {
                Asset::Stun
            };
            assert_eq!(
                parse_ip(fake.bytes()).unwrap().payload,
                uz1_test_asset(expected).unwrap()
            );
        }
    }
    // Если хоть одного из нужных cycling-шаблонов нет — никаких частей результата.
    assert!(tcp_candidate(
        &plan,
        2,
        &raw,
        FakeChoice::TlsCycleFrom(Asset::Stun),
        OverlapScenario::WithoutOverlap,
        |a| if a == Asset::MaxTls {
            None
        } else {
            uz1_test_asset(a)
        }
    )
    .is_err());
}

fn uz1_tcp_session(domain: &str) -> umbranet_dpi::session_plan::SessionPlan {
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };
    use umbranet_dpi::{store::Store, strategy::Strategy};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "umbra-uz1-tcp-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).unwrap();
    let mut store = Store::open(&dir).unwrap();
    store.apply("add_domain", domain, true).unwrap();
    let strategy =
        Strategy::from_profile_json(include_str!("../../../strtegs_Uz/uz1.json")).unwrap();
    let result = store.prepare_session(&strategy).unwrap();
    fs::remove_dir_all(dir).unwrap();
    result
}
fn uz1_tcp_experiment() -> umbranet_dpi::traffic::offline_uz1_tcp::Experiment {
    use umbranet_dpi::{
        traffic::{
            offline_uz1_tcp::Experiment,
            synthetic_uz1::{FakeChoice, OverlapScenario},
        },
        uz1_plan::Asset,
    };
    Experiment {
        section_index: 2,
        fake_choice: FakeChoice::Http(Asset::MaxTls),
        overlap: OverlapScenario::WithoutOverlap,
    }
}
fn uz1_tcp_model(domain: &str) -> umbranet_dpi::traffic::offline_uz1_tcp::Model {
    umbranet_dpi::traffic::offline_uz1_tcp::Model::new(
        uz1_tcp_session(domain),
        Config::new(3, 2048, 10, 30, 5).unwrap(),
    )
    .unwrap()
}
fn uz1_tcp_handshake(m: &mut umbranet_dpi::traffic::offline_uz1_tcp::Model, v6: bool) {
    use umbranet_dpi::traffic::offline_uz1_tcp::Outcome;
    for (raw, dir, t) in [
        (
            packet(v6, true, tcp(100, 0, 2, b"")),
            Direction::Outbound,
            1,
        ),
        (
            packet(v6, false, tcp(500, 101, 0x12, b"")),
            Direction::Inbound,
            2,
        ),
        (
            packet(v6, true, tcp(101, 501, 0x10, b"")),
            Direction::Outbound,
            3,
        ),
    ] {
        assert!(matches!(
            m.observe(&raw, dir, t, uz1_tcp_experiment(), uz1_test_asset),
            Ok(Outcome::Observed(adapter::Observation::Tracking))
        ));
    }
}

#[test]
fn uz1_tcp_path_matches_snapshot_and_only_builds_explicit_fixture_for_complete_packet() {
    use umbranet_dpi::{
        safety,
        traffic::{offline_uz1_tcp::Outcome, synthetic_uz1::Part},
    };
    let data = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    for v6 in [false, true] {
        let mut model = uz1_tcp_model("example.com");
        uz1_tcp_handshake(&mut model, v6);
        let raw = packet(v6, true, tcp(101, 501, 0x18, data));
        let saved = raw.clone();
        let result = model
            .observe(
                &raw,
                Direction::Outbound,
                4,
                uz1_tcp_experiment(),
                uz1_test_asset,
            )
            .unwrap();
        let Outcome::Candidate {
            matched_domain,
            evidence,
            candidate,
        } = result
        else {
            panic!("expected candidate")
        };
        assert_eq!(matched_domain, "example.com");
        assert_eq!(evidence, Evidence::HttpHost("example.com".into()));
        assert_eq!(candidate.section_index, 2); // Явный выбор, не приоритет e1.
        assert_eq!(candidate.parts.len(), 10);
        assert_eq!(
            candidate
                .parts
                .iter()
                .filter(|p| matches!(p, Part::Fake(_)))
                .count(),
            8
        );
        let reassembled: Vec<u8> = candidate
            .parts
            .iter()
            .filter_map(|p| match p {
                Part::Segment(s) => Some(parse_ip(s.bytes()).unwrap().payload.to_vec()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(reassembled, data);
        assert_eq!(raw, saved); // Вход принадлежит вызывающему.
        assert_eq!(
            model.observe(
                &raw,
                Direction::Outbound,
                5,
                uz1_tcp_experiment(),
                uz1_test_asset
            ),
            Ok(Outcome::MultiPacketOrRetransmitted)
        );
        assert!(safety::active_start_guard().is_ok()); // движок включён
    }
}

#[test]
fn uz1_tcp_path_rejects_other_domain_ech_and_incomplete_or_multipacket_data() {
    use umbranet_dpi::traffic::offline_uz1_tcp::Outcome;
    for v6 in [false, true] {
        let mut model = uz1_tcp_model("other.example");
        uz1_tcp_handshake(&mut model, v6);
        let raw = packet(
            v6,
            true,
            tcp(
                101,
                501,
                0x18,
                b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            ),
        );
        assert_eq!(
            model.observe(
                &raw,
                Direction::Outbound,
                4,
                uz1_tcp_experiment(),
                uz1_test_asset
            ),
            Ok(Outcome::NotSelected)
        );

        let mut model = uz1_tcp_model("example.com");
        uz1_tcp_handshake(&mut model, v6);
        let ech = packet(v6, true, tcp(101, 501, 0x18, &hello(true)));
        assert_eq!(
            model.observe(
                &ech,
                Direction::Outbound,
                4,
                uz1_tcp_experiment(),
                uz1_test_asset
            ),
            Ok(Outcome::NotSelected)
        );

        let mut model = uz1_tcp_model("example.com");
        uz1_tcp_handshake(&mut model, v6);
        let a = b"GET / HTTP/1.1\r\nHost: ex";
        let b = b"ample.com\r\n\r\n";
        assert_eq!(
            model.observe(
                &packet(v6, true, tcp(101, 501, 0x18, a)),
                Direction::Outbound,
                4,
                uz1_tcp_experiment(),
                uz1_test_asset
            ),
            Ok(Outcome::NotSelected)
        );
        assert_eq!(
            model.observe(
                &packet(v6, true, tcp(101 + a.len() as u32, 501, 0x18, b)),
                Direction::Outbound,
                5,
                uz1_tcp_experiment(),
                uz1_test_asset
            ),
            Ok(Outcome::MultiPacketOrRetransmitted)
        );

        // Внеочередной сегмент тоже запрещает построение по одному пакету.
        let mut model = uz1_tcp_model("example.com");
        uz1_tcp_handshake(&mut model, v6);
        assert_eq!(
            model.observe(
                &packet(v6, true, tcp(101 + a.len() as u32, 501, 0x18, b)),
                Direction::Outbound,
                4,
                uz1_tcp_experiment(),
                uz1_test_asset
            ),
            Ok(Outcome::MultiPacketOrRetransmitted)
        );
        assert_eq!(
            model.observe(
                &packet(v6, true, tcp(101, 501, 0x18, a)),
                Direction::Outbound,
                5,
                uz1_tcp_experiment(),
                uz1_test_asset
            ),
            Ok(Outcome::MultiPacketOrRetransmitted)
        );
    }
}

#[test]
fn uz1_tcp_path_requires_protocol_matching_experiment_and_tracks_loss_stop() {
    use umbranet_dpi::{
        traffic::{
            offline_uz1_tcp::{Error, Outcome},
            synthetic_uz1::{FakeChoice, OverlapScenario},
        },
        uz1_plan::Asset,
    };
    let mut model = uz1_tcp_model("example.com");
    uz1_tcp_handshake(&mut model, false);
    let mut experiment = uz1_tcp_experiment();
    experiment.fake_choice = FakeChoice::Tls(Asset::MaxTls);
    let raw = packet(
        false,
        true,
        tcp(
            101,
            501,
            0x18,
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ),
    );
    assert_eq!(
        model.observe(&raw, Direction::Outbound, 4, experiment, uz1_test_asset),
        Err(Error::WrongFakeKind)
    );
    // Ошибка не стирает факт, что пакет уже наблюдался: повтор не кандидат.
    assert_eq!(
        model.observe(
            &raw,
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset
        ),
        Ok(Outcome::MultiPacketOrRetransmitted)
    );
    model.note_loss();
    assert!(matches!(
        model.observe(
            &raw,
            Direction::Outbound,
            6,
            uz1_tcp_experiment(),
            uz1_test_asset
        ),
        Err(Error::Tracking(adapter::Error::Connection(
            ConnectionError::Unavailable
        )))
    ));
    model.stop();
    assert_eq!(
        model.observe(
            &raw,
            Direction::Outbound,
            7,
            uz1_tcp_experiment(),
            uz1_test_asset
        ),
        Err(Error::Stopped)
    );
    let _ = OverlapScenario::WithoutOverlap;
}

#[test]
fn uz1_tcp_path_tls_and_bad_section_are_explicit() {
    use umbranet_dpi::{
        traffic::{
            offline_uz1_tcp::{Error, Outcome},
            synthetic_uz1::{self, FakeChoice},
        },
        uz1_plan::Asset,
    };
    let mut model = uz1_tcp_model("example.com");
    uz1_tcp_handshake(&mut model, false);
    let mut exp = uz1_tcp_experiment();
    exp.section_index = 1;
    exp.fake_choice = FakeChoice::Tls(Asset::GoogleTls);
    let raw = packet(false, true, tcp(101, 501, 0x18, &hello(false)));
    assert!(matches!(
        model.observe(&raw, Direction::Outbound, 4, exp, uz1_test_asset),
        Ok(Outcome::Candidate {
            evidence: Evidence::TlsServerName(_),
            ..
        })
    ));
    let mut model = uz1_tcp_model("example.com");
    uz1_tcp_handshake(&mut model, false);
    exp.section_index = 0; // UDP-секция не подходит TCP.
    assert_eq!(
        model.observe(&raw, Direction::Outbound, 4, exp, uz1_test_asset),
        Err(Error::Construction(synthetic_uz1::Error::Section))
    );
}

#[test]
fn uz1_tcp_path_isolates_interleaved_flows_and_rejects_missing_assets() {
    use umbranet_dpi::traffic::{
        offline_uz1_tcp::{Error, Outcome},
        synthetic_uz1,
    };
    for v6 in [false, true] {
        let mut model = uz1_tcp_model("example.com");
        uz1_tcp_handshake(&mut model, v6);
        let second = |out: bool, spec: Tcp<'_>| {
            let mut p = packet(v6, out, spec);
            let at = (if v6 { 40 } else { 20 }) + if out { 0 } else { 2 };
            p[at..at + 2].copy_from_slice(&40001u16.to_be_bytes());
            seal(&mut p);
            p
        };
        for (raw, dir) in [
            (second(true, tcp(200, 0, 2, b"")), Direction::Outbound),
            (second(false, tcp(600, 201, 0x12, b"")), Direction::Inbound),
            (second(true, tcp(201, 601, 0x10, b"")), Direction::Outbound),
        ] {
            assert!(matches!(
                model.observe(&raw, dir, 3, uz1_tcp_experiment(), uz1_test_asset),
                Ok(Outcome::Observed(adapter::Observation::Tracking))
            ));
        }
        let other = second(
            true,
            tcp(
                201,
                601,
                0x18,
                b"GET / HTTP/1.1\r\nHost: other.example\r\n\r\n",
            ),
        );
        assert_eq!(
            model.observe(
                &other,
                Direction::Outbound,
                4,
                uz1_tcp_experiment(),
                uz1_test_asset
            ),
            Ok(Outcome::NotSelected)
        );
        let selected = packet(
            v6,
            true,
            tcp(
                101,
                501,
                0x18,
                b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            ),
        );
        assert_eq!(
            model.observe(
                &selected,
                Direction::Outbound,
                5,
                uz1_tcp_experiment(),
                |_| None
            ),
            Err(Error::Construction(synthetic_uz1::Error::AssetMissing))
        );
        assert_eq!(
            model.observe(
                &selected,
                Direction::Outbound,
                6,
                uz1_tcp_experiment(),
                uz1_test_asset
            ),
            Ok(Outcome::MultiPacketOrRetransmitted)
        );
    }
}

#[test]
fn uz1_tcp_path_does_not_recover_from_damaged_input_or_backwards_clock() {
    use umbranet_dpi::traffic::offline_uz1_tcp::Error;
    let mut model = uz1_tcp_model("example.com");
    uz1_tcp_handshake(&mut model, false);
    let mut raw = packet(
        false,
        true,
        tcp(
            101,
            501,
            0x18,
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ),
    );
    let last = raw.len() - 1;
    raw[last] ^= 1;
    assert!(matches!(
        model.observe(
            &raw,
            Direction::Outbound,
            4,
            uz1_tcp_experiment(),
            uz1_test_asset
        ),
        Err(Error::Tracking(adapter::Error::Checksum(_)))
    ));
    assert!(matches!(
        model.observe(
            &raw,
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset
        ),
        Err(Error::Tracking(adapter::Error::Connection(
            ConnectionError::Unavailable
        )))
    ));

    let mut model = uz1_tcp_model("example.com");
    uz1_tcp_handshake(&mut model, false);
    assert_eq!(
        model.observe(
            &raw,
            Direction::Outbound,
            2,
            uz1_tcp_experiment(),
            uz1_test_asset
        ),
        Err(Error::Tracking(adapter::Error::Connection(
            ConnectionError::ClockWentBackwards
        )))
    );
}

fn accounted_tcp(
    domain: &str,
    max_packets: usize,
    max_capacity: usize,
) -> umbranet_dpi::traffic::offline_uz1_tcp::Accounted<u32> {
    umbranet_dpi::traffic::offline_uz1_tcp::Accounted::new(
        uz1_tcp_session(domain),
        Config::new(3, 2048, 10, 30, 5).unwrap(),
        max_packets,
        max_capacity,
        10,
    )
    .unwrap()
}
fn accounted_tcp_handshake(
    m: &mut umbranet_dpi::traffic::offline_uz1_tcp::Accounted<u32>,
    v6: bool,
) {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::AccountedOutcome,
    };
    for (raw, direction, time, meta) in [
        (
            packet(v6, true, tcp(100, 0, 2, b"")),
            Direction::Outbound,
            1,
            10,
        ),
        (
            packet(v6, false, tcp(500, 101, 0x12, b"")),
            Direction::Inbound,
            2,
            20,
        ),
        (
            packet(v6, true, tcp(101, 501, 0x10, b"")),
            Direction::Outbound,
            3,
            30,
        ),
    ] {
        let saved = raw.clone();
        let outcome = m
            .observe(
                Packet::new(raw, meta),
                direction,
                time,
                uz1_tcp_experiment(),
                uz1_test_asset,
            )
            .unwrap();
        let AccountedOutcome::Observed {
            token,
            observation: adapter::Observation::Tracking,
        } = outcome
        else {
            panic!("handshake")
        };
        assert_eq!(m.held(token).unwrap().bytes(), saved);
        assert_eq!(*m.held(token).unwrap().metadata(), meta);
        let ticket = m.begin_return(token).unwrap();
        assert_eq!(m.active_return(ticket).unwrap().bytes(), saved);
        m.finish_return(ticket, ResultKind::Accepted).unwrap(); // Только mock.
    }
}
fn accounted_tcp_prepared(
    m: &mut umbranet_dpi::traffic::offline_uz1_tcp::Accounted<u32>,
    v6: bool,
) -> (umbranet_dpi::capture::original_ledger::Token, Vec<u8>) {
    use umbranet_dpi::{
        capture::original_ledger::Packet, traffic::offline_uz1_tcp::AccountedOutcome,
    };
    let raw = packet(
        v6,
        true,
        tcp(
            101,
            501,
            0x18,
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ),
    );
    let result = m
        .observe(
            Packet::new(raw.clone(), 77),
            Direction::Outbound,
            4,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap();
    let AccountedOutcome::Prepared {
        token,
        matched_domain,
        parts,
        ..
    } = result
    else {
        panic!("candidate")
    };
    assert_eq!(matched_domain, "example.com");
    assert_eq!(parts, 10);
    (token, raw)
}

#[test]
fn accounted_tcp_owns_original_and_metadata_until_mock_batch_ack() {
    use umbranet_dpi::{
        capture::original_ledger::ResultKind, traffic::offline_uz1_tcp::AccountedError,
    };
    for v6 in [false, true] {
        let mut m = accounted_tcp("example.com", 4, 8000);
        accounted_tcp_handshake(&mut m, v6);
        let (token, raw) = accounted_tcp_prepared(&mut m, v6);
        assert_eq!(m.held(token).unwrap().bytes(), raw);
        assert_eq!(*m.held(token).unwrap().metadata(), 77);
        assert_eq!(m.begin_return(token), Err(AccountedError::Prepared));
        let ticket = m.begin_batch(token, 4).unwrap();
        let (original, candidate) = m.active_batch(ticket).unwrap();
        assert_eq!(original.bytes(), raw);
        assert_eq!(*original.metadata(), 77);
        assert_eq!(candidate.parts.len(), 10);
        assert_eq!((m.snapshot().held, m.snapshot().batch), (0, 1));
        assert!(!m.accounted());
        m.finish_batch(ticket, ResultKind::Accepted).unwrap();
        m.stop();
        m.source_end().unwrap();
        assert!(m.accounted()); // Локальный mock учёт, не доставка.
    }
}

#[test]
fn accounted_tcp_failure_results_and_stop_keep_original_uncertain() {
    use umbranet_dpi::capture::original_ledger::{Error as LedgerError, ResultKind};
    for result in [ResultKind::Error, ResultKind::Partial, ResultKind::Unknown] {
        let mut m = accounted_tcp("example.com", 4, 8000);
        accounted_tcp_handshake(&mut m, false);
        let (token, raw) = accounted_tcp_prepared(&mut m, false);
        let ticket = m.begin_batch(token, 4).unwrap();
        m.stop();
        assert_eq!(m.active_batch(ticket).unwrap().0.bytes(), raw);
        m.finish_batch(ticket, result).unwrap();
        assert_eq!(m.snapshot().uncertain, 1);
        assert!(m.snapshot().fault);
        assert_eq!(
            m.take_held_for_review(token).unwrap_err(),
            LedgerError::Unresolved
        );
        m.source_end().unwrap();
        assert!(!m.accounted());
        assert!(m.begin_return(token).is_err());
    }
}

#[test]
fn accounted_tcp_decline_and_stop_revoke_unstarted_but_keep_original() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::{AccountedError, AccountedOutcome},
    };
    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let (token, raw) = accounted_tcp_prepared(&mut m, false);
    m.decline(token).unwrap();
    assert_eq!(m.begin_batch(token, 4), Err(AccountedError::NotPrepared));
    let ticket = m.begin_return(token).unwrap();
    assert_eq!(m.active_return(ticket).unwrap().bytes(), raw);
    m.finish_return(ticket, ResultKind::Accepted).unwrap();
    m.stop();
    // При stop имитируем ещё один пакет из очереди источника.
    let late = packet(false, true, tcp(102, 501, 0x18, b"later"));
    let result = m
        .observe(
            Packet::new(late.clone(), 88),
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap();
    let AccountedOutcome::Draining { token } = result else {
        panic!()
    };
    assert_eq!(m.held(token).unwrap().bytes(), late);
    let t = m.begin_return(token).unwrap();
    m.finish_return(t, ResultKind::Accepted).unwrap();
    m.source_end().unwrap();
    assert!(m.accounted());

    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let (token, raw) = accounted_tcp_prepared(&mut m, false);
    m.stop();
    assert_eq!(m.begin_batch(token, 4), Err(AccountedError::Unavailable));
    let recovered = m.take_held_for_review(token).unwrap();
    assert_eq!(recovered.bytes(), raw);
    assert_eq!(*recovered.metadata(), 77);
    m.source_end().unwrap();
    assert!(!m.accounted()); // Передача на разбор не означает возврат.
}

#[test]
fn accounted_tcp_rejects_wrong_operation_ticket_but_accepts_late_correct_result() {
    use umbranet_dpi::{
        capture::original_ledger::{Error as LedgerError, ResultKind},
        traffic::offline_uz1_tcp::AccountedError,
    };
    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let (token, _) = accounted_tcp_prepared(&mut m, false);
    let ticket = m.begin_batch(token, 4).unwrap();
    // Нельзя выдать пачку за возврат тем же ticket.
    assert_eq!(m.active_return(ticket).unwrap_err(), LedgerError::BadTicket);
    assert_eq!(
        m.finish_return(ticket, ResultKind::Accepted),
        Err(LedgerError::BadTicket)
    );
    assert!(m.snapshot().fault);
    assert_eq!(m.snapshot().batch, 1);
    m.stop();
    assert!(m.active_batch(ticket).is_ok());
    assert_eq!(m.finish_batch(ticket, ResultKind::Accepted), Ok(()));
    m.source_end().unwrap();
    assert!(!m.accounted()); // ошибка не стирается поздним результатом.

    let mut first = accounted_tcp("example.com", 4, 8000);
    let mut second = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut first, false);
    accounted_tcp_handshake(&mut second, false);
    let (a, _) = accounted_tcp_prepared(&mut first, false);
    let (b, _) = accounted_tcp_prepared(&mut second, false);
    let ta = first.begin_batch(a, 4).unwrap();
    let tb = second.begin_batch(b, 4).unwrap();
    assert_eq!(
        first.finish_batch(tb, ResultKind::Accepted),
        Err(AccountedError::BadBatchTicket)
    );
    assert_eq!(first.snapshot().batch, 1);
    first.stop();
    first.finish_batch(ta, ResultKind::Accepted).unwrap();
    assert!(first.snapshot().fault);
    second.finish_batch(tb, ResultKind::Accepted).unwrap();
}

#[test]
fn accounted_tcp_busy_capacity_and_panic_preserve_ownership_fail_closed() {
    use umbranet_dpi::{
        capture::original_ledger::{Error as LedgerError, Packet},
        traffic::offline_uz1_tcp::{AccountedError, AccountedInputError, AccountedOutcome},
    };
    let raw = packet(false, true, tcp(100, 0, 2, b""));
    let mut m = accounted_tcp("example.com", 4, 8000);
    let r = m
        .observe(
            Packet::new(raw.clone(), 11),
            Direction::Outbound,
            1,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap();
    let AccountedOutcome::Observed { token, .. } = r else {
        panic!()
    };
    let return_ticket = m.begin_return(token).unwrap();
    let late = packet(false, false, tcp(500, 101, 0x12, b""));
    let AccountedOutcome::Deferred {
        token: delayed,
        revoked: None,
    } = m
        .observe(
            Packet::new(late.clone(), 22),
            Direction::Inbound,
            2,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(m.held(delayed).unwrap().bytes(), late);
    assert_eq!(*m.held(delayed).unwrap().metadata(), 22);
    assert_eq!(m.active_return(return_ticket).unwrap().bytes(), raw);
    assert!(!m.snapshot().fault);
    m.finish_return(
        return_ticket,
        umbranet_dpi::capture::original_ledger::ResultKind::Accepted,
    )
    .unwrap();
    assert!(
        matches!(m.resume_next(2), Ok(Some(AccountedOutcome::Observed { token, observation: adapter::Observation::Tracking })) if token == delayed)
    );
    let t = m.begin_return(delayed).unwrap();
    m.finish_return(
        t,
        umbranet_dpi::capture::original_ledger::ResultKind::Accepted,
    )
    .unwrap();
    m.stop();
    m.source_end().unwrap();
    assert!(m.accounted());

    let mut m = accounted_tcp("example.com", 2, 1);
    let Err(AccountedInputError::Rejected(rejected)) = m.observe(
        Packet::new(raw.clone(), 99),
        Direction::Outbound,
        1,
        uz1_tcp_experiment(),
        uz1_test_asset,
    ) else {
        panic!()
    };
    assert_eq!(rejected.error, LedgerError::Capacity);
    assert_eq!(rejected.packet.bytes(), raw);
    assert_eq!(*rejected.packet.metadata(), 99);
    assert!(m.snapshot().fault && m.snapshot().rejected_input);

    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let raw = packet(
        false,
        true,
        tcp(
            101,
            501,
            0x18,
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ),
    );
    let Err(AccountedInputError::Processing {
        token,
        error: AccountedError::ModelPanic,
    }) = m.observe(
        Packet::new(raw.clone(), 42),
        Direction::Outbound,
        4,
        uz1_tcp_experiment(),
        |_| -> Option<&'static [u8]> { panic!("offline asset panic") },
    )
    else {
        panic!()
    };
    assert_eq!(m.held(token).unwrap().bytes(), raw);
    assert_eq!(*m.held(token).unwrap().metadata(), 42);
    assert!(m.snapshot().fault);
    m.stop();
    assert_eq!(m.take_held_for_review(token).unwrap().bytes(), raw);
    m.source_end().unwrap();
    assert!(!m.accounted());
}

#[test]
fn accounted_tcp_deferred_during_inflight_unknown_preserves_both() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::{AccountedOutcome, ResumeError},
    };
    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let (token, raw) = accounted_tcp_prepared(&mut m, false);
    let ticket = m.begin_batch(token, 4).unwrap();
    let late = packet(false, true, tcp(101 + 37, 501, 0x18, b"next"));
    let AccountedOutcome::Deferred {
        token: delayed,
        revoked: None,
    } = m
        .observe(
            Packet::new(late.clone(), 91),
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(m.held(delayed).unwrap().bytes(), late);
    assert_eq!(*m.held(delayed).unwrap().metadata(), 91);
    assert_eq!(m.resume_next(5), Err(ResumeError::Busy));
    assert_eq!(m.active_batch(ticket).unwrap().0.bytes(), raw);
    m.finish_batch(ticket, ResultKind::Unknown).unwrap();
    assert!(m.snapshot().fault);
    assert_eq!(m.resume_next(5), Err(ResumeError::Unavailable));
    m.stop();
    m.source_end().unwrap();
    assert_eq!(m.snapshot().uncertain, 1);
    assert_eq!(m.held(delayed).unwrap().bytes(), late);
    assert!(!m.accounted());
}

#[test]
fn accounted_tcp_segmented_data_stays_as_individual_owned_originals() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::AccountedOutcome,
    };
    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let first = b"GET / HTTP/1.1\r\nHost: ex";
    let second = b"ample.com\r\n\r\n";
    for (raw, time, meta, is_first) in [
        (
            packet(false, true, tcp(101, 501, 0x18, first)),
            4,
            101u32,
            true,
        ),
        (
            packet(
                false,
                true,
                tcp(101 + first.len() as u32, 501, 0x18, second),
            ),
            5,
            102u32,
            false,
        ),
    ] {
        let outcome = m
            .observe(
                Packet::new(raw.clone(), meta),
                Direction::Outbound,
                time,
                uz1_tcp_experiment(),
                uz1_test_asset,
            )
            .unwrap();
        let token = match outcome {
            AccountedOutcome::NotSelected { token } if is_first => token,
            AccountedOutcome::MultiPacketOrRetransmitted { token } if !is_first => token,
            _ => panic!("unexpected partial outcome: {outcome:?}"),
        };
        assert_eq!(m.held(token).unwrap().bytes(), raw);
        assert_eq!(*m.held(token).unwrap().metadata(), meta);
        let ticket = m.begin_return(token).unwrap();
        m.finish_return(ticket, ResultKind::Accepted).unwrap();
    }
    m.stop();
    m.source_end().unwrap();
    assert!(m.accounted());
}

#[test]
fn accounted_tcp_return_ticket_cannot_be_accepted_as_a_batch() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::{AccountedError, AccountedOutcome},
    };
    let mut m = accounted_tcp("example.com", 4, 8000);
    let raw = packet(false, true, tcp(100, 0, 2, b""));
    let AccountedOutcome::Observed { token, .. } = m
        .observe(
            Packet::new(raw, 3),
            Direction::Outbound,
            1,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let ticket = m.begin_return(token).unwrap();
    assert_eq!(
        m.finish_batch(ticket, ResultKind::Accepted),
        Err(AccountedError::BadBatchTicket)
    );
    assert_eq!(m.snapshot().returning, 1);
    m.stop();
    m.finish_return(ticket, ResultKind::Accepted).unwrap();
    m.source_end().unwrap();
    assert!(m.snapshot().fault);
    assert!(!m.accounted());
}

#[test]
fn accounted_tcp_keeps_interleaved_fragment_groups_and_exact_metadata() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::AccountedOutcome,
    };
    for v6 in [false, true] {
        let mut m = accounted_tcp("example.com", 8, 8000);
        accounted_tcp_handshake(&mut m, v6);
        let second = |out: bool, spec: Tcp<'_>| {
            let mut p = packet(v6, out, spec);
            let at = (if v6 { 40 } else { 20 }) + if out { 0 } else { 2 };
            p[at..at + 2].copy_from_slice(&40001u16.to_be_bytes());
            seal(&mut p);
            p
        };
        for (raw, direction) in [
            (second(true, tcp(200, 0, 2, b"")), Direction::Outbound),
            (second(false, tcp(600, 201, 0x12, b"")), Direction::Inbound),
            (second(true, tcp(201, 601, 0x10, b"")), Direction::Outbound),
        ] {
            let outcome = m
                .observe(
                    Packet::new(raw, 3),
                    direction,
                    3,
                    uz1_tcp_experiment(),
                    uz1_test_asset,
                )
                .unwrap();
            let AccountedOutcome::Observed { token, .. } = outcome else {
                panic!()
            };
            let ticket = m.begin_return(token).unwrap();
            m.finish_return(ticket, ResultKind::Accepted).unwrap();
        }
        let a = b"GET / HTTP/1.1\r\nHost: ex";
        let b = b"ample.com\r\n\r\n";
        let p1 = packet(v6, true, tcp(101, 501, 0x18, a));
        let p2 = second(
            true,
            tcp(
                201,
                601,
                0x18,
                b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            ),
        );
        let p3 = packet(v6, true, tcp(101 + a.len() as u32, 501, 0x18, b));
        let AccountedOutcome::NotSelected { token: t1 } = m
            .observe(
                Packet::new(p1.clone(), 11),
                Direction::Outbound,
                4,
                uz1_tcp_experiment(),
                uz1_test_asset,
            )
            .unwrap()
        else {
            panic!()
        };
        // Полный запрос другого потока не становится кандидатом, пока есть Held.
        let AccountedOutcome::BlockedByOutstanding { token: t2 } = m
            .observe(
                Packet::new(p2.clone(), 22),
                Direction::Outbound,
                5,
                uz1_tcp_experiment(),
                uz1_test_asset,
            )
            .unwrap()
        else {
            panic!()
        };
        let AccountedOutcome::MultiPacketOrRetransmitted { token: t3 } = m
            .observe(
                Packet::new(p3.clone(), 33),
                Direction::Outbound,
                6,
                uz1_tcp_experiment(),
                uz1_test_asset,
            )
            .unwrap()
        else {
            panic!()
        };
        assert_ne!(t1, t2);
        assert_ne!(t1, t3);
        let groups = m.held_payload_groups();
        assert_eq!(groups.len(), 2);
        assert!(groups.contains(&vec![t1, t3]));
        assert!(groups.contains(&vec![t2]));
        for (id, raw, meta) in [(t1, p1, 11), (t2, p2, 22), (t3, p3, 33)] {
            assert_eq!(m.held(id).unwrap().bytes(), raw);
            assert_eq!(*m.held(id).unwrap().metadata(), meta);
        }
        m.stop();
        // Порядок в тесте условный, а не рекомендация для реального трафика.
        for id in [t2, t1, t3] {
            let ticket = m.begin_return(id).unwrap();
            m.finish_return(ticket, ResultKind::Accepted).unwrap();
        }
        assert!(m.held_payload_groups().is_empty());
        m.source_end().unwrap();
        assert!(m.accounted());
    }
}

#[test]
fn accounted_tcp_groups_retransmitted_identical_bytes_as_distinct_records() {
    use umbranet_dpi::{
        capture::original_ledger::Packet, traffic::offline_uz1_tcp::AccountedOutcome,
    };
    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let raw = packet(false, true, tcp(101, 501, 0x18, b"GET /"));
    let AccountedOutcome::NotSelected { token: first } = m
        .observe(
            Packet::new(raw.clone(), 1),
            Direction::Outbound,
            4,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let AccountedOutcome::MultiPacketOrRetransmitted { token: second } = m
        .observe(
            Packet::new(raw.clone(), 2),
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    assert_ne!(first, second);
    assert_eq!(m.held_payload_groups(), [vec![first, second]]);
    assert_eq!(m.held(first).unwrap().bytes(), raw);
    assert_eq!(m.held(second).unwrap().bytes(), raw);
    assert_eq!(
        (
            *m.held(first).unwrap().metadata(),
            *m.held(second).unwrap().metadata()
        ),
        (1, 2)
    );
    m.stop();
    assert_eq!(*m.take_held_for_review(first).unwrap().metadata(), 1);
    assert_eq!(m.held_payload_groups(), [vec![second]]);
    assert_eq!(*m.take_held_for_review(second).unwrap().metadata(), 2);
    m.source_end().unwrap();
    assert!(!m.accounted());
}

#[test]
fn accounted_tcp_does_not_merge_groups_across_reused_tcp_tuple() {
    use umbranet_dpi::{
        capture::original_ledger::Packet, traffic::offline_uz1_tcp::AccountedOutcome,
    };
    let mut m = accounted_tcp("example.com", 10, 8000);
    accounted_tcp_handshake(&mut m, false);
    let raw = packet(false, true, tcp(101, 501, 0x18, b"GET /"));
    let AccountedOutcome::NotSelected { token: first } = m
        .observe(
            Packet::new(raw.clone(), 1),
            Direction::Outbound,
            4,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    for (packet, direction, time) in [
        (
            packet(false, true, tcp(101, 501, 0x11, b"")),
            Direction::Outbound,
            5,
        ),
        (
            packet(false, true, tcp(100, 0, 2, b"")),
            Direction::Outbound,
            11,
        ),
        (
            packet(false, false, tcp(500, 101, 0x12, b"")),
            Direction::Inbound,
            12,
        ),
        (
            packet(false, true, tcp(101, 501, 0x10, b"")),
            Direction::Outbound,
            13,
        ),
    ] {
        assert!(matches!(
            m.observe(
                Packet::new(packet, time as u32),
                direction,
                time,
                uz1_tcp_experiment(),
                uz1_test_asset
            ),
            Ok(AccountedOutcome::Observed { .. })
        ));
    }
    let AccountedOutcome::NotSelected { token: second } = m
        .observe(
            Packet::new(raw, 2),
            Direction::Outbound,
            14,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let groups = m.held_payload_groups();
    assert_eq!(groups.len(), 2);
    assert!(groups.contains(&vec![first]));
    assert!(groups.contains(&vec![second]));
    m.stop();
    assert!(!m.accounted()); // Остальные оригиналы также требуют учёта.
}

#[test]
fn accounted_tcp_multiple_held_over_capacity_return_rejected_packet_and_preserve_existing() {
    use umbranet_dpi::{
        capture::original_ledger::{Error as LedgerError, Packet},
        traffic::offline_uz1_tcp::{AccountedInputError, AccountedOutcome},
    };
    let mut m = accounted_tcp("example.com", 2, 8000);
    accounted_tcp_handshake(&mut m, false);
    let p = packet(false, true, tcp(101, 501, 0x18, b"GET /"));
    let AccountedOutcome::NotSelected { token: a } = m
        .observe(
            Packet::new(p.clone(), 1),
            Direction::Outbound,
            4,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let AccountedOutcome::MultiPacketOrRetransmitted { token: b } = m
        .observe(
            Packet::new(p.clone(), 2),
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let Err(AccountedInputError::Rejected(rejected)) = m.observe(
        Packet::new(p.clone(), 3),
        Direction::Outbound,
        6,
        uz1_tcp_experiment(),
        uz1_test_asset,
    ) else {
        panic!()
    };
    assert_eq!(rejected.error, LedgerError::Capacity);
    assert_eq!(rejected.packet.bytes(), p);
    assert_eq!(*rejected.packet.metadata(), 3);
    assert_eq!(m.held_payload_groups(), [vec![a, b]]);
    assert!(m.snapshot().fault && m.snapshot().rejected_input);
    m.stop();
    assert_eq!(*m.take_held_for_review(a).unwrap().metadata(), 1);
    assert_eq!(*m.take_held_for_review(b).unwrap().metadata(), 2);
    m.source_end().unwrap();
    assert!(!m.accounted());
}

#[test]
fn accounted_tcp_atomic_stop_vs_batch_reservation_has_single_winner() {
    use std::sync::{Arc, Barrier};
    use umbranet_dpi::{
        capture::original_ledger::ResultKind, traffic::offline_uz1_tcp::AccountedError,
    };
    for _ in 0..40 {
        let mut m = accounted_tcp("example.com", 4, 8000);
        accounted_tcp_handshake(&mut m, false);
        let (token, raw) = accounted_tcp_prepared(&mut m, false);
        let handle = m.mock_stop_handle();
        let start = Arc::new(Barrier::new(2));
        let done = Arc::new(Barrier::new(2));
        let worker_start = start.clone();
        let worker_done = done.clone();
        let worker = std::thread::spawn(move || {
            worker_start.wait();
            let result = m.begin_batch(token, 4);
            worker_done.wait();
            (m, result)
        });
        start.wait();
        let was_reserved = handle.request_stop();
        done.wait();
        let (mut m, result) = worker.join().unwrap();
        assert_eq!(result.is_ok(), was_reserved);
        assert!(handle.is_stop_requested());
        match result {
            Ok(ticket) => {
                assert_eq!(m.active_batch(ticket).unwrap().0.bytes(), raw);
                m.source_end().unwrap(); // синхронизирует запрос stop
                m.finish_batch(ticket, ResultKind::Accepted).unwrap();
            }
            Err(AccountedError::Unavailable) => {
                assert!(m.snapshot().stop_requested);
                assert_eq!(m.held(token).unwrap().bytes(), raw);
                let t = m.begin_return(token).unwrap();
                m.finish_return(t, ResultKind::Accepted).unwrap();
                m.source_end().unwrap();
            }
            Err(other) => panic!("unexpected result: {other:?}"),
        }
        assert!(m.accounted());
        assert!(!handle.request_stop());
    }
}

#[test]
fn accounted_tcp_stop_during_asset_lookup_revokes_candidate_and_keeps_original() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::offline_uz1_tcp::{AccountedError, AccountedOutcome},
    };
    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let handle = m.mock_stop_handle();
    let raw = packet(
        false,
        true,
        tcp(
            101,
            501,
            0x18,
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ),
    );
    let AccountedOutcome::StopDuringObservation { token } = m
        .observe(
            Packet::new(raw.clone(), 123),
            Direction::Outbound,
            4,
            uz1_tcp_experiment(),
            |asset| {
                assert!(!handle.request_stop());
                uz1_test_asset(asset)
            },
        )
        .unwrap()
    else {
        panic!()
    };
    assert!(m.snapshot().stop_requested);
    assert_eq!(m.held(token).unwrap().bytes(), raw);
    assert_eq!(*m.held(token).unwrap().metadata(), 123);
    assert_eq!(m.begin_batch(token, 4), Err(AccountedError::Unavailable));
    m.source_end().unwrap();
    assert!(!m.accounted());
}

#[test]
fn accounted_tcp_stop_signal_drain_keeps_inflight_return_and_late_original() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::AccountedOutcome,
    };
    let mut m = accounted_tcp("example.com", 4, 8000);
    let syn = packet(false, true, tcp(100, 0, 2, b""));
    let AccountedOutcome::Observed { token, .. } = m
        .observe(
            Packet::new(syn.clone(), 1),
            Direction::Outbound,
            1,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let ticket = m.begin_return(token).unwrap();
    let handle = m.mock_stop_handle();
    // Handle показывает только резервирование batch, не операции return.
    assert!(!std::thread::spawn(move || handle.request_stop())
        .join()
        .unwrap());
    let late = packet(false, false, tcp(500, 101, 0x12, b""));
    let AccountedOutcome::Draining { token: late_token } = m
        .observe(
            Packet::new(late.clone(), 2),
            Direction::Inbound,
            2,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(m.active_return(ticket).unwrap().bytes(), syn);
    assert_eq!(m.held(late_token).unwrap().bytes(), late);
    assert!(m.snapshot().stop_requested);
    m.source_end().unwrap();
    m.finish_return(ticket, ResultKind::Accepted).unwrap();
    let ticket = m.begin_return(late_token).unwrap();
    m.finish_return(ticket, ResultKind::Accepted).unwrap();
    assert!(m.accounted());
}

#[test]
fn accounted_tcp_queue_fifo_preserves_bytes_direction_and_no_candidate_for_delayed_packet() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::{AccountedError, AccountedOutcome, ResumeError},
    };
    for v6 in [false, true] {
        let mut m = accounted_tcp("example.com", 8, 8000);
        let syn = packet(v6, true, tcp(100, 0, 2, b""));
        let AccountedOutcome::Observed { token, .. } = m
            .observe(
                Packet::new(syn, 1),
                Direction::Outbound,
                1,
                uz1_tcp_experiment(),
                uz1_test_asset,
            )
            .unwrap()
        else {
            panic!()
        };
        let active = m.begin_return(token).unwrap();
        let events = [
            (
                packet(v6, false, tcp(500, 101, 0x12, b"")),
                Direction::Inbound,
                2,
                22,
            ),
            (
                packet(v6, true, tcp(101, 501, 0x10, b"")),
                Direction::Outbound,
                3,
                33,
            ),
            (
                packet(
                    v6,
                    true,
                    tcp(
                        101,
                        501,
                        0x18,
                        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
                    ),
                ),
                Direction::Outbound,
                4,
                44,
            ),
        ];
        let mut ids = Vec::new();
        for (raw, dir, time, metadata) in &events {
            let AccountedOutcome::Deferred {
                token,
                revoked: None,
            } = m
                .observe(
                    Packet::new(raw.clone(), *metadata),
                    *dir,
                    *time,
                    uz1_tcp_experiment(),
                    |_| -> Option<&'static [u8]> { panic!("queue must not request assets") },
                )
                .unwrap()
            else {
                panic!()
            };
            assert_eq!(m.held(token).unwrap().bytes(), raw);
            assert_eq!(*m.held(token).unwrap().metadata(), *metadata);
            ids.push(token);
        }
        assert_eq!(m.deferred_tokens(), ids);
        assert_eq!(m.begin_return(ids[0]), Err(AccountedError::Deferred));
        assert_eq!(m.resume_next(4), Err(ResumeError::Busy));
        m.finish_return(active, ResultKind::Accepted).unwrap();
        for id in &ids[..2] {
            assert!(
                matches!(m.resume_next(4), Ok(Some(AccountedOutcome::Observed { token, observation: adapter::Observation::Tracking })) if token == *id)
            );
            let ticket = m.begin_return(*id).unwrap();
            assert_eq!(m.resume_next(4), Err(ResumeError::Busy));
            m.finish_return(ticket, ResultKind::Accepted).unwrap();
        }
        assert_eq!(
            m.resume_next(4),
            Ok(Some(AccountedOutcome::DeferredCandidateNotUsed {
                token: ids[2]
            }))
        );
        assert!(m.deferred_tokens().is_empty());
        assert_eq!(m.held_payload_groups(), [vec![ids[2]]]);
        let ticket = m.begin_return(ids[2]).unwrap();
        m.finish_return(ticket, ResultKind::Accepted).unwrap();
        assert_eq!(m.resume_next(4), Ok(None));
        m.stop();
        m.source_end().unwrap();
        assert!(m.accounted());
    }
}

#[test]
fn accounted_tcp_new_packet_revokes_unstarted_candidate_before_queueing() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::{AccountedError, AccountedOutcome},
    };
    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let (token, raw) = accounted_tcp_prepared(&mut m, false);
    let AccountedOutcome::Deferred {
        token: duplicate,
        revoked: Some(revoked),
    } = m
        .observe(
            Packet::new(raw.clone(), 92),
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(revoked, token);
    assert_eq!(m.begin_batch(token, 5), Err(AccountedError::NotPrepared));
    assert_eq!(m.begin_return(duplicate), Err(AccountedError::Deferred));
    assert_eq!(m.deferred_tokens(), [duplicate]);
    let t = m.begin_return(token).unwrap();
    m.finish_return(t, ResultKind::Accepted).unwrap();
    assert_eq!(
        m.resume_next(5),
        Ok(Some(AccountedOutcome::MultiPacketOrRetransmitted {
            token: duplicate
        }))
    );
    assert_eq!(*m.held(duplicate).unwrap().metadata(), 92);
    let t = m.begin_return(duplicate).unwrap();
    m.finish_return(t, ResultKind::Accepted).unwrap();
    m.stop();
    m.source_end().unwrap();
    assert!(m.accounted());
}

#[test]
fn accounted_tcp_queue_limit_preserves_rejected_and_inflight_records() {
    use umbranet_dpi::{
        capture::original_ledger::{Error as LedgerError, Packet, ResultKind},
        traffic::offline_uz1_tcp::{AccountedInputError, AccountedOutcome, ResumeError},
    };
    let mut m = accounted_tcp("example.com", 2, 8000);
    let syn = packet(false, true, tcp(100, 0, 2, b""));
    let AccountedOutcome::Observed { token, .. } = m
        .observe(
            Packet::new(syn.clone(), 1),
            Direction::Outbound,
            1,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let ticket = m.begin_return(token).unwrap();
    let synack = packet(false, false, tcp(500, 101, 0x12, b""));
    let AccountedOutcome::Deferred { token: delayed, .. } = m
        .observe(
            Packet::new(synack.clone(), 2),
            Direction::Inbound,
            2,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let ack = packet(false, true, tcp(101, 501, 0x10, b""));
    let Err(AccountedInputError::Rejected(rejected)) = m.observe(
        Packet::new(ack.clone(), 3),
        Direction::Outbound,
        3,
        uz1_tcp_experiment(),
        uz1_test_asset,
    ) else {
        panic!()
    };
    assert_eq!(rejected.error, LedgerError::Capacity);
    assert_eq!(rejected.packet.bytes(), ack);
    assert_eq!(*rejected.packet.metadata(), 3);
    assert_eq!(m.active_return(ticket).unwrap().bytes(), syn);
    assert_eq!(m.held(delayed).unwrap().bytes(), synack);
    assert_eq!(m.deferred_tokens(), [delayed]);
    assert_eq!(m.resume_next(3), Err(ResumeError::Unavailable));
    m.stop();
    m.finish_return(ticket, ResultKind::Accepted).unwrap();
    assert_eq!(*m.take_held_for_review(delayed).unwrap().metadata(), 2);
    assert!(m.deferred_tokens().is_empty());
    m.source_end().unwrap();
    assert!(!m.accounted());
}

#[test]
fn accounted_tcp_queue_deadline_and_clock_fail_closed_without_losing_originals() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::{
            AccountedError, AccountedInputError, AccountedOutcome, ResumeError,
        },
    };
    let mut m = accounted_tcp("example.com", 4, 8000);
    let syn = packet(false, true, tcp(100, 0, 2, b""));
    let AccountedOutcome::Observed { token, .. } = m
        .observe(
            Packet::new(syn, 1),
            Direction::Outbound,
            1,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let ticket = m.begin_return(token).unwrap();
    let ack = packet(false, false, tcp(500, 101, 0x12, b""));
    let AccountedOutcome::Deferred { token: delayed, .. } = m
        .observe(
            Packet::new(ack.clone(), 2),
            Direction::Inbound,
            2,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    m.finish_return(ticket, ResultKind::Accepted).unwrap();
    assert_eq!(
        m.resume_next(13),
        Err(ResumeError::Expired { token: delayed })
    ); // age 11 > 10
    assert_eq!(m.deferred_tokens(), [delayed]);
    assert_eq!(m.held(delayed).unwrap().bytes(), ack);
    assert!(m.snapshot().fault);
    m.stop();
    assert_eq!(m.take_held_for_review(delayed).unwrap().bytes(), ack);
    m.source_end().unwrap();
    assert!(!m.accounted());

    let mut m = accounted_tcp("example.com", 4, 8000);
    let AccountedOutcome::Observed { token, .. } = m
        .observe(
            Packet::new(packet(false, true, tcp(100, 0, 2, b"")), 1),
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let ticket = m.begin_return(token).unwrap();
    let raw = packet(false, false, tcp(500, 101, 0x12, b""));
    let Err(AccountedInputError::Processing {
        token: bad,
        error: AccountedError::ClockWentBackwards,
    }) = m.observe(
        Packet::new(raw.clone(), 9),
        Direction::Inbound,
        4,
        uz1_tcp_experiment(),
        uz1_test_asset,
    )
    else {
        panic!()
    };
    assert_eq!(m.held(bad).unwrap().bytes(), raw);
    assert!(m.snapshot().fault);
    m.stop();
    m.finish_return(ticket, ResultKind::Accepted).unwrap();
    assert_eq!(*m.take_held_for_review(bad).unwrap().metadata(), 9);
    m.source_end().unwrap();
    assert!(!m.accounted());
}

#[test]
fn accounted_tcp_stop_keeps_queue_including_late_drain_without_processing() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::{AccountedOutcome, ResumeError},
    };
    let mut m = accounted_tcp("example.com", 5, 8000);
    let AccountedOutcome::Observed { token, .. } = m
        .observe(
            Packet::new(packet(false, true, tcp(100, 0, 2, b"")), 1),
            Direction::Outbound,
            1,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let ticket = m.begin_return(token).unwrap();
    let a = packet(false, false, tcp(500, 101, 0x12, b""));
    let b = packet(false, true, tcp(101, 501, 0x10, b""));
    let AccountedOutcome::Deferred { token: ta, .. } = m
        .observe(
            Packet::new(a.clone(), 2),
            Direction::Inbound,
            2,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let AccountedOutcome::Deferred { token: tb, .. } = m
        .observe(
            Packet::new(b.clone(), 3),
            Direction::Outbound,
            3,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    m.stop();
    assert_eq!(m.resume_next(3), Err(ResumeError::Unavailable));
    let c = packet(false, true, tcp(101, 501, 0x18, b"late"));
    let AccountedOutcome::Draining { token: tc } = m
        .observe(
            Packet::new(c.clone(), 4),
            Direction::Outbound,
            4,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(m.deferred_tokens(), [ta, tb]);
    m.source_end().unwrap();
    m.finish_return(ticket, ResultKind::Accepted).unwrap();
    for (token, raw, meta) in [(ta, a, 2), (tb, b, 3), (tc, c, 4)] {
        let t = m.begin_return(token).unwrap();
        assert_eq!(m.active_return(t).unwrap().bytes(), raw);
        assert_eq!(*m.active_return(t).unwrap().metadata(), meta);
        m.finish_return(t, ResultKind::Accepted).unwrap();
    }
    assert!(m.deferred_tokens().is_empty());
    assert!(m.accounted());
}

#[test]
fn accounted_tcp_queue_uses_event_times_then_sweeps_current_time() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::{Accounted, AccountedOutcome},
    };
    let mut m: Accounted<u32> = Accounted::new(
        uz1_tcp_session("example.com"),
        Config::new(3, 2048, 10, 30, 5).unwrap(),
        6,
        8000,
        20,
    )
    .unwrap();
    let AccountedOutcome::Observed { token, .. } = m
        .observe(
            Packet::new(packet(false, true, tcp(100, 0, 2, b"")), 1),
            Direction::Outbound,
            1,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let active = m.begin_return(token).unwrap();
    let AccountedOutcome::Deferred { token: a, .. } = m
        .observe(
            Packet::new(packet(false, false, tcp(500, 101, 0x12, b"")), 2),
            Direction::Inbound,
            2,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let AccountedOutcome::Deferred { token: b, .. } = m
        .observe(
            Packet::new(packet(false, true, tcp(101, 501, 0x10, b"")), 3),
            Direction::Outbound,
            3,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    m.finish_return(active, ResultKind::Accepted).unwrap();
    // Разбор по 2 и 3, не по 14, иначе вторая запись могла бы потерять порядок.
    assert!(
        matches!(m.resume_next(14), Ok(Some(AccountedOutcome::Observed { token, observation: adapter::Observation::Tracking })) if token == a)
    );
    let t = m.begin_return(a).unwrap();
    m.finish_return(t, ResultKind::Accepted).unwrap();
    assert!(
        matches!(m.resume_next(14), Ok(Some(AccountedOutcome::Observed { token, observation: adapter::Observation::Tracking })) if token == b)
    );
    let t = m.begin_return(b).unwrap();
    m.finish_return(t, ResultKind::Accepted).unwrap();
    // После исчерпания очереди sweep(14) истекает поток, не делая его новым.
    let raw = packet(
        false,
        true,
        tcp(
            101,
            501,
            0x18,
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ),
    );
    assert!(matches!(
        m.observe(
            Packet::new(raw, 4),
            Direction::Outbound,
            14,
            uz1_tcp_experiment(),
            uz1_test_asset
        ),
        Ok(AccountedOutcome::Observed {
            observation: adapter::Observation::Untracked,
            ..
        })
    ));
}

#[test]
fn accounted_tcp_queue_processing_error_keeps_current_and_remaining_owned() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::{AccountedError, AccountedOutcome, Error, ResumeError},
    };
    let mut m = accounted_tcp("example.com", 5, 8000);
    let AccountedOutcome::Observed { token, .. } = m
        .observe(
            Packet::new(packet(false, true, tcp(100, 0, 2, b"")), 1),
            Direction::Outbound,
            1,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let t = m.begin_return(token).unwrap();
    let mut damaged = packet(false, false, tcp(500, 101, 0x12, b""));
    damaged[36] ^= 1;
    let AccountedOutcome::Deferred { token: a, .. } = m
        .observe(
            Packet::new(damaged.clone(), 2),
            Direction::Inbound,
            2,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let later = packet(false, true, tcp(101, 501, 0x10, b""));
    let AccountedOutcome::Deferred { token: b, .. } = m
        .observe(
            Packet::new(later.clone(), 3),
            Direction::Outbound,
            3,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    m.finish_return(t, ResultKind::Accepted).unwrap();
    assert!(
        matches!(m.resume_next(3), Err(ResumeError::Processing { token, error: AccountedError::Model(Error::Tracking(adapter::Error::Checksum(_))) }) if token == a)
    );
    assert_eq!(m.held(a).unwrap().bytes(), damaged);
    assert_eq!(m.held(b).unwrap().bytes(), later);
    assert_eq!(m.deferred_tokens(), [b]);
    assert_eq!(m.resume_next(3), Err(ResumeError::Unavailable));
    m.stop();
    assert_eq!(*m.take_held_for_review(a).unwrap().metadata(), 2);
    assert_eq!(*m.take_held_for_review(b).unwrap().metadata(), 3);
    m.source_end().unwrap();
    assert!(!m.accounted());
}

#[test]
fn accounted_tcp_queue_invalid_setup_and_resume_clock_are_rejected() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::{Accounted, AccountedOutcome, AccountedSetupError, ResumeError},
    };
    let config = Config::new(3, 2048, 10, 30, 5).unwrap();
    assert!(matches!(
        Accounted::<u32>::new(uz1_tcp_session("example.com"), config, 4, 8000, 0),
        Err(AccountedSetupError::InvalidQueueAge)
    ));
    let mut m = accounted_tcp("example.com", 4, 8000);
    let AccountedOutcome::Observed { token, .. } = m
        .observe(
            Packet::new(packet(false, true, tcp(100, 0, 2, b"")), 1),
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let ticket = m.begin_return(token).unwrap();
    let raw = packet(false, false, tcp(500, 101, 0x12, b""));
    let AccountedOutcome::Deferred { token: pending, .. } = m
        .observe(
            Packet::new(raw.clone(), 2),
            Direction::Inbound,
            6,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    m.finish_return(ticket, ResultKind::Accepted).unwrap();
    assert_eq!(m.resume_next(5), Err(ResumeError::ClockWentBackwards));
    assert_eq!(m.deferred_tokens(), [pending]);
    assert_eq!(m.held(pending).unwrap().bytes(), raw);
    m.stop();
    assert_eq!(*m.take_held_for_review(pending).unwrap().metadata(), 2);
    m.source_end().unwrap();
    assert!(!m.accounted());
}

#[test]
fn accounted_tcp_queue_age_boundary_is_inclusive_but_sweep_may_expire_flow() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::AccountedOutcome,
    };
    let mut m = accounted_tcp("example.com", 4, 8000);
    let AccountedOutcome::Observed { token, .. } = m
        .observe(
            Packet::new(packet(false, true, tcp(100, 0, 2, b"")), 1),
            Direction::Outbound,
            1,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let active = m.begin_return(token).unwrap();
    let AccountedOutcome::Deferred { token: pending, .. } = m
        .observe(
            Packet::new(packet(false, false, tcp(500, 101, 0x12, b"")), 2),
            Direction::Inbound,
            2,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    m.finish_return(active, ResultKind::Accepted).unwrap();
    // Возраст ровно 10 допускается, но idle=10 при sweep истекает соединение.
    assert!(
        matches!(m.resume_next(12), Ok(Some(AccountedOutcome::Observed { token, observation: adapter::Observation::Tracking })) if token == pending)
    );
    let ticket = m.begin_return(pending).unwrap();
    m.finish_return(ticket, ResultKind::Accepted).unwrap();
    assert!(matches!(
        m.observe(
            Packet::new(packet(false, true, tcp(101, 501, 0x10, b"")), 3),
            Direction::Outbound,
            12,
            uz1_tcp_experiment(),
            uz1_test_asset
        ),
        Ok(AccountedOutcome::Observed {
            observation: adapter::Observation::Untracked,
            ..
        })
    ));
}

fn accounted_tcp_fragment_group(
    v6: bool,
) -> (
    umbranet_dpi::traffic::offline_uz1_tcp::Accounted<u32>,
    Vec<umbranet_dpi::capture::original_ledger::Token>,
    Vec<Vec<u8>>,
) {
    use umbranet_dpi::{
        capture::original_ledger::Packet, traffic::offline_uz1_tcp::AccountedOutcome,
    };
    let mut m = accounted_tcp("example.com", 8, 8000);
    accounted_tcp_handshake(&mut m, v6);
    let a = b"GET / HTTP/1.1\r\nHost: ex";
    let b = b"ample.com\r\n\r\n";
    let p = vec![
        packet(v6, true, tcp(101, 501, 0x10, a)),
        packet(v6, true, tcp(101 + a.len() as u32, 501, 0x18, b)),
    ];
    let AccountedOutcome::NotSelected { token: x } = m
        .observe(
            Packet::new(p[0].clone(), 11),
            Direction::Outbound,
            4,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let AccountedOutcome::MultiPacketOrRetransmitted { token: y } = m
        .observe(
            Packet::new(p[1].clone(), 22),
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    (m, vec![x, y], p)
}

#[test]
fn fragment_group_candidate_binds_every_original_and_preserves_exact_payload_metadata() {
    use umbranet_dpi::{
        capture::original_ledger::ResultKind,
        traffic::{offline_uz1_tcp::AccountedError, synthetic_uz1::Part},
    };
    for v6 in [false, true] {
        let (mut m, ids, packets) = accounted_tcp_fragment_group(v6);
        let info = m
            .prepare_fragment_group(&ids, 5, uz1_tcp_experiment(), uz1_test_asset)
            .unwrap();
        assert_eq!(info.anchor, ids[0]);
        assert_eq!(info.originals, ids);
        assert_eq!(info.matched_domain, "example.com");
        assert_eq!(info.evidence, Evidence::HttpHost("example.com".into()));
        assert_eq!(info.parts, 10);
        assert_eq!(m.begin_return(ids[0]), Err(AccountedError::Prepared));
        let ticket = m.begin_fragment_group(info.anchor, 5).unwrap();
        assert_eq!((m.snapshot().held, m.snapshot().batch), (0, 2));
        assert!(m.held_payload_groups().is_empty());
        for (i, token) in ids.iter().enumerate() {
            let p = m.active_fragment_original(ticket, *token).unwrap();
            assert_eq!(p.bytes(), packets[i]);
            assert_eq!(*p.metadata(), if i == 0 { 11 } else { 22 });
        }
        let candidate = m.active_fragment_candidate(ticket).unwrap();
        let segments: Vec<_> = candidate
            .parts
            .iter()
            .filter_map(|part| {
                if let Part::Segment(p) = part {
                    Some(p)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(segments.len(), 2);
        let reconstructed: Vec<_> = segments
            .iter()
            .flat_map(|p| parse_ip(p.bytes()).unwrap().payload.to_vec())
            .collect();
        assert_eq!(
            reconstructed,
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        );
        for segment in segments {
            let mut independently_checked = segment.bytes().to_vec();
            seal(&mut independently_checked);
            assert_eq!(segment.bytes(), independently_checked);
        }
        m.stop();
        assert!(m.active_fragment_candidate(ticket).is_ok());
        m.finish_fragment_group(ticket, ResultKind::Accepted)
            .unwrap();
        m.source_end().unwrap();
        assert!(m.accounted());
    }
}

#[test]
fn fragment_group_error_partial_unknown_marks_all_uncertain_without_retry() {
    use umbranet_dpi::{
        capture::original_ledger::{Error as LedgerError, ResultKind},
        traffic::offline_uz1_tcp::GroupError,
    };
    for result in [ResultKind::Error, ResultKind::Partial, ResultKind::Unknown] {
        let (mut m, ids, _) = accounted_tcp_fragment_group(false);
        m.prepare_fragment_group(&ids, 5, uz1_tcp_experiment(), uz1_test_asset)
            .unwrap();
        let t = m.begin_fragment_group(ids[0], 5).unwrap();
        m.stop();
        m.finish_fragment_group(t, result).unwrap();
        assert_eq!(m.snapshot().uncertain, 2);
        assert!(m.snapshot().fault);
        for id in &ids {
            assert_eq!(
                m.take_held_for_review(*id).unwrap_err(),
                LedgerError::Unresolved
            );
            assert!(m.begin_return(*id).is_err());
        }
        assert_eq!(
            m.begin_fragment_group(ids[0], 5),
            Err(GroupError::Unavailable)
        );
        m.source_end().unwrap();
        assert!(!m.accounted());
    }
}

#[test]
fn fragment_group_requires_complete_ordered_original_set_and_never_evicts() {
    use umbranet_dpi::traffic::offline_uz1_tcp::GroupError;
    let (mut m, ids, packets) = accounted_tcp_fragment_group(false);
    assert_eq!(
        m.prepare_fragment_group(&ids[..1], 5, uz1_tcp_experiment(), uz1_test_asset),
        Err(GroupError::InvalidGroup)
    );
    assert_eq!(
        m.prepare_fragment_group(&[ids[1], ids[0]], 5, uz1_tcp_experiment(), uz1_test_asset),
        Err(GroupError::InvalidGroup)
    );
    assert_eq!(
        m.prepare_fragment_group(&[ids[0], ids[0]], 5, uz1_tcp_experiment(), uz1_test_asset),
        Err(GroupError::InvalidGroup)
    );
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(m.held(*id).unwrap().bytes(), packets[i]);
    }
    assert!(!m.snapshot().fault);
    let info = m
        .prepare_fragment_group(&ids, 5, uz1_tcp_experiment(), uz1_test_asset)
        .unwrap();
    m.decline_fragment_group(info.anchor).unwrap();
    assert!(m.held(ids[0]).is_ok() && m.held(ids[1]).is_ok());
}

#[test]
fn fragment_group_rejects_gaps_retransmissions_and_variable_headers() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::offline_uz1_tcp::{AccountedOutcome, GroupError},
    };
    let a = b"GET / HTTP/1.1\r\nHost: ex";
    let b = b"ample.com\r\n\r\n";
    for kind in 0..5 {
        let mut m = accounted_tcp("example.com", 8, 8000);
        accounted_tcp_handshake(&mut m, false);
        let first = packet(
            false,
            true,
            tcp(101, 501, if kind == 3 { 0x18 } else { 0x10 }, a),
        );
        let mut second = if kind == 1 {
            first.clone()
        } else {
            packet(
                false,
                true,
                tcp(
                    101 + a.len() as u32 + if kind == 0 { 1 } else { 0 },
                    501,
                    0x18,
                    b,
                ),
            )
        };
        if kind == 2 {
            second[34..36].copy_from_slice(&3456u16.to_be_bytes());
            seal(&mut second);
        }
        if kind == 4 {
            second[8] = 1;
            seal(&mut second);
        }
        let AccountedOutcome::NotSelected { token: x } = m
            .observe(
                Packet::new(first.clone(), 1),
                Direction::Outbound,
                4,
                uz1_tcp_experiment(),
                uz1_test_asset,
            )
            .unwrap()
        else {
            panic!()
        };
        let AccountedOutcome::MultiPacketOrRetransmitted { token: y } = m
            .observe(
                Packet::new(second.clone(), 2),
                Direction::Outbound,
                5,
                uz1_tcp_experiment(),
                uz1_test_asset,
            )
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(
            m.prepare_fragment_group(&[x, y], 5, uz1_tcp_experiment(), uz1_test_asset),
            Err(GroupError::InvalidShape),
            "case {kind}"
        );
        assert_eq!(m.held(x).unwrap().bytes(), first);
        assert_eq!(m.held(y).unwrap().bytes(), second);
        assert!(!m.snapshot().fault);
    }
}

#[test]
fn fragment_group_cannot_hide_previously_returned_payload_with_retransmission() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::{AccountedOutcome, GroupError},
    };
    let mut m = accounted_tcp("example.com", 6, 8000);
    accounted_tcp_handshake(&mut m, false);
    let a = b"GET / HTTP/1.1\r\nHost: ex";
    let b = b"ample.com\r\n\r\n";
    let first = packet(false, true, tcp(101, 501, 0x10, a));
    let AccountedOutcome::NotSelected { token } = m
        .observe(
            Packet::new(first.clone(), 1),
            Direction::Outbound,
            4,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let t = m.begin_return(token).unwrap();
    m.finish_return(t, ResultKind::Accepted).unwrap();
    let AccountedOutcome::MultiPacketOrRetransmitted { token: duplicate } = m
        .observe(
            Packet::new(first, 2),
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let AccountedOutcome::MultiPacketOrRetransmitted { token: last } = m
        .observe(
            Packet::new(
                packet(false, true, tcp(101 + a.len() as u32, 501, 0x18, b)),
                3,
            ),
            Direction::Outbound,
            6,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        m.prepare_fragment_group(&[duplicate, last], 6, uz1_tcp_experiment(), uz1_test_asset),
        Err(GroupError::InvalidGroup)
    );
    assert!(m.held(duplicate).is_ok() && m.held(last).is_ok());
}

#[test]
fn fragment_group_tls_works_but_ech_and_other_domains_are_not_selected() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_uz1_tcp::{AccountedOutcome, GroupError},
            synthetic_uz1::FakeChoice,
        },
        uz1_plan::Asset,
    };
    for (ech, selected) in [(false, true), (true, false)] {
        let mut m = accounted_tcp("example.com", 4, 8000);
        accounted_tcp_handshake(&mut m, false);
        let payload = hello(ech);
        let a = &payload[..20];
        let b = &payload[20..];
        let mut exp = uz1_tcp_experiment();
        exp.section_index = 1;
        exp.fake_choice = FakeChoice::Tls(Asset::GoogleTls);
        let AccountedOutcome::NotSelected { token: first } = m
            .observe(
                Packet::new(packet(false, true, tcp(101, 501, 0x10, a)), 1),
                Direction::Outbound,
                4,
                exp,
                uz1_test_asset,
            )
            .unwrap()
        else {
            panic!()
        };
        let AccountedOutcome::MultiPacketOrRetransmitted { token: last } = m
            .observe(
                Packet::new(packet(false, true, tcp(121, 501, 0x18, b)), 2),
                Direction::Outbound,
                5,
                exp,
                uz1_test_asset,
            )
            .unwrap()
        else {
            panic!()
        };
        let info = m.prepare_fragment_group(&[first, last], 5, exp, uz1_test_asset);
        if selected {
            let info = info.unwrap();
            assert_eq!(info.evidence, Evidence::TlsServerName("example.com".into()));
            let t = m.begin_fragment_group(first, 5).unwrap();
            m.finish_fragment_group(t, ResultKind::Accepted).unwrap();
            m.stop();
            m.source_end().unwrap();
            assert!(m.accounted());
        } else {
            assert_eq!(info, Err(GroupError::NotSelected));
            assert!(!m.snapshot().fault);
        }
    }
    let mut m = accounted_tcp("other.example", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let a = b"GET / HTTP/1.1\r\nHost: ex";
    let b = b"ample.com\r\n\r\n";
    let AccountedOutcome::NotSelected { token: x } = m
        .observe(
            Packet::new(packet(false, true, tcp(101, 501, 0x10, a)), 1),
            Direction::Outbound,
            4,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let AccountedOutcome::MultiPacketOrRetransmitted { token: y } = m
        .observe(
            Packet::new(
                packet(false, true, tcp(101 + a.len() as u32, 501, 0x18, b)),
                2,
            ),
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        m.prepare_fragment_group(&[x, y], 5, uz1_tcp_experiment(), uz1_test_asset),
        Err(GroupError::NotSelected)
    );
}

#[test]
fn fragment_group_rejects_changing_timestamp_overlap_wrong_choice_and_expired_flow() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::{
            offline_uz1_tcp::{AccountedOutcome, GroupError},
            synthetic_uz1::{FakeChoice, OverlapScenario},
        },
        uz1_plan::Asset,
    };
    let (mut m, ids, _) = accounted_tcp_fragment_group(false);
    let mut exp = uz1_tcp_experiment();
    exp.overlap = OverlapScenario::ExperimentalPrefix;
    assert_eq!(
        m.prepare_fragment_group(&ids, 5, exp, uz1_test_asset),
        Err(GroupError::OverlapUnsupported)
    );
    exp.overlap = OverlapScenario::WithoutOverlap;
    exp.fake_choice = FakeChoice::Tls(Asset::MaxTls);
    assert_eq!(
        m.prepare_fragment_group(&ids, 5, exp, uz1_test_asset),
        Err(GroupError::WrongFakeKind)
    );
    assert!(matches!(
        m.prepare_fragment_group(&ids, 20, uz1_tcp_experiment(), uz1_test_asset),
        Err(GroupError::Tracking(ConnectionError::NotFound))
    ));
    assert!(m.held(ids[0]).is_ok() && m.held(ids[1]).is_ok());

    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let a = b"GET / HTTP/1.1\r\nHost: ex";
    let b = b"ample.com\r\n\r\n";
    let options = [1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2];
    let raw1 = packet(
        false,
        true,
        Tcp {
            options: &options,
            ..tcp(101, 501, 0x10, a)
        },
    );
    let changed_options = [1, 1, 8, 10, 0, 0, 0, 2, 0, 0, 0, 2];
    let raw2 = packet(
        false,
        true,
        Tcp {
            options: &changed_options,
            ..tcp(101 + a.len() as u32, 501, 0x18, b)
        },
    );
    let AccountedOutcome::NotSelected { token: x } = m
        .observe(
            Packet::new(raw1, 1),
            Direction::Outbound,
            4,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let AccountedOutcome::MultiPacketOrRetransmitted { token: y } = m
        .observe(
            Packet::new(raw2, 2),
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        m.prepare_fragment_group(&[x, y], 5, uz1_tcp_experiment(), uz1_test_asset),
        Err(GroupError::InvalidShape)
    );
}

#[test]
fn fragment_group_new_packet_revokes_unstarted_and_queues_original() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::{AccountedOutcome, GroupError},
    };
    let (mut m, ids, packets) = accounted_tcp_fragment_group(false);
    m.prepare_fragment_group(&ids, 5, uz1_tcp_experiment(), uz1_test_asset)
        .unwrap();
    let late = packet(false, true, tcp(101 + 40, 501, 0x18, b"tail"));
    let AccountedOutcome::Deferred {
        token,
        revoked: Some(anchor),
    } = m
        .observe(
            Packet::new(late.clone(), 99),
            Direction::Outbound,
            6,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(anchor, ids[0]);
    assert_eq!(
        m.begin_fragment_group(ids[0], 6),
        Err(GroupError::InvalidGroup)
    );
    for (id, raw) in ids.iter().zip(packets.iter()) {
        assert_eq!(m.held(*id).unwrap().bytes(), raw);
        let t = m.begin_return(*id).unwrap();
        m.finish_return(t, ResultKind::Accepted).unwrap();
    }
    assert!(
        matches!(m.resume_next(6), Ok(Some(AccountedOutcome::MultiPacketOrRetransmitted { token: t })) if t == token)
    );
    assert_eq!(m.held(token).unwrap().bytes(), late);
    let t = m.begin_return(token).unwrap();
    m.finish_return(t, ResultKind::Accepted).unwrap();
    m.stop();
    m.source_end().unwrap();
    assert!(m.accounted());
}

#[test]
fn fragment_group_wrong_ticket_preserves_active_group_for_late_result() {
    use umbranet_dpi::{
        capture::original_ledger::ResultKind, traffic::offline_uz1_tcp::GroupError,
    };
    let (mut a, ida, _) = accounted_tcp_fragment_group(false);
    let (mut b, idb, _) = accounted_tcp_fragment_group(false);
    a.prepare_fragment_group(&ida, 5, uz1_tcp_experiment(), uz1_test_asset)
        .unwrap();
    b.prepare_fragment_group(&idb, 5, uz1_tcp_experiment(), uz1_test_asset)
        .unwrap();
    let ta = a.begin_fragment_group(ida[0], 5).unwrap();
    let tb = b.begin_fragment_group(idb[0], 5).unwrap();
    assert_eq!(
        a.finish_fragment_group(tb, ResultKind::Accepted),
        Err(GroupError::BadTicket)
    );
    assert!(a.snapshot().fault);
    assert_eq!(a.snapshot().batch, 2);
    a.stop();
    assert!(a.active_fragment_candidate(ta).is_ok());
    a.finish_fragment_group(ta, ResultKind::Accepted).unwrap();
    a.source_end().unwrap();
    assert!(!a.accounted());
    b.finish_fragment_group(tb, ResultKind::Accepted).unwrap();
}

#[test]
fn fragment_group_stop_and_callback_panic_leave_all_originals_accounted_for_review() {
    use umbranet_dpi::traffic::offline_uz1_tcp::GroupError;
    let (mut m, ids, originals) = accounted_tcp_fragment_group(false);
    let stop = m.mock_stop_handle();
    assert_eq!(
        m.prepare_fragment_group(&ids, 5, uz1_tcp_experiment(), |asset| {
            stop.request_stop();
            uz1_test_asset(asset)
        }),
        Err(GroupError::Unavailable)
    );
    assert!(m.snapshot().stop_requested);
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(m.held(*id).unwrap().bytes(), originals[i]);
    }
    assert_eq!(
        m.begin_fragment_group(ids[0], 5),
        Err(GroupError::Unavailable)
    );

    let (mut m, ids, originals) = accounted_tcp_fragment_group(false);
    assert_eq!(
        m.prepare_fragment_group(
            &ids,
            5,
            uz1_tcp_experiment(),
            |_| -> Option<&'static [u8]> { panic!("offline fake asset") }
        ),
        Err(GroupError::AssetPanic)
    );
    assert!(m.snapshot().fault);
    m.stop();
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(m.take_held_for_review(*id).unwrap().bytes(), originals[i]);
    }
    m.source_end().unwrap();
    assert!(!m.accounted());
}

#[test]
fn fragment_group_stop_and_begin_have_one_atomic_winner() {
    use std::sync::{Arc, Barrier};
    use umbranet_dpi::{
        capture::original_ledger::ResultKind, traffic::offline_uz1_tcp::GroupError,
    };
    for _ in 0..30 {
        let (mut m, ids, _) = accounted_tcp_fragment_group(false);
        m.prepare_fragment_group(&ids, 5, uz1_tcp_experiment(), uz1_test_asset)
            .unwrap();
        let handle = m.mock_stop_handle();
        let start = Arc::new(Barrier::new(2));
        let done = Arc::new(Barrier::new(2));
        let s = start.clone();
        let d = done.clone();
        let anchor = ids[0];
        let worker = std::thread::spawn(move || {
            s.wait();
            let ticket = m.begin_fragment_group(anchor, 5);
            d.wait();
            (m, ticket)
        });
        start.wait();
        let reserved = handle.request_stop();
        done.wait();
        let (mut m, ticket) = worker.join().unwrap();
        assert_eq!(reserved, ticket.is_ok());
        match ticket {
            Ok(t) => {
                assert_eq!(m.snapshot().batch, 2);
                m.source_end().unwrap();
                m.finish_fragment_group(t, ResultKind::Accepted).unwrap();
            }
            Err(GroupError::Unavailable) => {
                assert_eq!(m.snapshot().held, 2);
                for token in ids {
                    let t = m.begin_return(token).unwrap();
                    m.finish_return(t, ResultKind::Accepted).unwrap();
                }
                m.source_end().unwrap();
            }
            Err(e) => panic!("unexpected {e:?}"),
        }
        assert!(m.accounted());
    }
}

#[test]
fn fragment_group_queued_packet_waits_for_whole_group_and_unknown_blocks_retry() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::{AccountedOutcome, ResumeError},
    };
    for result in [ResultKind::Accepted, ResultKind::Unknown] {
        let (mut m, ids, _) = accounted_tcp_fragment_group(false);
        m.prepare_fragment_group(&ids, 5, uz1_tcp_experiment(), uz1_test_asset)
            .unwrap();
        let group = m.begin_fragment_group(ids[0], 5).unwrap();
        let p = packet(false, true, tcp(150, 501, 0x18, b"next"));
        let AccountedOutcome::Deferred {
            token,
            revoked: None,
        } = m
            .observe(
                Packet::new(p.clone(), 44),
                Direction::Outbound,
                6,
                uz1_tcp_experiment(),
                uz1_test_asset,
            )
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(m.resume_next(6), Err(ResumeError::Busy));
        assert_eq!(m.snapshot().batch, 2);
        assert_eq!(m.held(token).unwrap().bytes(), p);
        m.finish_fragment_group(group, result).unwrap();
        if result == ResultKind::Accepted {
            assert!(
                matches!(m.resume_next(6), Ok(Some(AccountedOutcome::MultiPacketOrRetransmitted { token: t })) if t == token)
            );
            let t = m.begin_return(token).unwrap();
            m.finish_return(t, ResultKind::Accepted).unwrap();
            m.stop();
            m.source_end().unwrap();
            assert!(m.accounted());
        } else {
            assert_eq!(m.snapshot().uncertain, 2);
            assert_eq!(m.resume_next(6), Err(ResumeError::Unavailable));
            assert_eq!(m.held(token).unwrap().bytes(), p);
            m.stop();
            m.source_end().unwrap();
            assert!(!m.accounted());
        }
    }
}

#[test]
fn fragment_group_ipv4_ids_may_differ_but_other_header_fields_must_match() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::AccountedOutcome,
    };
    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let a = b"GET / HTTP/1.1\r\nHost: ex";
    let b = b"ample.com\r\n\r\n";
    let mut first = packet(false, true, tcp(101, 501, 0x10, a));
    let mut second = packet(false, true, tcp(101 + a.len() as u32, 501, 0x18, b));
    first[4..6].copy_from_slice(&5u16.to_be_bytes());
    seal(&mut first);
    second[4..6].copy_from_slice(&6u16.to_be_bytes());
    seal(&mut second);
    let AccountedOutcome::NotSelected { token: x } = m
        .observe(
            Packet::new(first.clone(), 1),
            Direction::Outbound,
            4,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let AccountedOutcome::MultiPacketOrRetransmitted { token: y } = m
        .observe(
            Packet::new(second.clone(), 2),
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    m.prepare_fragment_group(&[x, y], 5, uz1_tcp_experiment(), uz1_test_asset)
        .unwrap();
    let t = m.begin_fragment_group(x, 5).unwrap();
    assert_eq!(m.active_fragment_original(t, x).unwrap().bytes(), first);
    assert_eq!(m.active_fragment_original(t, y).unwrap().bytes(), second);
    m.finish_fragment_group(t, ResultKind::Accepted).unwrap();
}

#[test]
fn fragment_group_rechecks_time_and_target_immediately_before_beginning() {
    use umbranet_dpi::{
        capture::original_ledger::ResultKind, traffic::offline_uz1_tcp::GroupError,
    };
    let (mut m, ids, originals) = accounted_tcp_fragment_group(false);
    m.prepare_fragment_group(&ids, 5, uz1_tcp_experiment(), uz1_test_asset)
        .unwrap();
    assert_eq!(
        m.begin_fragment_group(ids[0], 15),
        Err(GroupError::Tracking(ConnectionError::NotFound))
    );
    assert_eq!(m.snapshot().batch, 0);
    assert!(!m.snapshot().fault);
    for (id, raw) in ids.iter().zip(originals.iter()) {
        assert_eq!(m.held(*id).unwrap().bytes(), raw);
        let t = m.begin_return(*id).unwrap();
        m.finish_return(t, ResultKind::Accepted).unwrap();
    }
    m.stop();
    m.source_end().unwrap();
    assert!(m.accounted());

    let (mut m, ids, _) = accounted_tcp_fragment_group(false);
    m.prepare_fragment_group(&ids, 5, uz1_tcp_experiment(), uz1_test_asset)
        .unwrap();
    assert_eq!(
        m.begin_fragment_group(ids[0], 4),
        Err(GroupError::ClockWentBackwards)
    );
    assert!(m.snapshot().fault);
    assert_eq!(m.snapshot().held, 2);
}

#[test]
fn fragment_group_supports_three_segments_and_enforces_packet_count_limit() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::{AccountedOutcome, GroupError},
    };
    let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mut m = accounted_tcp("example.com", 8, 8000);
    accounted_tcp_handshake(&mut m, false);
    let mut ids = Vec::new();
    for (i, (lo, hi)) in [(0, 10), (10, 25), (25, payload.len())]
        .into_iter()
        .enumerate()
    {
        let packet = packet(
            false,
            true,
            tcp(
                101 + lo as u32,
                501,
                if i == 2 { 0x18 } else { 0x10 },
                &payload[lo..hi],
            ),
        );
        let outcome = m
            .observe(
                Packet::new(packet, i as u32),
                Direction::Outbound,
                4 + i as u64,
                uz1_tcp_experiment(),
                uz1_test_asset,
            )
            .unwrap();
        ids.push(match outcome {
            AccountedOutcome::NotSelected { token }
            | AccountedOutcome::MultiPacketOrRetransmitted { token } => token,
            _ => panic!(),
        });
    }
    let info = m
        .prepare_fragment_group(&ids, 6, uz1_tcp_experiment(), uz1_test_asset)
        .unwrap();
    assert_eq!(info.originals.len(), 3);
    let t = m.begin_fragment_group(ids[0], 6).unwrap();
    assert_eq!(m.snapshot().batch, 3);
    m.finish_fragment_group(t, ResultKind::Accepted).unwrap();
    m.stop();
    m.source_end().unwrap();
    assert!(m.accounted());

    let mut m = accounted_tcp("example.com", 40, 8000);
    accounted_tcp_handshake(&mut m, false);
    let mut ids = Vec::new();
    for i in 0..33 {
        let hi = if i == 32 { payload.len() } else { i + 1 };
        let p = packet(
            false,
            true,
            tcp(
                101 + i as u32,
                501,
                if i == 32 { 0x18 } else { 0x10 },
                &payload[i..hi],
            ),
        );
        let outcome = m
            .observe(
                Packet::new(p, i as u32),
                Direction::Outbound,
                4,
                uz1_tcp_experiment(),
                uz1_test_asset,
            )
            .unwrap();
        ids.push(match outcome {
            AccountedOutcome::NotSelected { token }
            | AccountedOutcome::MultiPacketOrRetransmitted { token } => token,
            _ => panic!(),
        });
    }
    assert_eq!(
        m.prepare_fragment_group(&ids, 4, uz1_tcp_experiment(), uz1_test_asset),
        Err(GroupError::InvalidGroup)
    );
    assert_eq!(m.snapshot().held, 33);
    assert!(!m.snapshot().fault);
}

#[test]
fn fragment_group_asset_error_preserves_all_and_allows_explicit_correction() {
    use umbranet_dpi::traffic::{offline_uz1_tcp::GroupError, synthetic_uz1};
    let (mut m, ids, originals) = accounted_tcp_fragment_group(false);
    assert_eq!(
        m.prepare_fragment_group(&ids, 5, uz1_tcp_experiment(), |_| None),
        Err(GroupError::Construction(synthetic_uz1::Error::AssetMissing))
    );
    assert!(!m.snapshot().fault);
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(m.held(*id).unwrap().bytes(), originals[i]);
    }
    assert!(m
        .prepare_fragment_group(&ids, 5, uz1_tcp_experiment(), uz1_test_asset)
        .is_ok());
}

fn ts_option(value: u32, echo: u32) -> [u8; 12] {
    let mut out = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
    out[4..8].copy_from_slice(&value.to_be_bytes());
    out[8..12].copy_from_slice(&echo.to_be_bytes());
    out
}
fn accounted_tcp_ts_handshake(
    m: &mut umbranet_dpi::traffic::offline_uz1_tcp::Accounted<u32>,
    v6: bool,
) {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::AccountedOutcome,
    };
    // Учебный обмен TS, но модель не проверяет согласование и не доказывает PAWS.
    let syn = ts_option(100, 0);
    let synack = ts_option(200, 100);
    let ack = ts_option(101, 200);
    for (raw, direction, time) in [
        (
            packet(
                v6,
                true,
                Tcp {
                    options: &syn,
                    ..tcp(100, 0, 2, b"")
                },
            ),
            Direction::Outbound,
            1,
        ),
        (
            packet(
                v6,
                false,
                Tcp {
                    options: &synack,
                    ..tcp(500, 101, 0x12, b"")
                },
            ),
            Direction::Inbound,
            2,
        ),
        (
            packet(
                v6,
                true,
                Tcp {
                    options: &ack,
                    ..tcp(101, 501, 0x10, b"")
                },
            ),
            Direction::Outbound,
            3,
        ),
    ] {
        let AccountedOutcome::Observed {
            token,
            observation: adapter::Observation::Tracking,
        } = m
            .observe(
                Packet::new(raw, time as u32),
                direction,
                time,
                uz1_tcp_experiment(),
                uz1_test_asset,
            )
            .unwrap()
        else {
            panic!()
        };
        let ticket = m.begin_return(token).unwrap();
        m.finish_return(ticket, ResultKind::Accepted).unwrap();
    }
}

#[test]
fn fragment_group_identical_timestamp_http_and_tls_preserve_options_and_original_metadata() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_uz1_tcp::AccountedOutcome,
            synthetic_uz1::{FakeChoice, Part},
            synthetic_uz1_fake::Variant,
            tcp_options,
        },
        uz1_plan::Asset,
    };
    for v6 in [false, true] {
        for tls in [false, true] {
            let mut m = accounted_tcp("example.com", 5, 8000);
            accounted_tcp_ts_handshake(&mut m, v6);
            let payload = if tls {
                hello(false)
            } else {
                b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec()
            };
            let options = ts_option(102, 200);
            let mut exp = uz1_tcp_experiment();
            if tls {
                exp.section_index = 1;
                exp.fake_choice = FakeChoice::Tls(Asset::GoogleTls);
            }
            let a = packet(
                v6,
                true,
                Tcp {
                    options: &options,
                    ..tcp(101, 501, 0x10, &payload[..20])
                },
            );
            let b = packet(
                v6,
                true,
                Tcp {
                    options: &options,
                    ..tcp(121, 501, 0x18, &payload[20..])
                },
            );
            let AccountedOutcome::NotSelected { token: first } = m
                .observe(
                    Packet::new(a.clone(), 71),
                    Direction::Outbound,
                    4,
                    exp,
                    uz1_test_asset,
                )
                .unwrap()
            else {
                panic!()
            };
            let AccountedOutcome::MultiPacketOrRetransmitted { token: second } = m
                .observe(
                    Packet::new(b.clone(), 72),
                    Direction::Outbound,
                    5,
                    exp,
                    uz1_test_asset,
                )
                .unwrap()
            else {
                panic!()
            };
            let info = m
                .prepare_fragment_group(&[first, second], 5, exp, uz1_test_asset)
                .unwrap();
            assert_eq!(info.parts, 10);
            let ticket = m.begin_fragment_group(first, 5).unwrap();
            assert_eq!(
                m.active_fragment_original(ticket, first).unwrap().bytes(),
                a
            );
            assert_eq!(
                *m.active_fragment_original(ticket, first)
                    .unwrap()
                    .metadata(),
                71
            );
            assert_eq!(
                m.active_fragment_original(ticket, second).unwrap().bytes(),
                b
            );
            assert_eq!(
                *m.active_fragment_original(ticket, second)
                    .unwrap()
                    .metadata(),
                72
            );
            let candidate = m.active_fragment_candidate(ticket).unwrap();
            let mut reconstructed = Vec::new();
            let mut fake_count = 0;
            let mut segment_count = 0;
            for part in &candidate.parts {
                let bytes = match part {
                    Part::Fake(fake) => {
                        assert_eq!(fake.variant(), Variant::TimestampZero);
                        fake_count += 1;
                        let parsed = parse_ip(fake.bytes()).unwrap();
                        let opts =
                            tcp_options::parse(parsed.tcp.unwrap().options, false, true).unwrap();
                        assert_eq!(opts.timestamp, Some((0, 200))); // не доказательство PAWS
                        fake.bytes()
                    }
                    Part::Segment(segment) => {
                        segment_count += 1;
                        let parsed = parse_ip(segment.bytes()).unwrap();
                        let opts =
                            tcp_options::parse(parsed.tcp.unwrap().options, false, true).unwrap();
                        assert_eq!(opts.timestamp, Some((102, 200)));
                        reconstructed.extend_from_slice(parsed.payload);
                        segment.bytes()
                    }
                };
                let mut independently_sealed = bytes.to_vec();
                seal(&mut independently_sealed);
                assert_eq!(bytes, independently_sealed);
            }
            assert_eq!((fake_count, segment_count), (8, 2));
            assert_eq!(reconstructed, payload);
            m.finish_fragment_group(ticket, ResultKind::Accepted)
                .unwrap();
            m.stop();
            m.source_end().unwrap();
            assert!(m.accounted());
        }
    }
}

#[test]
fn fragment_group_rejects_timestamp_changes_layout_sack_and_missing_options() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::offline_uz1_tcp::{AccountedOutcome, GroupError},
    };
    for v6 in [false, true] {
        for kind in 0..6 {
            let mut m = accounted_tcp("example.com", 5, 8000);
            accounted_tcp_ts_handshake(&mut m, v6);
            let first_options = ts_option(102, 200);
            let mut second_options = ts_option(
                if kind == 0 { 103 } else { 102 },
                if kind == 1 { 201 } else { 200 },
            )
            .to_vec();
            match kind {
                2 => second_options = vec![], // неполный набор TS
                3 => {
                    // те же числа, но другое расположение NOP
                    second_options = vec![8, 10];
                    second_options.extend_from_slice(&102u32.to_be_bytes());
                    second_options.extend_from_slice(&200u32.to_be_bytes());
                    second_options.extend_from_slice(&[1, 1]);
                }
                4 => {
                    // SACK плюс TS: другой режим не моделируем
                    second_options.extend_from_slice(&[1, 1, 5, 10, 0, 0, 0, 1, 0, 0, 0, 2]);
                }
                5 => second_options = vec![1, 1, 1, 1], // padding без TS
                _ => {}
            }
            let a = b"GET / HTTP/1.1\r\nHost: ex";
            let b = b"ample.com\r\n\r\n";
            let raw1 = packet(
                v6,
                true,
                Tcp {
                    options: &first_options,
                    ..tcp(101, 501, 0x10, a)
                },
            );
            let raw2 = packet(
                v6,
                true,
                Tcp {
                    options: &second_options,
                    ..tcp(101 + a.len() as u32, 501, 0x18, b)
                },
            );
            let AccountedOutcome::NotSelected { token: x } = m
                .observe(
                    Packet::new(raw1.clone(), 1),
                    Direction::Outbound,
                    4,
                    uz1_tcp_experiment(),
                    uz1_test_asset,
                )
                .unwrap()
            else {
                panic!()
            };
            let AccountedOutcome::MultiPacketOrRetransmitted { token: y } = m
                .observe(
                    Packet::new(raw2.clone(), 2),
                    Direction::Outbound,
                    5,
                    uz1_tcp_experiment(),
                    uz1_test_asset,
                )
                .unwrap()
            else {
                panic!()
            };
            assert_eq!(
                m.prepare_fragment_group(&[x, y], 5, uz1_tcp_experiment(), uz1_test_asset),
                Err(GroupError::InvalidShape),
                "case {kind}"
            );
            assert_eq!(m.held(x).unwrap().bytes(), raw1);
            assert_eq!(m.held(y).unwrap().bytes(), raw2);
            assert!(!m.snapshot().fault);
        }
    }
}

#[test]
fn fragment_group_timestamp_is_not_proof_of_negotiation_or_paws() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::{offline_uz1_tcp::AccountedOutcome, synthetic_uz1::Part, tcp_options},
    };
    // SYN без timestamps, а позже данные с нулевым TS: модель лишь показывает
    // структуру байтов, она не утверждает, что такой обмен прошёл реальный стек.
    let mut m = accounted_tcp("example.com", 5, 8000);
    accounted_tcp_handshake(&mut m, false);
    let options = ts_option(0, 0);
    let a = b"GET / HTTP/1.1\r\nHost: ex";
    let b = b"ample.com\r\n\r\n";
    let raw1 = packet(
        false,
        true,
        Tcp {
            options: &options,
            ..tcp(101, 501, 0x10, a)
        },
    );
    let raw2 = packet(
        false,
        true,
        Tcp {
            options: &options,
            ..tcp(101 + a.len() as u32, 501, 0x18, b)
        },
    );
    let AccountedOutcome::NotSelected { token: x } = m
        .observe(
            Packet::new(raw1, 1),
            Direction::Outbound,
            4,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let AccountedOutcome::MultiPacketOrRetransmitted { token: y } = m
        .observe(
            Packet::new(raw2, 2),
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    m.prepare_fragment_group(&[x, y], 5, uz1_tcp_experiment(), uz1_test_asset)
        .unwrap();
    let t = m.begin_fragment_group(x, 5).unwrap();
    let candidate = m.active_fragment_candidate(t).unwrap();
    let Part::Fake(fake) = &candidate.parts[0] else {
        panic!()
    };
    let parsed = parse_ip(fake.bytes()).unwrap();
    assert_eq!(
        tcp_options::parse(parsed.tcp.unwrap().options, false, true)
            .unwrap()
            .timestamp,
        Some((0, 0))
    );
    // Это не доказывает ни приём, ни отклонение fake получателем.
}

#[test]
fn fragment_group_timestamp_wrap_is_not_treated_as_identical_and_zero_is_not_special() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::offline_uz1_tcp::{AccountedOutcome, GroupError},
    };
    for (first_ts, second_ts, should_match) in [
        (u32::MAX, u32::MAX, true),
        (u32::MAX, 0, false),
        (0, 0, true),
    ] {
        let mut m = accounted_tcp("example.com", 4, 8000);
        accounted_tcp_ts_handshake(&mut m, false);
        let a = b"GET / HTTP/1.1\r\nHost: ex";
        let b = b"ample.com\r\n\r\n";
        let first = ts_option(first_ts, 200);
        let second = ts_option(second_ts, 200);
        let AccountedOutcome::NotSelected { token: x } = m
            .observe(
                Packet::new(
                    packet(
                        false,
                        true,
                        Tcp {
                            options: &first,
                            ..tcp(101, 501, 0x10, a)
                        },
                    ),
                    1,
                ),
                Direction::Outbound,
                4,
                uz1_tcp_experiment(),
                uz1_test_asset,
            )
            .unwrap()
        else {
            panic!()
        };
        let AccountedOutcome::MultiPacketOrRetransmitted { token: y } = m
            .observe(
                Packet::new(
                    packet(
                        false,
                        true,
                        Tcp {
                            options: &second,
                            ..tcp(101 + a.len() as u32, 501, 0x18, b)
                        },
                    ),
                    2,
                ),
                Direction::Outbound,
                5,
                uz1_tcp_experiment(),
                uz1_test_asset,
            )
            .unwrap()
        else {
            panic!()
        };
        let result = m.prepare_fragment_group(&[x, y], 5, uz1_tcp_experiment(), uz1_test_asset);
        if should_match {
            assert!(result.is_ok());
        } else {
            assert_eq!(result, Err(GroupError::InvalidShape));
        }
    }
}

#[test]
fn fragment_group_duplicate_timestamp_option_fails_closed_and_retains_inputs() {
    use umbranet_dpi::{
        capture::original_ledger::Packet,
        traffic::{
            offline_uz1_tcp::{
                AccountedError, AccountedInputError, AccountedOutcome, Error as ModelError,
            },
            tcp_options::OptionError,
        },
    };
    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_ts_handshake(&mut m, false);
    let a = b"GET / HTTP/1.1\r\nHost: ex";
    let b = b"ample.com\r\n\r\n";
    let one = ts_option(102, 200);
    let mut duplicate = one.to_vec();
    duplicate.extend_from_slice(&one);
    let first = packet(
        false,
        true,
        Tcp {
            options: &one,
            ..tcp(101, 501, 0x10, a)
        },
    );
    let second = packet(
        false,
        true,
        Tcp {
            options: &duplicate,
            ..tcp(101 + a.len() as u32, 501, 0x18, b)
        },
    );
    let AccountedOutcome::NotSelected { token: x } = m
        .observe(
            Packet::new(first.clone(), 1),
            Direction::Outbound,
            4,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    let Err(AccountedInputError::Processing {
        token: y,
        error:
            AccountedError::Model(ModelError::Tracking(adapter::Error::TcpOptions(
                OptionError::Malformed,
            ))),
    }) = m.observe(
        Packet::new(second.clone(), 2),
        Direction::Outbound,
        5,
        uz1_tcp_experiment(),
        uz1_test_asset,
    )
    else {
        panic!()
    };
    assert!(m.snapshot().fault);
    assert_eq!(m.held(x).unwrap().bytes(), first);
    assert_eq!(m.held(y).unwrap().bytes(), second);
    m.stop();
    assert_eq!(*m.take_held_for_review(x).unwrap().metadata(), 1);
    assert_eq!(*m.take_held_for_review(y).unwrap().metadata(), 2);
    m.source_end().unwrap();
    assert!(!m.accounted());
}

#[test]
fn accounted_tcp_explicit_source_loss_blocks_prepared_and_retains_original() {
    use umbranet_dpi::{
        capture::original_ledger::{Error as LedgerError, Packet},
        traffic::offline_uz1_tcp::{AccountedError, AccountedInputError},
    };
    for v6 in [false, true] {
        let mut m = accounted_tcp("example.com", 4, 8000);
        accounted_tcp_handshake(&mut m, v6);
        let (id, raw) = accounted_tcp_prepared(&mut m, v6);
        m.note_loss();
        m.note_loss(); // повторный сигнал не отменяет fault
        assert!(m.snapshot().fault);
        assert_eq!(m.begin_batch(id, 4), Err(AccountedError::Unavailable));
        assert_eq!(m.decline(id), Err(AccountedError::Unavailable));
        assert_eq!(m.held(id).unwrap().bytes(), raw);
        assert_eq!(*m.held(id).unwrap().metadata(), 77);
        let later = packet(v6, true, tcp(150, 501, 0x10, b"later"));
        let rejected = m
            .observe(
                Packet::new(later.clone(), 88),
                Direction::Outbound,
                5,
                uz1_tcp_experiment(),
                uz1_test_asset,
            )
            .unwrap_err();
        match rejected {
            AccountedInputError::Rejected(rejected) => {
                assert_eq!(rejected.error, LedgerError::Closed);
                assert_eq!(rejected.packet.bytes(), later);
                assert_eq!(*rejected.packet.metadata(), 88);
            }
            _ => panic!("input must remain with caller"),
        }
        m.stop();
        assert_eq!(
            m.begin_return(id),
            Err(AccountedError::Ledger(LedgerError::Closed))
        );
        m.source_end().unwrap();
        let recovered = m.take_held_for_review(id).unwrap();
        assert_eq!(recovered.bytes(), raw);
        assert_eq!(*recovered.metadata(), 77);
        assert!(!m.accounted());
    }
}

#[test]
fn accounted_tcp_explicit_source_loss_does_not_cancel_active_single_batch() {
    use umbranet_dpi::{
        capture::original_ledger::{Error as LedgerError, ResultKind},
        traffic::offline_uz1_tcp::AccountedError,
    };
    for result in [ResultKind::Accepted, ResultKind::Unknown] {
        let mut m = accounted_tcp("example.com", 4, 8000);
        accounted_tcp_handshake(&mut m, false);
        let (id, raw) = accounted_tcp_prepared(&mut m, false);
        let ticket = m.begin_batch(id, 4).unwrap();
        m.note_loss();
        assert_eq!(m.active_batch(ticket).unwrap().0.bytes(), raw);
        assert_eq!(m.begin_batch(id, 4), Err(AccountedError::Unavailable));
        m.stop();
        m.finish_batch(ticket, result).unwrap();
        m.source_end().unwrap();
        assert!(m.snapshot().fault);
        assert!(!m.accounted());
        if result == ResultKind::Unknown {
            assert_eq!(m.snapshot().uncertain, 1);
            assert_eq!(
                m.take_held_for_review(id).unwrap_err(),
                LedgerError::Unresolved
            );
        } else {
            assert_eq!(m.snapshot().batch, 0);
        }
    }
}

#[test]
fn accounted_tcp_explicit_source_loss_preserves_fragment_group_and_active_result() {
    use umbranet_dpi::{
        capture::original_ledger::{Error as LedgerError, ResultKind},
        traffic::offline_uz1_tcp::GroupError,
    };
    for active in [false, true] {
        for result in [ResultKind::Accepted, ResultKind::Unknown] {
            let (mut m, ids, packets) = accounted_tcp_fragment_group(false);
            m.prepare_fragment_group(&ids, 5, uz1_tcp_experiment(), uz1_test_asset)
                .unwrap();
            let ticket = if active {
                Some(m.begin_fragment_group(ids[0], 5).unwrap())
            } else {
                None
            };
            m.note_loss();
            assert_eq!(
                m.begin_fragment_group(ids[0], 6),
                Err(GroupError::Unavailable)
            );
            if let Some(ticket) = ticket {
                for (id, raw) in ids.iter().zip(&packets) {
                    assert_eq!(
                        m.active_fragment_original(ticket, *id).unwrap().bytes(),
                        raw
                    );
                }
                m.stop();
                m.finish_fragment_group(ticket, result).unwrap();
                if result == ResultKind::Unknown {
                    assert_eq!(m.snapshot().uncertain, 2);
                    assert_eq!(
                        m.take_held_for_review(ids[0]).unwrap_err(),
                        LedgerError::Unresolved
                    );
                } else {
                    assert_eq!(m.snapshot().batch, 0);
                }
            } else {
                for (id, raw) in ids.iter().zip(&packets) {
                    assert_eq!(m.held(*id).unwrap().bytes(), raw);
                }
                m.stop();
                for (id, raw) in ids.iter().zip(&packets) {
                    assert_eq!(m.take_held_for_review(*id).unwrap().bytes(), raw);
                }
            }
            m.source_end().unwrap();
            assert!(!m.accounted());
        }
    }
}

#[test]
fn accounted_tcp_explicit_source_loss_preserves_fifo_and_active_return() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::{AccountedOutcome, ResumeError},
    };
    let mut m = accounted_tcp("example.com", 8, 8000);
    accounted_tcp_handshake(&mut m, false);
    let (id, raw) = accounted_tcp_prepared(&mut m, false);
    m.decline(id).unwrap();
    let ticket = m.begin_return(id).unwrap();
    let later = packet(false, true, tcp(150, 501, 0x10, b"later"));
    let AccountedOutcome::Deferred { token: queued, .. } = m
        .observe(
            Packet::new(later.clone(), 99),
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap()
    else {
        panic!()
    };
    m.note_loss();
    assert_eq!(m.resume_next(6), Err(ResumeError::Unavailable));
    assert_eq!(m.deferred_tokens(), vec![queued]);
    assert_eq!(m.active_return(ticket).unwrap().bytes(), raw);
    assert_eq!(m.held(queued).unwrap().bytes(), later);
    m.stop();
    m.finish_return(ticket, ResultKind::Accepted).unwrap();
    let recovered = m.take_held_for_review(queued).unwrap();
    assert_eq!(recovered.bytes(), later);
    assert_eq!(*recovered.metadata(), 99);
    m.source_end().unwrap();
    assert!(!m.accounted());
}

#[test]
fn accounted_tcp_loss_after_stop_rejects_late_input_without_claiming_drain() {
    use umbranet_dpi::{
        capture::original_ledger::{Error as LedgerError, Packet},
        traffic::offline_uz1_tcp::AccountedInputError,
    };
    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let (id, raw) = accounted_tcp_prepared(&mut m, false);
    m.stop();
    m.note_loss();
    let late = packet(false, true, tcp(150, 501, 0x10, b"late drain"));
    match m
        .observe(
            Packet::new(late.clone(), 123),
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap_err()
    {
        AccountedInputError::Rejected(e) => {
            assert_eq!(e.error, LedgerError::Closed);
            assert_eq!(e.packet.into_parts(), (late, 123));
        }
        _ => panic!("late input must remain with caller"),
    }
    assert_eq!(m.take_held_for_review(id).unwrap().into_parts(), (raw, 77));
    m.source_end().unwrap();
    assert!(!m.accounted());
}

#[test]
fn accounted_single_begin_rechecks_idle_expiry_and_retains_original() {
    use umbranet_dpi::{
        capture::original_ledger::ResultKind,
        traffic::offline_uz1_tcp::{AccountedError, Error as ModelError},
    };
    for v6 in [false, true] {
        for (now, expired) in [(4, false), (13, false), (14, true)] {
            let mut m = accounted_tcp("example.com", 4, 8000);
            accounted_tcp_handshake(&mut m, v6);
            let (id, raw) = accounted_tcp_prepared(&mut m, v6);
            let result = m.begin_batch(id, now);
            if expired {
                assert_eq!(
                    result,
                    Err(AccountedError::Model(ModelError::Connection(
                        ConnectionError::NotFound
                    )))
                );
                assert_eq!(m.held(id).unwrap().bytes(), raw);
                assert_eq!(*m.held(id).unwrap().metadata(), 77);
                assert!(!m.snapshot().fault);
                assert_eq!(m.begin_batch(id, now), Err(AccountedError::NotPrepared));
                let t = m.begin_return(id).unwrap();
                assert_eq!(m.active_return(t).unwrap().bytes(), raw);
                m.finish_return(t, ResultKind::Accepted).unwrap();
            } else {
                let t = result.unwrap();
                assert_eq!(m.active_batch(t).unwrap().0.bytes(), raw);
                m.finish_batch(t, ResultKind::Accepted).unwrap();
            }
            m.stop();
            m.source_end().unwrap();
            assert!(m.accounted()); // Только mock-учёт, не доставка.
        }
    }
}

#[test]
fn accounted_single_begin_enforces_absolute_connection_lifetime() {
    use umbranet_dpi::{
        capture::original_ledger::ResultKind,
        traffic::offline_uz1_tcp::{Accounted, AccountedError, Error as ModelError},
    };
    for (now, expired) in [(30, false), (31, true)] {
        let mut m = Accounted::new(
            uz1_tcp_session("example.com"),
            Config::new(3, 2048, 100, 30, 5).unwrap(),
            4,
            8000,
            10,
        )
        .unwrap();
        accounted_tcp_handshake(&mut m, false);
        let (id, raw) = accounted_tcp_prepared(&mut m, false);
        let result = m.begin_batch(id, now);
        if expired {
            assert_eq!(
                result,
                Err(AccountedError::Model(ModelError::Connection(
                    ConnectionError::NotFound
                )))
            );
            assert_eq!(m.held(id).unwrap().bytes(), raw);
            let t = m.begin_return(id).unwrap();
            m.finish_return(t, ResultKind::Accepted).unwrap();
        } else {
            let t = result.unwrap();
            m.finish_batch(t, ResultKind::Accepted).unwrap();
        }
        m.stop();
        m.source_end().unwrap();
        assert!(m.accounted());
    }
}

#[test]
fn accounted_single_begin_backwards_time_faults_and_keeps_original_for_review() {
    use umbranet_dpi::traffic::offline_uz1_tcp::AccountedError;
    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let (id, raw) = accounted_tcp_prepared(&mut m, false);
    assert_eq!(
        m.begin_batch(id, 3),
        Err(AccountedError::ClockWentBackwards)
    );
    assert!(m.snapshot().fault);
    assert_eq!(m.begin_batch(id, 4), Err(AccountedError::Unavailable));
    assert_eq!(m.held(id).unwrap().bytes(), raw);
    m.stop();
    assert_eq!(m.take_held_for_review(id).unwrap().into_parts(), (raw, 77));
    m.source_end().unwrap();
    assert!(!m.accounted());
}

#[test]
fn accounted_single_begin_wrong_token_and_duplicate_start_do_not_destroy_candidate() {
    use umbranet_dpi::{
        capture::original_ledger::ResultKind, traffic::offline_uz1_tcp::AccountedError,
    };
    let mut m = accounted_tcp("example.com", 4, 8000);
    let mut other = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    accounted_tcp_handshake(&mut other, false);
    let (id, raw) = accounted_tcp_prepared(&mut m, false);
    let (foreign, _) = accounted_tcp_prepared(&mut other, false);
    assert_eq!(m.begin_batch(foreign, 4), Err(AccountedError::NotPrepared));
    let ticket = m.begin_batch(id, 4).unwrap();
    assert_eq!(m.begin_batch(id, 4), Err(AccountedError::Busy));
    assert_eq!(m.active_batch(ticket).unwrap().0.bytes(), raw);
    m.finish_batch(ticket, ResultKind::Accepted).unwrap();
    m.stop();
    m.source_end().unwrap();
    assert!(m.accounted());
}

#[test]
fn accounted_single_begin_advances_clock_for_later_input() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::offline_uz1_tcp::{AccountedError, AccountedInputError},
    };
    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let (id, raw) = accounted_tcp_prepared(&mut m, false);
    let ticket = m.begin_batch(id, 6).unwrap();
    let next = packet(false, true, tcp(150, 501, 0x10, b"next"));
    let result = m
        .observe(
            Packet::new(next.clone(), 88),
            Direction::Outbound,
            5,
            uz1_tcp_experiment(),
            uz1_test_asset,
        )
        .unwrap_err();
    let AccountedInputError::Processing {
        token: later,
        error,
    } = result
    else {
        panic!()
    };
    assert_eq!(error, AccountedError::ClockWentBackwards);
    assert_eq!(m.held(later).unwrap().bytes(), next);
    assert_eq!(m.active_batch(ticket).unwrap().0.bytes(), raw);
    m.finish_batch(ticket, ResultKind::Accepted).unwrap();
    m.stop();
    assert_eq!(
        m.take_held_for_review(later).unwrap().into_parts(),
        (next, 88)
    );
    m.source_end().unwrap();
    assert!(!m.accounted());
}

#[test]
fn accounted_single_tls_is_rechecked_with_ipv4_and_ipv6() {
    use umbranet_dpi::{
        capture::original_ledger::{Packet, ResultKind},
        traffic::{
            offline_uz1_tcp::{AccountedError, AccountedOutcome, Error as ModelError},
            synthetic_uz1::FakeChoice,
        },
        uz1_plan::Asset,
    };
    for v6 in [false, true] {
        for (now, expired) in [(13, false), (14, true)] {
            let mut m = accounted_tcp("example.com", 4, 8000);
            accounted_tcp_handshake(&mut m, v6);
            let mut exp = uz1_tcp_experiment();
            exp.section_index = 1;
            exp.fake_choice = FakeChoice::Tls(Asset::GoogleTls);
            let raw = packet(v6, true, tcp(101, 501, 0x18, &hello(false)));
            let AccountedOutcome::Prepared {
                token,
                evidence,
                matched_domain,
                ..
            } = m
                .observe(
                    Packet::new(raw.clone(), 42),
                    Direction::Outbound,
                    4,
                    exp,
                    uz1_test_asset,
                )
                .unwrap()
            else {
                panic!()
            };
            assert!(matches!(evidence, Evidence::TlsServerName(_)));
            assert_eq!(matched_domain, "example.com");
            let result = m.begin_batch(token, now);
            if expired {
                assert_eq!(
                    result,
                    Err(AccountedError::Model(ModelError::Connection(
                        ConnectionError::NotFound
                    )))
                );
                assert_eq!(m.held(token).unwrap().bytes(), raw);
                assert_eq!(*m.held(token).unwrap().metadata(), 42);
                let t = m.begin_return(token).unwrap();
                m.finish_return(t, ResultKind::Accepted).unwrap();
            } else {
                let t = result.unwrap();
                assert_eq!(m.active_batch(t).unwrap().0.bytes(), raw);
                m.finish_batch(t, ResultKind::Accepted).unwrap();
            }
            m.stop();
            m.source_end().unwrap();
            assert!(m.accounted());
        }
    }
}

#[test]
fn tcp_mock_single_checks_each_part_in_chosen_order_without_metadata_assumptions() {
    use umbranet_dpi::traffic::{
        offline_uz1_accounting::MockStepResult, offline_uz1_tcp::TcpMockPartKind,
    };
    for v6 in [false, true] {
        for reverse in [false, true] {
            let mut m = accounted_tcp("example.com", 4, 8000);
            accounted_tcp_handshake(&mut m, v6);
            let (id, raw) = accounted_tcp_prepared(&mut m, v6);
            assert_eq!(m.held(id).unwrap().bytes(), raw);
            assert_eq!(*m.held(id).unwrap().metadata(), 77);
            let mut plan: Vec<_> = (0..10).collect();
            if reverse {
                plan.reverse();
            }
            let mut seen = Vec::new();
            let report = m
                .run_mock_single(id, 4, &plan, |view| {
                    assert!(!view.bytes.is_empty());
                    assert_eq!(
                        view.kind,
                        if view.index < 8 {
                            TcpMockPartKind::Fake
                        } else {
                            TcpMockPartKind::Segment
                        }
                    );
                    seen.push(view.index);
                    MockStepResult::Applied
                })
                .unwrap();
            assert_eq!(seen, plan);
            assert_eq!(
                (report.attempted, report.applied, report.failure),
                (10, 10, None)
            );
            assert_eq!(
                (
                    m.snapshot().held,
                    m.snapshot().batch,
                    m.snapshot().uncertain
                ),
                (0, 0, 0)
            );
            m.stop();
            m.source_end().unwrap();
            assert!(m.accounted());
        }
    }
}

#[test]
fn tcp_mock_single_rejects_invalid_plans_before_any_callback_or_reservation() {
    use umbranet_dpi::traffic::{
        offline_uz1_accounting::MockStepResult, offline_uz1_tcp::TcpMockError,
    };
    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let (id, raw) = accounted_tcp_prepared(&mut m, false);
    let valid: Vec<_> = (0..10).collect();
    let mut duplicate = valid.clone();
    duplicate[9] = 0;
    let mut out_of_range = valid.clone();
    out_of_range[9] = 10;
    let mut calls = 0;
    for bad in [vec![], valid[..9].to_vec(), duplicate, out_of_range] {
        assert_eq!(
            m.run_mock_single(id, 4, &bad, |_| {
                calls += 1;
                MockStepResult::Applied
            }),
            Err(TcpMockError::InvalidPlan)
        );
        assert_eq!((m.snapshot().held, m.snapshot().batch), (1, 0));
        assert!(!m.snapshot().fault);
        assert_eq!(m.held(id).unwrap().bytes(), raw);
    }
    assert_eq!(calls, 0);
    assert_eq!(
        m.run_mock_single(id, 4, &valid, |_| {
            calls += 1;
            MockStepResult::Applied
        })
        .unwrap()
        .applied,
        10
    );
    assert_eq!(calls, 10);
    m.stop();
    m.source_end().unwrap();
    assert!(m.accounted());
}

#[test]
fn tcp_mock_group_validates_plan_and_reassembles_split_parts_in_explicit_order() {
    use umbranet_dpi::traffic::{
        offline_uz1_accounting::MockStepResult,
        offline_uz1_tcp::{TcpMockError, TcpMockPartKind},
    };
    for v6 in [false, true] {
        let (mut m, ids, raws) = accounted_tcp_fragment_group(v6);
        let info = m
            .prepare_fragment_group(&ids, 5, uz1_tcp_experiment(), uz1_test_asset)
            .unwrap();
        let plan: Vec<_> = (0..info.parts).rev().collect();
        let mut calls = 0;
        assert_eq!(
            m.run_mock_fragment_group(ids[0], 5, &plan[1..], |_| {
                calls += 1;
                MockStepResult::Applied
            }),
            Err(TcpMockError::InvalidPlan)
        );
        assert_eq!(calls, 0);
        for (id, raw) in ids.iter().zip(&raws) {
            assert_eq!(m.held(*id).unwrap().bytes(), raw);
        }
        let mut segments = Vec::new();
        let report = m
            .run_mock_fragment_group(ids[0], 5, &plan, |view| {
                calls += 1;
                if view.kind == TcpMockPartKind::Segment {
                    let p = parse_ip(view.bytes).unwrap();
                    segments.push((view.index, p.payload.to_vec()));
                }
                MockStepResult::Applied
            })
            .unwrap();
        assert_eq!((calls, report.applied, report.failure), (10, 10, None));
        segments.sort_by_key(|(index, _)| *index);
        let payload: Vec<u8> = segments.into_iter().flat_map(|(_, bytes)| bytes).collect();
        assert_eq!(payload, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        m.stop();
        m.source_end().unwrap();
        assert!(m.accounted());
    }
}

#[test]
fn tcp_mock_group_every_failure_position_keeps_all_originals_uncertain() {
    use umbranet_dpi::{
        capture::original_ledger::Error as LedgerError,
        traffic::{
            offline_uz1_accounting::{MockFailure, MockStepResult},
            offline_uz1_tcp::{GroupError, TcpMockError},
        },
    };
    for position in 0..10 {
        for (result, expected) in [
            (MockStepResult::Error, MockFailure::Error),
            (MockStepResult::Partial, MockFailure::Partial),
            (MockStepResult::Unknown, MockFailure::Unknown),
        ] {
            let (mut m, ids, _) = accounted_tcp_fragment_group(false);
            let info = m
                .prepare_fragment_group(&ids, 5, uz1_tcp_experiment(), uz1_test_asset)
                .unwrap();
            let plan: Vec<_> = (0..info.parts).collect();
            let mut calls = 0;
            let report = m
                .run_mock_fragment_group(ids[0], 5, &plan, |_| {
                    let index = calls;
                    calls += 1;
                    if index == position {
                        result
                    } else {
                        MockStepResult::Applied
                    }
                })
                .unwrap();
            assert_eq!(
                (calls, report.attempted, report.applied),
                (position + 1, position + 1, position)
            );
            assert_eq!(report.failure, Some((position, expected)));
            assert_eq!(m.snapshot().uncertain, ids.len());
            assert!(m.snapshot().fault);
            assert_eq!(
                m.run_mock_fragment_group(ids[0], 5, &plan, |_| MockStepResult::Applied),
                Err(TcpMockError::Group(GroupError::Unavailable))
            );
            m.stop();
            for id in ids {
                assert_eq!(
                    m.take_held_for_review(id).unwrap_err(),
                    LedgerError::Unresolved
                );
            }
            m.source_end().unwrap();
            assert!(!m.accounted());
        }
    }
}

#[test]
fn tcp_mock_single_failure_and_unwind_never_retry() {
    use umbranet_dpi::{
        capture::original_ledger::Error as LedgerError,
        traffic::{
            offline_uz1_accounting::{MockFailure, MockStepResult},
            offline_uz1_tcp::{AccountedError, TcpMockError},
        },
    };
    for panic_on_step in [false, true] {
        let mut m = accounted_tcp("example.com", 4, 8000);
        accounted_tcp_handshake(&mut m, false);
        let (id, _) = accounted_tcp_prepared(&mut m, false);
        let plan: Vec<_> = (0..10).collect();
        let mut calls = 0;
        let report = m
            .run_mock_single(id, 4, &plan, |_| {
                calls += 1;
                if calls == 3 {
                    if panic_on_step {
                        panic!("mock only")
                    } else {
                        return MockStepResult::Partial;
                    }
                }
                MockStepResult::Applied
            })
            .unwrap();
        assert_eq!(
            report.failure,
            Some((
                2,
                if panic_on_step {
                    MockFailure::Panic
                } else {
                    MockFailure::Partial
                }
            ))
        );
        assert_eq!(
            (report.attempted, report.applied, m.snapshot().uncertain),
            (3, 2, 1)
        );
        assert_eq!(
            m.run_mock_single(id, 4, &plan, |_| MockStepResult::Applied),
            Err(TcpMockError::Single(AccountedError::Unavailable))
        );
        m.stop();
        assert_eq!(
            m.take_held_for_review(id).unwrap_err(),
            LedgerError::Unresolved
        );
        m.source_end().unwrap();
        assert!(!m.accounted());
    }
}

#[test]
fn tcp_mock_stop_before_and_during_started_work_preserves_contract() {
    use umbranet_dpi::{
        capture::original_ledger::ResultKind,
        traffic::{
            offline_uz1_accounting::{MockFailure, MockStepResult},
            offline_uz1_tcp::{AccountedError, TcpMockError},
        },
    };
    let plan: Vec<_> = (0..10).collect();
    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let (id, raw) = accounted_tcp_prepared(&mut m, false);
    assert!(!m.mock_stop_handle().request_stop());
    let mut calls = 0;
    assert_eq!(
        m.run_mock_single(id, 4, &plan, |_| {
            calls += 1;
            MockStepResult::Applied
        }),
        Err(TcpMockError::Single(AccountedError::Unavailable))
    );
    assert_eq!(calls, 0);
    assert_eq!(m.held(id).unwrap().bytes(), raw);
    let t = m.begin_return(id).unwrap();
    m.finish_return(t, ResultKind::Accepted).unwrap();
    m.source_end().unwrap();
    assert!(m.accounted());
    for fail in [false, true] {
        let (mut m, ids, _) = accounted_tcp_fragment_group(false);
        m.prepare_fragment_group(&ids, 5, uz1_tcp_experiment(), uz1_test_asset)
            .unwrap();
        let flag = m.mock_stop_handle();
        let mut calls = 0;
        let report = m
            .run_mock_fragment_group(ids[0], 5, &plan, |_| {
                calls += 1;
                if calls == 1 {
                    assert!(flag.request_stop());
                }
                if fail && calls == 3 {
                    MockStepResult::Unknown
                } else {
                    MockStepResult::Applied
                }
            })
            .unwrap();
        assert!(report.stop_observed && m.snapshot().stop_requested);
        if fail {
            assert_eq!(report.failure, Some((2, MockFailure::Unknown)));
            assert_eq!(m.snapshot().uncertain, 2);
        } else {
            assert_eq!(calls, 10);
            assert_eq!(report.failure, None);
        }
        m.source_end().unwrap();
        assert_eq!(m.accounted(), !fail);
    }
}

#[test]
fn tcp_mock_expired_or_backwards_time_fails_before_first_callback() {
    use umbranet_dpi::traffic::{
        offline_uz1_accounting::MockStepResult,
        offline_uz1_tcp::{AccountedError, Error as ModelError, GroupError, TcpMockError},
    };
    let plan: Vec<_> = (0..10).collect();
    let mut m = accounted_tcp("example.com", 4, 8000);
    accounted_tcp_handshake(&mut m, false);
    let (id, raw) = accounted_tcp_prepared(&mut m, false);
    let mut calls = 0;
    assert_eq!(
        m.run_mock_single(id, 14, &plan, |_| {
            calls += 1;
            MockStepResult::Applied
        }),
        Err(TcpMockError::Single(AccountedError::Model(
            ModelError::Connection(ConnectionError::NotFound)
        )))
    );
    assert_eq!(calls, 0);
    assert_eq!(m.held(id).unwrap().bytes(), raw);
    let (mut m, ids, raws) = accounted_tcp_fragment_group(false);
    m.prepare_fragment_group(&ids, 5, uz1_tcp_experiment(), uz1_test_asset)
        .unwrap();
    assert_eq!(
        m.run_mock_fragment_group(ids[0], 4, &plan, |_| {
            calls += 1;
            MockStepResult::Applied
        }),
        Err(TcpMockError::Group(GroupError::ClockWentBackwards))
    );
    assert_eq!(calls, 0);
    assert!(m.snapshot().fault);
    for (id, raw) in ids.iter().zip(raws) {
        assert_eq!(m.held(*id).unwrap().bytes(), raw);
    }
    m.stop();
    for id in ids {
        m.take_held_for_review(id).unwrap();
    }
    m.source_end().unwrap();
    assert!(!m.accounted());
}

#[test]
fn tcp_mock_group_callback_panic_with_stop_keeps_every_original_uncertain() {
    use umbranet_dpi::{
        capture::original_ledger::Error as LedgerError,
        traffic::offline_uz1_accounting::{MockFailure, MockStepResult},
    };
    let (mut m, ids, _) = accounted_tcp_fragment_group(false);
    let info = m
        .prepare_fragment_group(&ids, 5, uz1_tcp_experiment(), uz1_test_asset)
        .unwrap();
    let plan: Vec<_> = (0..info.parts).collect();
    let flag = m.mock_stop_handle();
    let mut calls = 0;
    let report = m
        .run_mock_fragment_group(ids[0], 5, &plan, |_| {
            calls += 1;
            if calls == 2 {
                assert!(flag.request_stop());
                panic!("mock unwind")
            }
            MockStepResult::Applied
        })
        .unwrap();
    assert_eq!(report.failure, Some((1, MockFailure::Panic)));
    assert_eq!(
        (report.attempted, report.applied, m.snapshot().uncertain),
        (2, 1, 2)
    );
    assert!(report.stop_observed && m.snapshot().stop_requested && m.snapshot().fault);
    for id in ids {
        assert_eq!(
            m.take_held_for_review(id).unwrap_err(),
            LedgerError::Unresolved
        );
    }
    m.source_end().unwrap();
    assert!(!m.accounted());
}

#[test]
fn tcp_mock_single_stop_vs_reservation_has_one_winner() {
    use std::sync::{Arc, Barrier};
    use umbranet_dpi::{
        capture::original_ledger::ResultKind,
        traffic::{
            offline_uz1_accounting::MockStepResult,
            offline_uz1_tcp::{AccountedError, TcpMockError},
        },
    };
    // Конкурируют запрос stop и запуск пошагового mock. Оба допустимых исхода
    // проверяют сохранность учёта; точный момент запроса не фиксируется.
    for _ in 0..30 {
        let mut m = accounted_tcp("example.com", 4, 8000);
        accounted_tcp_handshake(&mut m, false);
        let (id, raw) = accounted_tcp_prepared(&mut m, false);
        let flag = m.mock_stop_handle();
        let start = Arc::new(Barrier::new(2));
        let s = start.clone();
        let worker = std::thread::spawn(move || {
            s.wait();
            let plan: Vec<_> = (0..10).collect();
            let result = m.run_mock_single(id, 4, &plan, |_| MockStepResult::Applied);
            (m, result)
        });
        start.wait();
        flag.request_stop();
        let (mut m, result) = worker.join().unwrap();
        match result {
            Ok(report) => {
                assert_eq!(report.applied, 10);
                assert_eq!(report.failure, None);
            }
            Err(TcpMockError::Single(AccountedError::Unavailable)) => {
                assert_eq!(m.held(id).unwrap().bytes(), raw);
                let t = m.begin_return(id).unwrap();
                m.finish_return(t, ResultKind::Accepted).unwrap();
            }
            other => panic!("unexpected: {other:?}"),
        }
        m.source_end().unwrap();
        assert!(m.accounted());
    }
}
