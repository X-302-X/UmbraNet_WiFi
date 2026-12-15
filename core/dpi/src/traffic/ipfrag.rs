//! IP-фрагментация UDP-датаграммы (zapret2, `ipfrag` / `ipfrag_pos_udp`).
//! Датаграмма делится на два IP-фрагмента по границе pos от начала
//! UDP-заголовка; DPI без сборки фрагментов не видит полезную нагрузку.
//! UDP checksum не меняется: назначение собирает датаграмму до проверки.
//! Фрагменты не должны иметь fooling (ttl/badsum): они обязаны дойти
//! до DPI как есть. Средние узлы могут отбрасывать фрагменты —
//! это тот же компромисс, что у zapret2.
use sha2::{Digest, Sha256};

use super::packet::{parse_ip, Protocol};

/// MF-флаг в 16 битах flags/fragment-offset (IPv4 и IPv6 fragment header).
const MF: u16 = 0x2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    InvalidPosition,
}

fn finish_sum(mut sum: u64) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn sum_words(bytes: &[u8]) -> u64 {
    let mut chunks = bytes.chunks_exact(2);
    let mut sum: u64 = chunks
        .by_ref()
        .map(|c| u16::from_be_bytes([c[0], c[1]]) as u64)
        .sum();
    if let [b] = chunks.remainder() {
        sum += (*b as u64) << 8;
    }
    sum
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    finish_sum(sum_words(header))
}

/// Делит IPv4/IPv6 UDP-пакет на два IP-фрагмента.
/// `pos` — смещение разреза от начала UDP-заголовка; кратно 8 и не меньше 8.
/// `disorder` — фрагменты отправляются в обратном порядке (как ipfrag_disorder).
pub fn fragment_udp(raw: &[u8], pos: usize, disorder: bool) -> Result<[Vec<u8>; 2], Error> {
    let packet = parse_ip(raw).map_err(|_| Error::Unsupported)?;
    if packet.protocol != Protocol::Udp {
        return Err(Error::Unsupported);
    }
    if pos < 8 || pos % 8 != 0 {
        return Err(Error::InvalidPosition);
    }
    let ipv6 = raw[0] >> 4 == 6;
    let (header_len, l4_end) = if ipv6 {
        // Только базовый заголовок: extension headers не поддерживаются.
        if raw[6] != 17 {
            return Err(Error::Unsupported);
        }
        let payload_len = u16::from_be_bytes([raw[4], raw[5]]) as usize;
        (40usize, 40usize + payload_len)
    } else {
        let ihl = ((raw[0] & 0x0f) as usize) * 4;
        let total = u16::from_be_bytes([raw[2], raw[3]]) as usize;
        (ihl, total.min(raw.len()))
    };
    if l4_end > raw.len() {
        return Err(Error::Unsupported);
    }
    let l4 = &raw[header_len..l4_end];
    if pos >= l4.len() {
        return Err(Error::InvalidPosition);
    }
    let offset_field = ((pos / 8) as u16) << 3;
    let (frag1, frag2) = if ipv6 {
        let id: [u8; 4] = Sha256::digest(raw)[..4].try_into().unwrap();
        let frag_hdr = |m: bool| {
            let mut hdr = Vec::with_capacity(8);
            hdr.push(17u8); // next: UDP
            hdr.push(0); // reserved
            let field = offset_field | u16::from(m);
            hdr.extend_from_slice(&field.to_be_bytes());
            hdr.extend_from_slice(&id);
            hdr
        };
        let make = |data: &[u8], first: bool| {
            let mut base = raw[..40].to_vec();
            base[4..6].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
            base[6] = 44; // Fragment header
            let mut out = Vec::with_capacity(40 + 8 + data.len());
            out.extend_from_slice(&base);
            out.extend_from_slice(&frag_hdr(first));
            out.extend_from_slice(data);
            out
        };
        (make(&l4[..pos], true), make(&l4[pos..], false))
    } else {
        let make = |data: &[u8], offset: u16, more: bool| {
            let mut out = Vec::with_capacity(header_len + data.len());
            out.extend_from_slice(&raw[..header_len]);
            out[2..4].copy_from_slice(&((header_len + data.len()) as u16).to_be_bytes());
            let flags_offset = offset | if more { MF } else { 0 };
            out[6..8].copy_from_slice(&flags_offset.to_be_bytes());
            out[10..12].fill(0);
            let sum = ipv4_checksum(&out[..header_len]);
            out[10..12].copy_from_slice(&sum.to_be_bytes());
            out.extend_from_slice(data);
            out
        };
        (make(&l4[..pos], 0, true), make(&l4[pos..], offset_field, false))
    };
    Ok(if disorder {
        [frag2, frag1]
    } else {
        [frag1, frag2]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_udp_packet(payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 28 + payload.len()];
        let len = p.len() as u16;
        p[0] = 0x45;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p[4..6].copy_from_slice(&0x1234u16.to_be_bytes()); // identification
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&[192, 0, 2, 1]);
        p[16..20].copy_from_slice(&[203, 0, 113, 53]);
        p[20..22].copy_from_slice(&50000u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        let header = &mut p[..20];
        header[10..12].fill(0);
        let sum = ipv4_checksum(header);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
        p
    }

    fn ipv6_udp_packet(payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 40 + 8 + payload.len()];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p[6] = 17;
        p[7] = 64;
        p[8..24].copy_from_slice(&std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        p[24..40].copy_from_slice(&std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets());
        p[40..42].copy_from_slice(&50000u16.to_be_bytes());
        p[42..44].copy_from_slice(&443u16.to_be_bytes());
        p[44..46].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p[48..].copy_from_slice(payload);
        p
    }

    const PAYLOAD: &[u8] = &[0x5a; 64];

    #[test]
    fn ipv4_fragments_reassemble_to_original() {
        let raw = ipv4_udp_packet(PAYLOAD);
        let [f1, f2] = fragment_udp(&raw, 8, false).unwrap();
        // Первый фрагмент: MF=1, offset=0, длина 20+8.
        assert_eq!(f1.len(), 28);
        assert_eq!(u16::from_be_bytes([f1[6], f1[7]]) & MF, MF);
        assert_eq!(u16::from_be_bytes([f1[6], f1[7]]) & 0x1fff, 0);
        assert_eq!(u16::from_be_bytes([f1[2], f1[3]]) as usize, 28);
        // Второй фрагмент: MF=0, offset=1 (8 байт / 8).
        assert_eq!(f2.len(), 20 + PAYLOAD.len() + 8 - 8);
        assert_eq!(u16::from_be_bytes([f2[6], f2[7]]) & MF, 0);
        assert_eq!(u16::from_be_bytes([f2[6], f2[7]]) >> 3, 1);
        // Один identification.
        assert_eq!(&f1[4..6], &f2[4..6]);
        // Заголовки с валидными суммами.
        let folded = |bytes: &[u8]| {
            let mut s = sum_words(bytes);
            while s >> 16 != 0 {
                s = (s & 0xffff) + (s >> 16);
            }
            s
        };
        for f in [&f1, &f2] {
            assert_eq!(folded(&f[..20]), 0xffff);
        }
        // Сборка: payload первого + payload второго == исходный UDP.
        let l4_len = 8 + PAYLOAD.len();
        let l4: Vec<u8> = f1[20..20 + 8]
            .iter()
            .chain(f2[20..20 + l4_len - 8].iter())
            .copied()
            .collect();
        assert_eq!(&l4[..8], &raw[20..28]);
        assert_eq!(&l4[8..], PAYLOAD);
    }

    #[test]
    fn disorder_swaps_fragment_order() {
        let raw = ipv4_udp_packet(PAYLOAD);
        let ordered = fragment_udp(&raw, 8, false).unwrap();
        let random = fragment_udp(&raw, 8, true).unwrap();
        assert_eq!(ordered[0], random[1]);
        assert_eq!(ordered[1], random[0]);
    }

    #[test]
    fn ipv6_fragments_carry_fragment_header() {
        let raw = ipv6_udp_packet(PAYLOAD);
        let [f1, f2] = fragment_udp(&raw, 8, false).unwrap();
        assert_eq!(f1.len(), 40 + 8 + 8);
        assert_eq!(f2.len(), 40 + 8 + PAYLOAD.len());
        for (f, mf) in [(&f1, true), (&f2, false)] {
            assert_eq!(f[6], 44, "next header — Fragment");
            assert_eq!(f[40], 17, "next у фрагмента — UDP");
            let field = u16::from_be_bytes([f[42], f[43]]);
            assert_eq!(field & 1, u16::from(mf));
            assert_eq!(u16::from_be_bytes([f[4], f[5]]) as usize + 40, f.len());
        }
        // identification одинаков, offset второго = 1 блок.
        assert_eq!(&f1[44..48], &f2[44..48]);
        assert_eq!(u16::from_be_bytes([f2[42], f2[43]]) >> 3, 1);
        // Сборка == исходная UDP-датаграмма.
        let mut l4 = f1[48..].to_vec();
        l4.extend_from_slice(&f2[48..]);
        assert_eq!(l4, raw[40..]);
    }

    #[test]
    fn invalid_position_and_non_udp_are_rejected() {
        let raw = ipv4_udp_packet(PAYLOAD);
        assert!(matches!(fragment_udp(&raw, 4, false), Err(Error::InvalidPosition)));
        assert!(matches!(fragment_udp(&raw, 9, false), Err(Error::InvalidPosition)));
        assert!(matches!(fragment_udp(&raw, 8 + PAYLOAD.len() + 8, false), Err(Error::InvalidPosition)));
        let mut tcp = raw.clone();
        tcp[9] = 6;
        assert!(matches!(fragment_udp(&tcp, 8, false), Err(Error::Unsupported)));
    }
}
