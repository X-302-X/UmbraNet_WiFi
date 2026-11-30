//! Офлайн-снятие защиты с одного клиентского QUIC Initial v1/v2 (RFC 9001/9369).
//! Не устанавливает подлинность отправителя: Initial keys общедоступны.
//! Не открывает сеть, не связывает пакеты с соединением и не разрешает DPI.
use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
use aes::Aes128;
use aes_gcm::{
    aead::{AeadInPlace, KeyInit as AeadKeyInit},
    Aes128Gcm, Nonce,
};
use hkdf::Hkdf;
use sha2::Sha256;

const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];
const MAX_DATAGRAM: usize = 65535;
const MAX_PN: u64 = (1u64 << 62) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    V1,
    V2,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Truncated,
    TooLarge,
    Unsupported,
    InvalidLength,
    InvalidHeader,
    InvalidPacketNumber,
    Authentication,
}

/// Данные живут в памяти вызывающего кода; не записывать в журналы.
/// Не являются подтверждённой принадлежностью выбранному процессу или домену.
pub struct Initial {
    pub version: Version,
    pub packet_number: u64,
    pub connection_id: Vec<u8>,
    pub source_connection_id: Vec<u8>,
    pub consumed: usize,
    pub plaintext: Vec<u8>,
}

fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8], Error> {
    if input.len() < n {
        return Err(Error::Truncated);
    }
    let (head, tail) = input.split_at(n);
    *input = tail;
    Ok(head)
}
fn varint(input: &mut &[u8]) -> Result<u64, Error> {
    let first = *input.first().ok_or(Error::Truncated)?;
    let n = 1usize << (first >> 6);
    let bytes = take(input, n)?;
    let mut result = u64::from(first & 0x3f);
    for &b in &bytes[1..] {
        result = (result << 8) | u64::from(b);
    }
    Ok(result)
}
fn expand(prk: &[u8], label: &str, out: &mut [u8]) -> Result<(), Error> {
    let full = format!("tls13 {label}");
    if full.len() > 255 || out.len() > u16::MAX as usize {
        return Err(Error::InvalidLength);
    }
    let mut info = Vec::with_capacity(4 + full.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    Hkdf::<Sha256>::from_prk(prk)
        .map_err(|_| Error::InvalidLength)?
        .expand(&info, out)
        .map_err(|_| Error::InvalidLength)
}
fn keys(version: Version, dcid: &[u8]) -> Result<([u8; 16], [u8; 12], [u8; 16]), Error> {
    let (salt, key_label, iv_label, hp_label) = match version {
        Version::V1 => (&SALT_V1, "quic key", "quic iv", "quic hp"),
        Version::V2 => (&SALT_V2, "quicv2 key", "quicv2 iv", "quicv2 hp"),
    };
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), dcid);
    let mut client = [0u8; 32];
    expand(&prk, "client in", &mut client)?;
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    expand(&client, key_label, &mut key)?;
    expand(&client, iv_label, &mut iv)?;
    expand(&client, hp_label, &mut hp)?;
    Ok((key, iv, hp))
}
fn packet_number(truncated: u64, size: usize, expected: u64) -> Result<u64, Error> {
    if expected > MAX_PN {
        return Err(Error::InvalidPacketNumber);
    }
    let window = 1u64 << (size * 8);
    let half = window / 2;
    let mut candidate = (expected & !(window - 1)) | truncated;
    if candidate + half <= expected && candidate <= MAX_PN.saturating_sub(window) {
        candidate += window;
    } else if candidate > expected.saturating_add(half) && candidate >= window {
        candidate -= window;
    }
    if candidate > MAX_PN {
        Err(Error::InvalidPacketNumber)
    } else {
        Ok(candidate)
    }
}

/// Расшифровывает первый находящийся в начале datagram клиентский Initial.
/// expected_pn должен быть next expected для именно этого соединения и уровня
/// шифрования; для первого известного Initial равен 0. При потерянной истории,
/// Retry или неизвестном connection ID нельзя смешивать вывод с другим потоком.
/// `consumed` позволяет вызывающему отдельно проверить coalesced packets.
/// Успешный GCM проверяет целостность, но не личность, цель или доставку.
pub fn open_client_initial(datagram: &[u8], expected_pn: u64) -> Result<Initial, Error> {
    if datagram.len() > MAX_DATAGRAM {
        return Err(Error::TooLarge);
    }
    let mut input = datagram;
    let first = take(&mut input, 1)?[0];
    if first & 0xc0 != 0xc0 {
        return Err(Error::Unsupported);
    }
    let v = take(&mut input, 4)?;
    let version = match u32::from_be_bytes([v[0], v[1], v[2], v[3]]) {
        1 if (first >> 4) & 3 == 0 => Version::V1,
        0x6b3343cf if (first >> 4) & 3 == 1 => Version::V2,
        _ => return Err(Error::Unsupported),
    };
    let dcid_len = take(&mut input, 1)?[0] as usize;
    if dcid_len > 20 {
        return Err(Error::InvalidHeader);
    }
    let dcid = take(&mut input, dcid_len)?;
    let scid_len = take(&mut input, 1)?[0] as usize;
    if scid_len > 20 {
        return Err(Error::InvalidHeader);
    }
    let scid = take(&mut input, scid_len)?;
    let token_len = usize::try_from(varint(&mut input)?).map_err(|_| Error::InvalidLength)?;
    take(&mut input, token_len)?;
    let protected_len = usize::try_from(varint(&mut input)?).map_err(|_| Error::InvalidLength)?;
    let pn_offset = datagram.len() - input.len();
    let end = pn_offset
        .checked_add(protected_len)
        .ok_or(Error::InvalidLength)?;
    if end > datagram.len() {
        return Err(Error::Truncated);
    }
    let sample_start = pn_offset.checked_add(4).ok_or(Error::InvalidLength)?;
    if sample_start.checked_add(16).is_none_or(|n| n > end) {
        return Err(Error::InvalidLength);
    }
    let (key, iv, hp) = keys(version, dcid)?;
    let hp_cipher =
        <Aes128 as BlockKeyInit>::new_from_slice(&hp).map_err(|_| Error::InvalidLength)?;
    let mut block =
        aes::cipher::Block::<Aes128>::clone_from_slice(&datagram[sample_start..sample_start + 16]);
    hp_cipher.encrypt_block(&mut block);
    let unmasked_first = first ^ (block[0] & 0x0f);
    if unmasked_first & 0x0c != 0 {
        return Err(Error::InvalidHeader);
    }
    let pn_len = (unmasked_first as usize & 3) + 1;
    if protected_len < pn_len + 16 {
        return Err(Error::InvalidLength);
    }
    let mut header = datagram[..pn_offset + pn_len].to_vec();
    header[0] = unmasked_first;
    let mut truncated = 0u64;
    for i in 0..pn_len {
        header[pn_offset + i] ^= block[i + 1];
        truncated = (truncated << 8) | u64::from(header[pn_offset + i]);
    }
    let pn = packet_number(truncated, pn_len, expected_pn)?;
    let mut nonce = iv;
    for (dst, value) in nonce[4..].iter_mut().zip(pn.to_be_bytes()) {
        *dst ^= value;
    }
    let cipher =
        <Aes128Gcm as AeadKeyInit>::new_from_slice(&key).map_err(|_| Error::InvalidLength)?;
    let mut plaintext = datagram[pn_offset + pn_len..end].to_vec();
    cipher
        .decrypt_in_place(Nonce::from_slice(&nonce), &header, &mut plaintext)
        .map_err(|_| Error::Authentication)?;
    Ok(Initial {
        version,
        packet_number: pn,
        connection_id: dcid.to_vec(),
        source_connection_id: scid.to_vec(),
        consumed: end,
        plaintext,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc_9001_and_9369_client_keys() {
        let cid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let (key, iv, hp) = keys(Version::V1, &cid).unwrap();
        assert_eq!(
            key,
            [
                0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1,
                0xa2, 0x2d
            ]
        );
        assert_eq!(
            iv,
            [0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c]
        );
        assert_eq!(
            hp,
            [
                0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad,
                0xed, 0xd2
            ]
        );
        let (key, iv, hp) = keys(Version::V2, &cid).unwrap();
        assert_eq!(
            key,
            [
                0x8b, 0x1a, 0x0b, 0xc1, 0x21, 0x28, 0x42, 0x90, 0xa2, 0x9e, 0x09, 0x71, 0xb5, 0xcd,
                0x04, 0x5d
            ]
        );
        assert_eq!(
            iv,
            [0x91, 0xf7, 0x3e, 0x23, 0x51, 0xd8, 0xfa, 0x91, 0x66, 0x0e, 0x90, 0x9f]
        );
        assert_eq!(
            hp,
            [
                0x45, 0xb9, 0x5e, 0x15, 0x23, 0x5d, 0x6f, 0x45, 0xa6, 0xb1, 0x9c, 0xbc, 0xb0, 0x29,
                0x4b, 0xa9
            ]
        );
    }
    #[test]
    fn packet_number_window_reconstruction() {
        assert_eq!(packet_number(0x9b32, 2, 0xa82f30), Ok(0xa89b32));
        assert_eq!(packet_number(0, 1, 255), Ok(256));
        assert_eq!(packet_number(255, 1, 256), Ok(255));
        assert!(packet_number(0, 1, 1u64 << 62).is_err());
    }
}
