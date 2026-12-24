//! Детектор WireGuard-сообщений и decoy для wg_fake.
//! Формат (RFC 7531/вайргард): 4 байта little-endian тип + тело известной длины.
//! Детектор структурный, как в zapret2 (IsWireguard*): длина + тип, без криптографии.
use sha2::{Digest, Sha256};

/// Любое распознанное сообщение WireGuard (initiation/response/cookie/data).
pub fn is_wireguard_message(p: &[u8]) -> bool {
    match p.len() {
        148 => p[..4] == [1, 0, 0, 0],
        92 => p[..4] == [2, 0, 0, 0],
        64 => p[..4] == [3, 0, 0, 0] || p[..4] == [4, 0, 0, 0],
        32 => p[..4] == [4, 0, 0, 0],
        // Transport Data: 16 заголовка + не меньше 20 байт IPv4+auth tag
        n if n >= 52 => p[..4] == [4, 0, 0, 0],
        _ => false,
    }
}

/// Handshake Initiation (148 байт) — именно он открывает сессию.
pub fn is_wireguard_initiation(p: &[u8]) -> bool {
    p.len() == 148 && p[..4] == [1, 0, 0, 0]
}

/// Синтетический decoy «handshake initiation» (148 байт): тип 1, тело —
/// детерминированный шум из sha256. Не является валидным сообщением
/// WireGuard и не несёт данных пользователя или ключей.
pub fn wg_decoy() -> [u8; 148] {
    let mut out = [0u8; 148];
    out[0] = 1;
    let mut counter: u32 = 0;
    let mut at = 4;
    while at < out.len() {
        let mut material = b"umbranet-wg-decoy".to_vec();
        material.extend_from_slice(&counter.to_be_bytes());
        let block = Sha256::digest(&material);
        let take = (out.len() - at).min(block.len());
        out[at..at + take].copy_from_slice(&block[..take]);
        at += take;
        counter += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_known_shapes() {
        let mut init = [0u8; 148];
        init[0] = 1;
        let mut resp = [0u8; 92];
        resp[0] = 2;
        let mut cookie = [0u8; 64];
        cookie[0] = 3;
        let mut ka = [0u8; 32];
        ka[0] = 4;
        let mut data = [0u8; 64];
        data[0] = 4;
        for p in [&init[..], &resp[..], &cookie[..], &ka[..], &data[..]] {
            assert!(is_wireguard_message(p));
        }
        assert!(is_wireguard_initiation(&init));
        assert!(!is_wireguard_initiation(&resp));
        assert!(!is_wireguard_message(&[0u8; 10]));
        assert!(!is_wireguard_message(&[]));
        let mut wrong_len = [0u8; 147];
        wrong_len[0] = 1;
        assert!(!is_wireguard_message(&wrong_len));
    }

    #[test]
    fn decoy_has_initiation_shape_and_is_stable() {
        let a = wg_decoy();
        let b = wg_decoy();
        assert_eq!(a, b);
        assert!(is_wireguard_initiation(&a));
        assert_ne!(&a[4..], &[0u8; 144]);
    }
}
