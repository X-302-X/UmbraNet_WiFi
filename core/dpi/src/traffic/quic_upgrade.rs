//! Порт приёма `quic-upgrade.lua` (Flowseal, zapret-discord-youtube):
//! по исходящему QUIC v1 Initial строится фейковый QUIC v2 Long Header
//! с теми же connection ID (версия 0x6b3343cf, тип Initial), остаток —
//! нули до 1200 байт полезной нагрузки. Пакет перед отправкой проходит
//! через обычный build_fake_udp, поэтому контрольные суммы корректны.
//!
//! Отличие от исходного скрипта: SCID нулевой длины допускается (RFC 9000
//! это разрешает; шаблоны и векторы RFC именно такие).
//! В отличие от lua-версии здесь нет replay_first — движок сам гарантирует,
//! что решение принимается до прохождения оригинала.

const V2_LONG_HEADER: [u8; 5] = [0xd0, 0x6b, 0x33, 0x43, 0xcf];
const MIN_DCID: usize = 8;
const MAX_CID: usize = 20;
const UPGRADE_PAYLOAD_LEN: usize = 1200;

/// Строит полезную нагрузку фейкового v2 Initial или None, если пакет
/// не является подходящим QUIC v1 Initial (Long Header, Initial, dcid 8..20).
pub fn build_upgrade_payload(payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() < 7 || payload.len() > 65535 {
        return None;
    }
    if payload[0] & 0xc0 != 0xc0 {
        return None; // не Long Header / нет Fixed bit
    }
    if payload[0] & 0x30 != 0 {
        return None; // v1: тип не Initial
    }
    if payload[1..5] != [0x00, 0x00, 0x00, 0x01] {
        return None; // не QUIC v1
    }
    let dcid_len = payload[5] as usize;
    if !(MIN_DCID..=MAX_CID).contains(&dcid_len) {
        return None;
    }
    let scid_len_pos = 6 + dcid_len;
    let scid_len = *payload.get(scid_len_pos)? as usize;
    if scid_len > MAX_CID {
        return None;
    }
    let header_end = scid_len_pos + 1 + scid_len;
    if payload.len() < header_end {
        return None;
    }
    let mut fake = Vec::with_capacity(UPGRADE_PAYLOAD_LEN);
    fake.extend_from_slice(&V2_LONG_HEADER);
    fake.extend_from_slice(&payload[5..header_end]);
    fake.resize(UPGRADE_PAYLOAD_LEN, 0);
    Some(fake)
}

#[cfg(test)]
mod tests {
    use super::*;

    const V1: &[u8] = include_bytes!("../../tests/fixtures/uz1/quic_rfc9001_client_initial.bin");
    const V2: &[u8] = include_bytes!("../../tests/fixtures/uz1/quic_rfc9369_client_initial.bin");

    #[test]
    fn upgrade_payload_keeps_connection_ids() {
        let fake = build_upgrade_payload(V1).expect("v1 Initial должен подходить");
        assert_eq!(fake.len(), UPGRADE_PAYLOAD_LEN);
        assert_eq!(&fake[..5], &V2_LONG_HEADER);
        assert_eq!(fake[5], V1[5]); // DCID len
        assert_eq!(&fake[6..6 + V1[5] as usize], &V1[6..6 + V1[5] as usize]);
        let dcid_end = 6 + V1[5] as usize;
        assert_eq!(fake[dcid_end], V1[dcid_end]); // SCID len
        assert!(fake[dcid_end + 1..].iter().all(|&b| b == 0));
        // Фейк распознаётся движком как QUIC v2 Initial.
        assert!(crate::traffic::udp_desync::is_quic_initial(&fake));
        assert_eq!(
            u32::from_be_bytes([fake[1], fake[2], fake[3], fake[4]]),
            0x6b33_43cf
        );
    }

    #[test]
    fn v2_and_garbage_are_rejected() {
        assert!(build_upgrade_payload(V2).is_none());
        assert!(build_upgrade_payload(&[]).is_none());
        assert!(build_upgrade_payload(&V1[..6]).is_none());
        let mut bad_dcid = V1.to_vec();
        bad_dcid[5] = 4;
        assert!(build_upgrade_payload(&bad_dcid).is_none());
        let mut bad_fixed = V1.to_vec();
        bad_fixed[0] &= 0x3f;
        assert!(build_upgrade_payload(&bad_fixed).is_none());
        let mut bad_type = V1.to_vec();
        bad_type[0] |= 0x30;
        assert!(build_upgrade_payload(&bad_type).is_none());
        assert!(build_upgrade_payload(&vec![0u8; 65536]).is_none());
    }
}
