//! Встроенные фейковые payload-шаблоны (QUIC Initial).
//! Имя — полный ствол файла (quic_initial_www_google_com) или алиас Flowseal
//! (quic_google). Неизвестные имена возвращают None, чтобы стратегия падала
//! с ошибкой конфигурации, а не отправляла пустые фейки молча.

const BLOB_4PDA: &[u8] = include_bytes!("../../assets/quic/quic_initial_4pda_to.bin");
const BLOB_5KA: &[u8] = include_bytes!("../../assets/quic/quic_initial_5ka_ru.bin");
const BLOB_LEMANA: &[u8] = include_bytes!("../../assets/quic/quic_initial_lemana_pro.bin");
const BLOB_RUTUBE: &[u8] = include_bytes!("../../assets/quic/quic_initial_rutube_ru.bin");
const BLOB_STEAM_CHAT: &[u8] = include_bytes!("../../assets/quic/quic_initial_steam_chat_com.bin");
const BLOB_STEAMCOMM: &[u8] = include_bytes!("../../assets/quic/quic_initial_steamcommunity_com.bin");
const BLOB_STEAMSTATIC: &[u8] = include_bytes!("../../assets/quic/quic_initial_steamstatic_com.bin");
const BLOB_TENCENT: &[u8] = include_bytes!("../../assets/quic/quic_initial_tencent_com.bin");
const BLOB_GOOGLE: &[u8] = include_bytes!("../../assets/quic/quic_initial_www_google_com.bin");
const BLOB_GOOGLE2: &[u8] = include_bytes!("../../assets/quic/quic_initial_www_google_com_2.bin");
const BLOB_GOOGLE3: &[u8] = include_bytes!("../../assets/quic/quic_initial_www_google_com_3.bin");

/// Возвращает байты встроенного QUIC Initial шаблона или None.
pub fn quic_blob(name: &str) -> Option<&'static [u8]> {
    match name {
        "quic_initial_4pda_to" | "quic_4pda" => Some(BLOB_4PDA),
        "quic_initial_5ka_ru" | "quic_5ka" => Some(BLOB_5KA),
        "quic_initial_lemana_pro" | "quic_lemana" => Some(BLOB_LEMANA),
        "quic_initial_rutube_ru" | "quic_rutube" => Some(BLOB_RUTUBE),
        "quic_initial_steam_chat_com" | "quic_steam_chat" => Some(BLOB_STEAM_CHAT),
        "quic_initial_steamcommunity_com" | "quic_steamcomm" => Some(BLOB_STEAMCOMM),
        "quic_initial_steamstatic_com" | "quic_steamstatic" => Some(BLOB_STEAMSTATIC),
        "quic_initial_tencent_com" | "quic_tencent" => Some(BLOB_TENCENT),
        "quic_initial_www_google_com" | "quic_google" => Some(BLOB_GOOGLE),
        "quic_initial_www_google_com_2" | "quic_google2" => Some(BLOB_GOOGLE2),
        "quic_initial_www_google_com_3" | "quic_google3" => Some(BLOB_GOOGLE3),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_embedded_blob_is_a_long_header_quic_packet() {
        // Не все шаблоны — именно v1/v2 Initial: часть из них Initial
        // ранних черновиков (это нормально, они приманки DPI). Общее
        // обязательное — Long Header + Fixed bit и длина от 1200.
        let names = [
            "quic_google",
            "quic_google2",
            "quic_google3",
            "quic_4pda",
            "quic_5ka",
            "quic_lemana",
            "quic_rutube",
            "quic_steam_chat",
            "quic_steamcomm",
            "quic_steamstatic",
            "quic_tencent",
            "quic_initial_www_google_com",
        ];
        for name in names {
            let blob = quic_blob(name).unwrap_or_else(|| panic!("нет блоба {name}"));
            assert!(blob.len() >= 1200, "блоб {name} короче 1200 байт");
            assert_eq!(blob[0] & 0xc0, 0xc0, "блоб {name} — не Long Header");
        }
        assert!(quic_blob("quic_unknown").is_none());
        assert!(quic_blob("").is_none());
    }
}
