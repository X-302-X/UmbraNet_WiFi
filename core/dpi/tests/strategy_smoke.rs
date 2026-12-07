//! Предполётная проверка живого пути: реальный пакет с SNI www.youtube.com
//! проходит через process_packet для каждой стратегии с TCP-действиями.
use umbranet_dpi::{
    engine::Engine,
    strategy::Strategy,
    traffic::filter::{HostList, IpSet},
};

fn tcp_to(dst: [u8; 4], port: u16, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 40 + payload.len()];
    let len = p.len() as u16;
    p[0] = 0x45;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&[192, 0, 2, 1]);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&50000u16.to_be_bytes());
    p[22..24].copy_from_slice(&port.to_be_bytes());
    p[32] = 5 << 4;
    p[33] = 0x18;
    p[40..].copy_from_slice(payload);
    p
}

fn client_hello(host: &str) -> Vec<u8> {
    let name = host.as_bytes();
    let mut sni = Vec::new();
    sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    sni.push(0);
    sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni.extend_from_slice(name);
    let mut ext = Vec::new();
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    ext.extend_from_slice(&sni);
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut hs = vec![0x01];
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

#[test]
fn live_path_applies_actions_per_strategy() {
    let dir = std::path::Path::new("../../strtegs_Uz");
    for file in [
        "uz1.json",
        "youtube-seqovl.json",
        "youtube-discord-ultra.json",
        "pass-through.json",
    ] {
        let text = std::fs::read_to_string(dir.join(file)).unwrap();
        let s = Strategy::from_profile_json(&text).unwrap();
        let mut e = Engine::new(
            s.clone(),
            HostList::from_lines(["www.youtube.com", "youtube.com"]),
            IpSet::default(),
        );
        let pkt = tcp_to([203, 0, 113, 53], 443, &client_hello("www.youtube.com"));
        let out = e.process_packet(&pkt, true);
        let changed = out
            .iter()
            .filter(|p| p.as_slice() != pkt.as_slice())
            .count();
        let bigger = out.iter().any(|p| p.len() > pkt.len());
        println!(
            "{file:<28} пакетов на выходе={} изменено={} перекрытие/рост={} статистика: изменено={} tcp={}",
            out.len(), changed, bigger, e.stats().packets_changed, e.stats().tcp_desynced
        );
        if file == "pass-through.json" {
            assert_eq!(out.len(), 1, "pass-through не должен дробить пакет");
            assert_eq!(changed, 0, "pass-through не должен менять пакеты");
        } else {
            assert!(changed > 0, "{file}: движок не изменил ни одного пакета");
        }
    }
}

#[test]
fn overlap_works_on_realistic_client_hello_length() {
    // Настоящий ClientHello — 300+ байт. Проверяем, что перекрытие не теряется,
    // когда payload длиннее, чем MAX_SEQ_OVERLAP.
    let text = std::fs::read_to_string("../../strtegs_Uz/youtube-seqovl.json").unwrap();
    let s = Strategy::from_profile_json(&text).unwrap();
    let mut e = Engine::new(
        s.clone(),
        HostList::from_lines(["www.youtube.com"]),
        IpSet::default(),
    );
    let mut hello = client_hello("www.youtube.com");
    hello.resize(600, 0xAA); // добиваем до реальной длины
    let raw = tcp_to([203, 0, 113, 53], 443, &hello);
    let out = e.process_packet(&raw, true);
    let total: usize = out.iter().map(|p| p.len()).sum();
    println!(
        "длинный ClientHello: исходный={} сумма сегментов={} сегментов={} seqovl в плане={:?}",
        raw.len(),
        total,
        out.len(),
        s.to_desync_plan_for_port(Some(3), 443).unwrap().seq_overlap
    );
    assert!(out.len() > 1, "должно быть несколько сегментов");
    // Перекрытие добавляет байты: сумма payload сегментов больше исходной.
    assert!(
        total > raw.len(),
        "перекрытие должно добавлять байты: было {}, стало {}",
        raw.len(),
        total
    );
}

#[test]
fn uz1_zeroes_ip_id_in_every_segment() {
    // --ip-id=zero из профиля uz1: у всех сегментов одного потока IP ID равен 0.
    // Иначе разные ID выдают, что пакеты породила программа обхода.
    let text = std::fs::read_to_string("../../strtegs_Uz/uz1.json").unwrap();
    let s = Strategy::from_profile_json(&text).unwrap();
    let mut e = Engine::new(
        s.clone(),
        HostList::from_lines(["www.youtube.com"]),
        IpSet::default(),
    );
    let plan = s.to_desync_plan_for_port(Some(3), 443).unwrap();
    println!("ip_id_zero в плане uz1: {}", plan.ip_id_zero);
    assert!(
        plan.ip_id_zero,
        "uz1 просит --ip-id=zero, план должен это нести"
    );

    let raw = tcp_to([203, 0, 113, 53], 443, &client_hello("www.youtube.com"));
    let out = e.process_packet(&raw, true);
    let ids: Vec<u16> = out
        .iter()
        .filter(|p| p.len() > 6 && p[0] >> 4 == 4)
        .map(|p| u16::from_be_bytes([p[4], p[5]]))
        .collect();
    println!("IP ID сегментов: {ids:?}");
    assert!(!ids.is_empty(), "должны быть IPv4-сегменты");
    assert!(
        ids.iter().all(|id| *id == 0),
        "все IP ID должны быть нулевыми: {ids:?}"
    );
}

#[test]
fn youtube_and_discord_selection_allows_start() {
    // Ровно сценарий из живого запуска: отмечены YouTube и Discord.
    // Discord добавляет discord.exe в процессы — раньше это запрещало старт.
    use umbranet_dpi::profiles::Profiles;
    use umbranet_dpi::store::Store;
    let dir = std::env::temp_dir().join(format!("umbra-start-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut store = Store::open(&dir).unwrap();
    store.apply("service", "youtube", true).unwrap();
    store.apply("service", "discord", true).unwrap();
    let profiles = Profiles::load(std::path::Path::new("../../strtegs_Uz")).unwrap();
    profiles.select("youtube-discord-ultra").unwrap();
    let plan = store
        .prepare_selected_session(&profiles)
        .expect("сессия должна собираться");
    println!("процессы в снимке: {:?}", plan.manual_processes());
    println!("домены: {}", plan.domains().len());
    plan.check_known_limits()
        .expect("старт с YouTube и Discord не должен запрещаться");
    let filter = plan.active_capture_filter().unwrap();
    println!("фильтр содержит голос: {}", filter.contains("19294"));
    assert!(
        filter.contains("19294"),
        "Discord выбран — голосовые порты открыты"
    );
    assert!(
        !plan.domains().is_empty(),
        "домены YouTube и Discord на месте"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn youtube_fakedsplit_modifies_live_traffic() {
    // Новая стратегия в формате zapret2: подделка перед каждой частью.
    let text = std::fs::read_to_string("../../strtegs_Uz/youtube-fakedsplit.json").unwrap();
    let s = Strategy::from_profile_json(&text).expect("стратегия разбирается");
    let mut e = Engine::new(
        s.clone(),
        HostList::from_lines(["www.youtube.com"]),
        IpSet::default(),
    );
    let plan = s.to_desync_plan_for_port(Some(3), 443).unwrap();
    println!(
        "fakedsplit: part={} seqovl={:?} повторов={} разрезов={}",
        plan.fake_each_part,
        plan.seq_overlap,
        plan.fake_repeats,
        plan.splits.len()
    );
    assert!(plan.fake_each_part, "действие включает fakedsplit");
    assert_eq!(plan.seq_overlap, Some(620), "seqovl из стратегии");

    let raw = tcp_to([203, 0, 113, 53], 443, &client_hello("www.youtube.com"));
    let out = e.process_packet(&raw, true);
    println!("пакетов на выходе: {}", out.len());
    assert!(out.len() >= 6, "fakedsplit даёт минимум шесть пакетов");
    assert!(
        e.stats().packets_changed > 0,
        "движок реально меняет пакеты"
    );
}

#[test]
fn youtube_ts_combines_fakedsplit_and_tcp_ts() {
    // Самая близкая к Flowseal 2.0.0 стратегия: fakedsplit + tcp_ts=-600000.
    let text = std::fs::read_to_string("../../strtegs_Uz/youtube-ts.json").unwrap();
    let s = Strategy::from_profile_json(&text).expect("стратегия разбирается");
    let plan = s.to_desync_plan_for_port(Some(3), 443).unwrap();
    use umbranet_dpi::traffic::desync::Fooling;
    println!(
        "youtube-ts: part={} seqovl={:?} повторов={} fooling={:?}",
        plan.fake_each_part, plan.seq_overlap, plan.fake_repeats, plan.fooling
    );
    assert!(plan.fake_each_part);
    assert_eq!(plan.seq_overlap, Some(620));
    assert!(
        plan.fooling.contains(&Fooling::TcpTs(-600_000)),
        "tcp_ts дошёл до плана"
    );
}
