//! Воспроизводимый офлайн-пример отдельных TCP и UDP/QUIC путей Uz1.
//! Использует только встроенные тестовые данные и временный Store; НЕ открывает
//! WinDivert/сокеты, ничего не отправляет и не меняет выбор приложения.
//! НЕ доказывает порядок e1, принадлежность процессу/отправителю или доставку.
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use umbranet_dpi::{
    capture::original_ledger::{Packet, ResultKind, Token},
    safety,
    store::Store,
    strategy::Strategy,
    traffic::{
        connections,
        offline_quic_router::Direction,
        offline_tcp,
        offline_uz1_accounting::{MockAction, MockStepResult, Outcome, Pipeline},
        offline_uz1_buffer::Limits,
        offline_uz1_tcp::{self, Experiment},
        quic_connections::Config,
        synthetic_uz1::{FakeChoice, OverlapScenario},
        synthetic_uz1_udp::Part,
        udp_desync::build_fake_udp,
    },
    uz1_plan::Asset,
};

const UZ1: &str = include_str!("../../../strtegs_Uz/uz1.json");
const CLIENT_INITIAL: &[u8] =
    include_bytes!("../tests/fixtures/uz1/quic_rfc9001_client_initial.bin");
const GOOGLE_QUIC: &[u8] = include_bytes!("../tests/fixtures/uz1/quic_initial_www_google_com.bin");
const MAX_TLS: &[u8] = include_bytes!("../tests/fixtures/uz1/tls_clienthello_max_ru.bin");
// Синтетическая IPv4/UDP-основа с адресами из RFC 5737, не реальный захват.
const IPV4_UDP: [u8; 31] = [
    0x45, 0, 0, 0x1f, 0, 0x7b, 0, 0, 0x40, 0x11, 0x8e, 0x1c, 0xc0, 0, 2, 1, 0xc6, 0x33, 0x64, 2,
    0x9c, 0x40, 1, 0xbb, 0, 0x0b, 0xb1, 0x42, 0x61, 0x62, 0x63,
];

struct TempStore(PathBuf);
impl TempStore {
    fn new() -> Result<Self, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_nanos();
        // Счётчик поверх времени: на Windows часы идут шагом около 15 мс,
        // и два быстрых запуска подряд получали одинаковое имя.
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let mut path =
            std::env::temp_dir().join(format!("umbra-uz1-offline-{}-{now}", std::process::id()));
        // Создаём новую папку, никогда не переиспользуем и не удаляем чужую.
        // При совпадении имени пробуем следующее, а не падаем.
        for _ in 0..20 {
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    path = std::env::temp_dir().join(format!(
                        "umbra-uz1-offline-{}-{now}-{}",
                        std::process::id(),
                        NEXT.fetch_add(1, Ordering::Relaxed)
                    ));
                }
                Err(e) => return Err(format!("Не удалось создать временный каталог: {e}")),
            }
        }
        return Err("Не удалось создать временный каталог: имена заняты".to_string());
        #[allow(unreachable_code)]
        Ok(Self(path))
    }
}
impl Drop for TempStore {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn model(plan: umbranet_dpi::session_plan::SessionPlan) -> Result<Pipeline<u32>, String> {
    Pipeline::new(
        plan,
        Config::new(4, 4096, 10, 30, 5).map_err(|e| format!("QUIC config: {e:?}"))?,
        Limits::new(4, 4, 8000, 5).map_err(|e| format!("buffer limits: {e:?}"))?,
        GOOGLE_QUIC,
        4,
        8000,
        16000,
    )
    .map_err(|e| format!("Uz1 setup: {e:?}"))
}
// Только mock-подтверждение, реальная отправка не выполняется.
fn mock_return(
    pipeline: &mut Pipeline<u32>,
    token: Token,
    expected: &[u8],
    metadata: u32,
) -> Result<(), String> {
    let stop = pipeline.stop();
    if stop.buffer.discarded_packets != 0 || !stop.pending_groups.is_empty() {
        return Err("Ожидающих учебных пакетов быть не должно".into());
    }
    pipeline
        .source_end()
        .map_err(|e| format!("source end: {e:?}"))?;
    let ticket = pipeline
        .begin_return(token)
        .map_err(|e| format!("begin return: {e:?}"))?;
    let packet = pipeline
        .active_packet(ticket)
        .map_err(|e| format!("active: {e:?}"))?;
    if packet.bytes() != expected || *packet.metadata() != metadata {
        return Err("Оригинал или метаданные изменились".into());
    }
    pipeline
        .finish_return(ticket, ResultKind::Accepted)
        .map_err(|e| format!("mock ack: {e:?}"))?;
    if !pipeline.accounted() {
        return Err("Учёт не завершён".into());
    }
    Ok(())
}
// Самостоятельный генератор учебного IPv4/TCP пакета; адреса из RFC 5737.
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
fn tcp_fixture(
    outgoing: bool,
    sequence: u32,
    acknowledgment: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    tcp_fixture_with_options(outgoing, sequence, acknowledgment, flags, payload, &[])
}
fn tcp_fixture_with_options(
    outgoing: bool,
    sequence: u32,
    acknowledgment: u32,
    flags: u8,
    payload: &[u8],
    options: &[u8],
) -> Vec<u8> {
    assert!(options.len() <= 40 && options.len() % 4 == 0);
    let mut p = vec![0u8; 40 + options.len() + payload.len()];
    let length = p.len() as u16;
    p[0] = 0x45;
    p[2..4].copy_from_slice(&length.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(if outgoing {
        &[192, 0, 2, 1]
    } else {
        &[198, 51, 100, 2]
    });
    p[16..20].copy_from_slice(if outgoing {
        &[198, 51, 100, 2]
    } else {
        &[192, 0, 2, 1]
    });
    let (src, dst) = if outgoing {
        (40000u16, 443u16)
    } else {
        (443, 40000)
    };
    p[20..22].copy_from_slice(&src.to_be_bytes());
    p[22..24].copy_from_slice(&dst.to_be_bytes());
    p[24..28].copy_from_slice(&sequence.to_be_bytes());
    p[28..32].copy_from_slice(&acknowledgment.to_be_bytes());
    p[32] = (((20 + options.len()) / 4) as u8) << 4;
    p[33] = flags;
    p[34..36].copy_from_slice(&1234u16.to_be_bytes());
    p[40..40 + options.len()].copy_from_slice(options);
    p[40 + options.len()..].copy_from_slice(payload);
    let ip_sum = fixture_sum(&p[..20]);
    p[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    let mut pseudo = p[12..20].to_vec();
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&(length - 20).to_be_bytes());
    pseudo.extend_from_slice(&p[20..]);
    p[36..38].copy_from_slice(&fixture_sum(&pseudo).to_be_bytes());
    p
}
fn tcp_demo(
    plan: umbranet_dpi::session_plan::SessionPlan,
    expire_before_begin: bool,
) -> Result<usize, String> {
    let mut model = offline_uz1_tcp::Accounted::new(
        plan,
        connections::Config::new(4, 2048, 10, 30, 5).map_err(|e| format!("TCP config: {e:?}"))?,
        4,
        8000,
        10, // учебный максимальный возраст ожидания в единицах события
    )
    .map_err(|e| format!("TCP setup: {e:?}"))?;
    // Секция 2 и fake HTTP — явно выбранный эксперимент, не правило e1.
    let exp = Experiment {
        section_index: 2,
        fake_choice: FakeChoice::Http(Asset::MaxTls),
        overlap: OverlapScenario::WithoutOverlap,
    };
    let assets = |asset| {
        if asset == Asset::MaxTls {
            Some(MAX_TLS)
        } else {
            None
        }
    };
    for (packet, direction, time, meta) in [
        (
            tcp_fixture(true, 100, 0, 2, b""),
            offline_tcp::Direction::Outbound,
            1,
            11,
        ),
        (
            tcp_fixture(false, 500, 101, 0x12, b""),
            offline_tcp::Direction::Inbound,
            2,
            12,
        ),
        (
            tcp_fixture(true, 101, 501, 0x10, b""),
            offline_tcp::Direction::Outbound,
            3,
            13,
        ),
    ] {
        let saved = packet.clone();
        let outcome = model
            .observe(Packet::new(packet, meta), direction, time, exp, assets)
            .map_err(|e| format!("TCP handshake: {e:?}"))?;
        let offline_uz1_tcp::AccountedOutcome::Observed {
            token,
            observation: offline_tcp::Observation::Tracking,
        } = outcome
        else {
            return Err("Не удалось имитировать TCP handshake".into());
        };
        let ticket = model
            .begin_return(token)
            .map_err(|e| format!("TCP mock return: {e:?}"))?;
        let record = model
            .active_return(ticket)
            .map_err(|e| format!("TCP original: {e:?}"))?;
        if record.bytes() != saved || *record.metadata() != meta {
            return Err("Потеряны TCP-данные или метаданные".into());
        }
        model
            .finish_return(ticket, ResultKind::Accepted)
            .map_err(|e| format!("TCP mock ack: {e:?}"))?;
    }
    let original = tcp_fixture(
        true,
        101,
        501,
        0x18,
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    let saved = original.clone();
    let result = model
        .observe(
            Packet::new(original, 14),
            offline_tcp::Direction::Outbound,
            4,
            exp,
            assets,
        )
        .map_err(|e| format!("TCP fixture: {e:?}"))?;
    let offline_uz1_tcp::AccountedOutcome::Prepared {
        token,
        matched_domain,
        parts,
        ..
    } = result
    else {
        return Err("Нет учебного TCP-кандидата".into());
    };
    if expire_before_begin {
        // Последняя активность была в 4, idle_timeout=10: в 14 поток истёк.
        let expired = model.begin_batch(token, 14);
        if !matches!(
            expired,
            Err(offline_uz1_tcp::AccountedError::Model(
                offline_uz1_tcp::Error::Connection(connections::Error::NotFound)
            ))
        ) {
            return Err(format!("Ожидался истёкший TCP-кандидат: {expired:?}"));
        }
        let record = model.held(token).map_err(|e| format!("TCP held: {e:?}"))?;
        if record.bytes() != saved || *record.metadata() != 14 {
            return Err("Истёкший кандидат потерял оригинал".into());
        }
        let ticket = model
            .begin_return(token)
            .map_err(|e| format!("TCP mock return: {e:?}"))?;
        model
            .finish_return(ticket, ResultKind::Accepted)
            .map_err(|e| format!("TCP mock return result: {e:?}"))?;
        model.stop();
        model
            .source_end()
            .map_err(|e| format!("TCP source end: {e:?}"))?;
        if !model.accounted() {
            return Err("TCP mock учёт истёкшего кандидата не завершён".into());
        }
        return Ok(0);
    }
    let packet = model.held(token).map_err(|e| format!("TCP held: {e:?}"))?;
    if matched_domain != "example.com" || packet.bytes() != saved || *packet.metadata() != 14 {
        return Err("Неправильный TCP-кандидат или оригинал".into());
    }
    // Порядок выбран только для примера и не установлен как поведение e1.
    let plan: Vec<_> = (0..parts).collect();
    let mut fake = 0;
    let mut split = 0;
    let report = model
        .run_mock_single(token, 4, &plan, |view| {
            assert!(!view.bytes.is_empty());
            match view.kind {
                offline_uz1_tcp::TcpMockPartKind::Fake => fake += 1,
                offline_uz1_tcp::TcpMockPartKind::Segment => split += 1,
            }
            MockStepResult::Applied // только офлайн-заглушка
        })
        .map_err(|e| format!("TCP mock: {e:?}"))?;
    if report.failure.is_some() || report.applied != parts || fake != 8 || split != 2 {
        return Err("Ошибка пошагового TCP mock".into());
    }
    model.stop();
    model
        .source_end()
        .map_err(|e| format!("TCP source end: {e:?}"))?;
    if !model.accounted() {
        return Err("TCP mock учёт не завершён".into());
    }
    Ok(parts)
}
fn tcp_group_demo(plan: umbranet_dpi::session_plan::SessionPlan) -> Result<usize, String> {
    let mut model = offline_uz1_tcp::Accounted::new(
        plan,
        connections::Config::new(4, 2048, 10, 30, 5).map_err(|e| format!("TCP config: {e:?}"))?,
        4,
        8000,
        10, // учебный максимальный возраст ожидания в единицах события
    )
    .map_err(|e| format!("TCP setup: {e:?}"))?;
    let exp = Experiment {
        section_index: 2,
        fake_choice: FakeChoice::Http(Asset::MaxTls),
        overlap: OverlapScenario::WithoutOverlap,
    };
    let assets = |asset| {
        if asset == Asset::MaxTls {
            Some(MAX_TLS)
        } else {
            None
        }
    };
    // Учебные значения TS; их согласование и PAWS модель не проверяет.
    let syn_ts = [1, 1, 8, 10, 0, 0, 0, 100, 0, 0, 0, 0];
    let synack_ts = [1, 1, 8, 10, 0, 0, 0, 200, 0, 0, 0, 100];
    let ack_ts = [1, 1, 8, 10, 0, 0, 0, 101, 0, 0, 0, 200];
    let data_ts = [1, 1, 8, 10, 0, 0, 0, 102, 0, 0, 0, 200];
    for (packet, direction, time) in [
        (
            tcp_fixture_with_options(true, 100, 0, 2, b"", &syn_ts),
            offline_tcp::Direction::Outbound,
            1,
        ),
        (
            tcp_fixture_with_options(false, 500, 101, 0x12, b"", &synack_ts),
            offline_tcp::Direction::Inbound,
            2,
        ),
        (
            tcp_fixture_with_options(true, 101, 501, 0x10, b"", &ack_ts),
            offline_tcp::Direction::Outbound,
            3,
        ),
    ] {
        let outcome = model
            .observe(Packet::new(packet, 1u32), direction, time, exp, assets)
            .map_err(|e| format!("TCP handshake: {e:?}"))?;
        let offline_uz1_tcp::AccountedOutcome::Observed {
            token,
            observation: offline_tcp::Observation::Tracking,
        } = outcome
        else {
            return Err("Ошибка TCP handshake".into());
        };
        let ticket = model
            .begin_return(token)
            .map_err(|e| format!("TCP mock begin: {e:?}"))?;
        model
            .finish_return(ticket, ResultKind::Accepted)
            .map_err(|e| format!("TCP mock finish: {e:?}"))?;
    }
    let first = b"GET / HTTP/1.1\r\nHost: ex";
    let second = b"ample.com\r\n\r\n";
    let a = tcp_fixture_with_options(true, 101, 501, 0x10, first, &data_ts);
    let b = tcp_fixture_with_options(true, 101 + first.len() as u32, 501, 0x18, second, &data_ts);
    let offline_uz1_tcp::AccountedOutcome::NotSelected { token: ta } = model
        .observe(
            Packet::new(a.clone(), 15),
            offline_tcp::Direction::Outbound,
            4,
            exp,
            assets,
        )
        .map_err(|e| format!("TCP first: {e:?}"))?
    else {
        return Err("Ожидался неполный заголовок".into());
    };
    let offline_uz1_tcp::AccountedOutcome::MultiPacketOrRetransmitted { token: tb } = model
        .observe(
            Packet::new(b.clone(), 16),
            offline_tcp::Direction::Outbound,
            5,
            exp,
            assets,
        )
        .map_err(|e| format!("TCP second: {e:?}"))?
    else {
        return Err("Ожидалось несколько пакетов".into());
    };
    if model.held_payload_groups() != [vec![ta, tb]]
        || model.held(ta).map_err(|e| format!("held: {e:?}"))?.bytes() != a
        || model.held(tb).map_err(|e| format!("held: {e:?}"))?.bytes() != b
    {
        return Err("TCP группа потеряла исходные данные".into());
    }
    let info = model
        .prepare_fragment_group(&[ta, tb], 5, exp, assets)
        .map_err(|e| format!("TCP group prepare: {e:?}"))?;
    if info.parts != 10 || info.originals != [ta, tb] {
        return Err("Ошибка кандидата TCP группы".into());
    }
    for (token, metadata, raw) in [(ta, 15, &a), (tb, 16, &b)] {
        let original = model
            .held(token)
            .map_err(|e| format!("TCP group original: {e:?}"))?;
        if *original.metadata() != metadata || original.bytes() != raw {
            return Err("TCP group original изменён".into());
        }
    }
    let plan: Vec<_> = (0..info.parts).collect();
    let mut fake = 0;
    let mut split = 0;
    let report = model
        .run_mock_fragment_group(ta, 5, &plan, |view| {
            assert!(!view.bytes.is_empty());
            match view.kind {
                offline_uz1_tcp::TcpMockPartKind::Fake => fake += 1,
                offline_uz1_tcp::TcpMockPartKind::Segment => split += 1,
            }
            MockStepResult::Applied // только офлайн-заглушка
        })
        .map_err(|e| format!("TCP group mock: {e:?}"))?;
    if report.failure.is_some() || report.applied != 10 || fake != 8 || split != 2 {
        return Err("Ошибка пошагового mock TCP группы".into());
    }
    model.stop();
    model
        .source_end()
        .map_err(|e| format!("TCP source end: {e:?}"))?;
    if !model.accounted() {
        return Err("TCP group mock учёт не завершён".into());
    }
    Ok(2)
}
fn tcp_queue_demo(plan: umbranet_dpi::session_plan::SessionPlan) -> Result<(), String> {
    let mut model = offline_uz1_tcp::Accounted::new(
        plan,
        connections::Config::new(4, 2048, 10, 30, 5).map_err(|e| format!("TCP config: {e:?}"))?,
        4,
        8000,
        10,
    )
    .map_err(|e| format!("TCP setup: {e:?}"))?;
    let exp = Experiment {
        section_index: 2,
        fake_choice: FakeChoice::Http(Asset::MaxTls),
        overlap: OverlapScenario::WithoutOverlap,
    };
    let assets = |asset| {
        if asset == Asset::MaxTls {
            Some(MAX_TLS)
        } else {
            None
        }
    };
    let syn = tcp_fixture(true, 100, 0, 2, b"");
    let offline_uz1_tcp::AccountedOutcome::Observed { token, .. } = model
        .observe(
            Packet::new(syn, 21),
            offline_tcp::Direction::Outbound,
            1,
            exp,
            assets,
        )
        .map_err(|e| format!("TCP queue SYN: {e:?}"))?
    else {
        return Err("Ожидался SYN".into());
    };
    let ticket = model
        .begin_return(token)
        .map_err(|e| format!("TCP queue begin: {e:?}"))?;
    let synack = tcp_fixture(false, 500, 101, 0x12, b"");
    let offline_uz1_tcp::AccountedOutcome::Deferred {
        token: pending,
        revoked: None,
    } = model
        .observe(
            Packet::new(synack.clone(), 22),
            offline_tcp::Direction::Inbound,
            2,
            exp,
            assets,
        )
        .map_err(|e| format!("TCP queue receive: {e:?}"))?
    else {
        return Err("Ожидалась очередь".into());
    };
    if model
        .held(pending)
        .map_err(|e| format!("TCP held: {e:?}"))?
        .bytes()
        != synack
    {
        return Err("Оригинал в очереди изменён".into());
    }
    model
        .finish_return(ticket, ResultKind::Accepted)
        .map_err(|e| format!("TCP queue finish: {e:?}"))?;
    if !matches!(model.resume_next(2), Ok(Some(offline_uz1_tcp::AccountedOutcome::Observed { token, observation: offline_tcp::Observation::Tracking })) if token == pending)
    {
        return Err("Порядок TCP очереди нарушен".into());
    }
    let ticket = model
        .begin_return(pending)
        .map_err(|e| format!("TCP queue return: {e:?}"))?;
    if *model
        .active_return(ticket)
        .map_err(|e| format!("TCP queue metadata: {e:?}"))?
        .metadata()
        != 22
    {
        return Err("Метаданные очереди изменены".into());
    }
    model
        .finish_return(ticket, ResultKind::Accepted)
        .map_err(|e| format!("TCP queue ack: {e:?}"))?;
    model.stop();
    model
        .source_end()
        .map_err(|e| format!("TCP queue end: {e:?}"))?;
    if !model.accounted() {
        return Err("Учёт TCP очереди не завершён".into());
    }
    Ok(())
}
// Два отдельных учебных потока: старый Held не позволяет начать более
// позднюю группу. Вызывающий вручную отклоняет старый кандидат и сообщает
// mock-результат возврата; порядок сети/e1 этим не доказывается.
fn udp_order_demo(
    plan: umbranet_dpi::session_plan::SessionPlan,
    first: &[u8],
) -> Result<(), String> {
    use umbranet_dpi::traffic::offline_uz1_accounting::Error;
    let mut base = IPV4_UDP;
    base[21] = 0x41; // другой условный исходный порт
    let second =
        build_fake_udp(&base, &[], CLIENT_INITIAL).map_err(|e| format!("UDP fixture: {e:?}"))?;
    let mut p = model(plan)?;
    let Outcome::Selected {
        batch: old_batch,
        current: old,
        ..
    } = p
        .observe(Packet::new(first.to_vec(), 81), Direction::Outbound, 1)
        .map_err(|e| format!("UDP first: {e:?}"))?
    else {
        return Err("Нет первого UDP-кандидата".into());
    };
    let Outcome::Selected {
        batch,
        current,
        current_candidate,
        ..
    } = p
        .observe(Packet::new(second.clone(), 82), Direction::Outbound, 2)
        .map_err(|e| format!("UDP second: {e:?}"))?
    else {
        return Err("Нет второго UDP-кандидата".into());
    };
    if p.begin_batch(batch, &current_candidate, 2) != Err(Error::EarlierHeld { token: old }) {
        return Err("Старый оригинал не заблокировал новую группу".into());
    }
    if p.held(old).map_err(|e| format!("UDP held: {e:?}"))?.bytes() != first
        || p.held(current)
            .map_err(|e| format!("UDP held: {e:?}"))?
            .bytes()
            != second
    {
        return Err("Потерян UDP-оригинал".into());
    }
    p.decline_batch(old_batch)
        .map_err(|e| format!("UDP decline: {e:?}"))?;
    let t = p
        .begin_return(old)
        .map_err(|e| format!("UDP return: {e:?}"))?;
    p.finish_return(t, ResultKind::Accepted)
        .map_err(|e| format!("UDP ack: {e:?}"))?;
    let t = p
        .begin_batch(batch, &current_candidate, 2)
        .map_err(|e| format!("UDP mock begin: {e:?}"))?;
    if p.batch_original(t, current)
        .map_err(|e| format!("UDP original: {e:?}"))?
        .bytes()
        != second
    {
        return Err("Изменён новый UDP-оригинал".into());
    }
    p.finish_batch(batch, t, ResultKind::Accepted)
        .map_err(|e| format!("UDP mock: {e:?}"))?;
    p.stop();
    p.source_end()
        .map_err(|e| format!("UDP source end: {e:?}"))?;
    if !p.accounted() {
        return Err("UDP mock учёт не завершён".into());
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let tmp = TempStore::new()?;
    let mut store = Store::open(&tmp.0)?;
    let strategy = Strategy::from_profile_json(UZ1)?;
    store.apply("add_domain", "example.com", true)?;
    let selected = store.prepare_session(&strategy)?;
    store.apply("remove_domain", "example.com", false)?;
    store.apply("add_domain", "other.example", true)?;
    let rejected = store.prepare_session(&strategy)?;
    if !selected.matches_domain("example.com") || rejected.matches_domain("example.com") {
        return Err("Снимки целей получились неожиданными".into());
    }
    // Движок включён: guard больше не блокирует запуск. Офлайн-модель QUIC
    // по-прежнему не считает принадлежность по UDP подтверждённой.
    if safety::active_start_guard().is_err() {
        return Err("Предохранитель неожиданно заблокировал запуск при наличии прав".into());
    }
    if safety::udp_target_verified() {
        return Err("Офлайн-модель неожиданно подтвердила UDP-цель".into());
    }
    let packet =
        build_fake_udp(&IPV4_UDP, &[], CLIENT_INITIAL).map_err(|e| format!("fixture: {e:?}"))?;
    let tcp_parts = tcp_demo(selected.clone(), false)?;
    if tcp_demo(selected.clone(), true)? != 0 {
        return Err("Истёкший TCP-кандидат неожиданно начат".into());
    }
    let tcp_group = tcp_group_demo(selected.clone())?;
    tcp_queue_demo(selected.clone())?;
    udp_order_demo(selected.clone(), &packet)?;
    let mut stale_udp = model(selected.clone())?;
    let Outcome::Selected {
        batch: stale_batch,
        current: stale_token,
        current_candidate: stale_candidate,
        ..
    } = stale_udp
        .observe(Packet::new(packet.clone(), 70), Direction::Outbound, 1)
        .map_err(|e| format!("UDP fixture: {e:?}"))?
    else {
        return Err("Нет UDP-кандидата для проверки истечения".into());
    };
    if stale_udp.begin_batch(stale_batch, &stale_candidate, 6)
        != Err(umbranet_dpi::traffic::offline_uz1_accounting::Error::CandidateStale)
    {
        return Err("Истёкший UDP-кандидат неожиданно не был отозван".into());
    }
    mock_return(&mut stale_udp, stale_token, &packet, 70)?;
    let mut selected_model = model(selected)?;
    let result = selected_model
        .observe(Packet::new(packet.clone(), 71), Direction::Outbound, 1)
        .map_err(|e| format!("выбранная цель: {e:?}"))?;
    let Outcome::Selected {
        current: selected_token,
        originals,
        batch,
        current_candidate,
    } = result
    else {
        return Err(format!("Ожидался учебный кандидат, получено: {result:?}"));
    };
    let fakes = current_candidate
        .parts
        .iter()
        .filter(|p| matches!(p, Part::Fake(_)))
        .count();
    let originals_in_candidate = current_candidate
        .parts
        .iter()
        .filter(|p| matches!(p, Part::Original(_)))
        .count();
    if originals.as_slice() != [selected_token]
        || fakes != 11
        || originals_in_candidate != 1
        || !current_candidate
            .parts
            .iter()
            .any(|p| matches!(p, Part::Original(raw) if raw == &packet))
    {
        return Err("Учебный результат не соответствует ожидаемым данным".into());
    }
    let mut rejected_model = model(rejected)?;
    let result = rejected_model
        .observe(Packet::new(packet.clone(), 72), Direction::Outbound, 1)
        .map_err(|e| format!("невыбранная цель: {e:?}"))?;
    let Outcome::Rejected {
        current: rejected_token,
        originals: rejected_originals,
    } = result
    else {
        return Err(format!("Ожидался отказ от кандидата, получено: {result:?}"));
    };
    if rejected_originals.as_slice() != [rejected_token] {
        return Err("Учётная запись не сохранена".into());
    }
    // Условный порядок только для примера — он не утверждает порядок e1.
    let mut steps: Vec<_> = current_candidate
        .parts
        .iter()
        .enumerate()
        .filter_map(|(i, part)| matches!(part, Part::Fake(_)).then_some(MockAction::Fake(i)))
        .collect();
    steps.extend(originals.iter().copied().map(MockAction::Original));
    let report = selected_model
        .run_mock_batch(batch, &current_candidate, &steps, 1, |view| {
            assert_eq!(*view.metadata, 71);
            assert!(!view.bytes.is_empty());
            MockStepResult::Applied // только заглушка: ни сети, ни реального send
        })
        .map_err(|e| format!("mock batch: {e:?}"))?;
    if report.failure.is_some() || report.applied != steps.len() {
        return Err("Учебная пачка не завершилась".into());
    }
    selected_model.stop();
    selected_model
        .source_end()
        .map_err(|e| format!("source end: {e:?}"))?;
    if !selected_model.accounted() {
        return Err("Учёт группы не завершён".into());
    }
    mock_return(&mut rejected_model, rejected_token, &packet, 72)?;
    println!("Офлайн-пути TCP и UDP/QUIC: один снимок целей и исходный Uz1, тестовые данные.");
    println!("TCP: имитирован handshake и пошаговый mock кандидата из {tcp_parts} частей; выбор секции и порядок условны.");
    println!("TCP: истёкший одиночный кандидат отозван; возврат оригинала имитирован.");
    println!("TCP: для группы из {tcp_group} фрагментов с одинаковыми timestamp выполнен пошаговый mock кандидата.");
    println!("TCP: пакет, пришедший во время mock-операции, сохранён и обработан из очереди.");
    println!("Выбран example.com: сформирован учебный кандидат (fake: {fakes}, оригинал: {originals_in_candidate}).");
    println!("UDP: истёкший кандидат отозван; возврат оригинала имитирован.");
    println!("UDP: старый Held блокировал новую группу; дальнейшие действия имитированы.");
    println!("Выбран other.example: кандидат не сформирован; оригинал сохранён в результате.");
    println!(
        "Пошаговая заглушка имитировала {} действий; возврат второго оригинала тоже имитирован.",
        report.applied
    );
    println!("Снимок целей не изменился после нового выбора; активный запуск заблокирован.");
    println!("Ничего не отправлено. Порядок e1, процесс, отправитель и доставка не подтверждены.");
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("Ошибка офлайн-проверки: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn frozen_selection_and_both_fixture_outcomes() {
        super::run().unwrap();
    }
}
