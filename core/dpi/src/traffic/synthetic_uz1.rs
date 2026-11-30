//! Сборка одного явно выбранного TCP-варианта Uz1 на синтетических пакетах.
//! Не выбирает цель, не подключается к сети и НЕ представляет собой перенос
//! семантики e1: порядок секций/повторных fake-tls и применение seqovl ещё не
//! установлены для этого профиля. Результат нельзя передавать в WinDivert.
use super::packet::{parse_ip, PacketError, Protocol as PacketProtocol};
use super::synthetic_split::{self, FixtureSegment, SplitError};
use super::synthetic_uz1_fake::{self, Error as FakeError, FakeFixture};
use crate::uz1_plan::{Asset, Protocol, Uz1Plan};

/// Выбор делает сам тест: это не правило выбора TLS/HTTP или повторных опций e1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeChoice {
    /// Все повторы с одним выбранным шаблоном.
    Tls(Asset),
    Http(Asset),
    /// Явная альтернативная гипотеза: перебор списка, начиная с шаблона.
    /// Selftest e1 показывает cycling для HTTP, но не доказывает правило TLS.
    TlsCycleFrom(Asset),
    HttpCycleFrom(Asset),
}

/// Явные экспериментальные варианты. В частности, не утверждаем, что e1
/// использует overlap при fake,multisplit без disorder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlapScenario {
    WithoutOverlap,
    ExperimentalPrefix,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Fake(FakeFixture),
    Segment(FixtureSegment),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// Порядок — проверяемая гипотеза fake, затем обычные части; не доказанная
    /// точная последовательность старого двигателя.
    pub parts: Vec<Part>,
    pub section_index: usize,
    pub fake_choice: FakeChoice,
    pub overlap_scenario: OverlapScenario,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Section,
    AssetChoice,
    AssetMissing,
    OverlapPatternLength,
    Packet(PacketError),
    Fake(FakeError),
    Split(SplitError),
}

/// Создаёт тестовый кандидат: явно выбранная TCP-секция, fake-файл и гипотеза
/// о seqovl. `assets` предоставляет временные тестовые шаблоны и не читает
/// файлы сам. Вызов НЕ проверяет совпадение домена, установление соединения,
/// negotiated options, отбор секций или принадлежность пакета процессу.
/// ID=0 моделируется для fake, не для split: семантика e1 для всей пачки ещё
/// не доказана. Защита активного запуска и UDP не изменяются.
pub fn tcp_candidate<'a>(
    plan: &Uz1Plan,
    section_index: usize,
    raw: &[u8],
    choice: FakeChoice,
    overlap_scenario: OverlapScenario,
    assets: impl Fn(Asset) -> Option<&'a [u8]>,
) -> Result<Candidate, Error> {
    let section = plan.sections.get(section_index).ok_or(Error::Section)?;
    if section.protocol != Protocol::Tcp
        || !section.selected_hostlist
        || !section.fake
        || !section.multisplit
        || !section.fooling_ts
        || section.repeats == 0
        || section.repeats > 32
    {
        return Err(Error::Section);
    }
    let parsed = parse_ip(raw).map_err(Error::Packet)?;
    if parsed.protocol != PacketProtocol::Tcp || !section.ports.contains(&parsed.destination_port) {
        return Err(Error::Section);
    }
    let (choices, selected, cycle) = match choice {
        FakeChoice::Tls(asset) => (&section.fake_tls, asset, false),
        FakeChoice::Http(asset) => (&section.fake_http, asset, false),
        FakeChoice::TlsCycleFrom(asset) => (&section.fake_tls, asset, true),
        FakeChoice::HttpCycleFrom(asset) => (&section.fake_http, asset, true),
    };
    let start = choices
        .iter()
        .position(|&item| item == selected)
        .ok_or(Error::AssetChoice)?;
    let mut fakes = Vec::with_capacity(section.repeats as usize);
    for i in 0..section.repeats as usize {
        let asset = choices[if cycle {
            (start + i) % choices.len()
        } else {
            start
        }];
        let fake_payload = assets(asset).ok_or(Error::AssetMissing)?;
        let fake = synthetic_uz1_fake::fake_fixture(raw, fake_payload, section.ip_id_zero)
            .map_err(Error::Fake)?;
        fakes.push(Part::Fake(fake));
    }
    let split_pos = section.split_pos.ok_or(Error::Section)?;
    let tcp = parsed.tcp.ok_or(Error::Section)?;
    let mut segments = if tcp.options.is_empty() {
        synthetic_split::split_fixture(raw, &[split_pos])
    } else {
        synthetic_split::split_timestamp_fixture(raw, &[split_pos])
    }
    .map_err(Error::Split)?;
    if overlap_scenario == OverlapScenario::ExperimentalPrefix {
        let pattern =
            assets(section.overlap_pattern.ok_or(Error::Section)?).ok_or(Error::AssetMissing)?;
        if Some(pattern.len()) != section.seq_overlap {
            return Err(Error::OverlapPatternLength);
        }
        segments[0] = synthetic_split::prepend_overlap_fixture(&segments[0], pattern)
            .map_err(Error::Split)?;
    }
    let mut parts = Vec::with_capacity(section.repeats as usize + segments.len());
    parts.extend(fakes);
    parts.extend(segments.into_iter().map(Part::Segment));
    Ok(Candidate {
        parts,
        section_index,
        fake_choice: choice,
        overlap_scenario,
    })
}
