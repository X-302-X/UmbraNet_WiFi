//! ТОЛЬКО синтетическая офлайн-модель: маршрутизация -> QUIC -> цель ->
//! кандидат UDP-секции исходного Uz1. Не открывает сеть/WinDivert и не выдаёт
//! разрешений на отправку. Данные и направление предоставляются тестом.
//!
//! Решение относится исключительно к ТЕКУЩЕМУ пакету. Если ClientHello
//! разделён на несколько пакетов, предыдущие здесь не буферизуются и не
//! возвращаются — это не модель рабочего live pipeline и не поведение e1.
//! Источник обязан сообщить о пропусках через invalidate; криптография Initial
//! и совпадение имени не устанавливают личность отправителя, PID или доставку.
use super::{
    classifier::Match,
    offline_quic_router::{Direction, Error as RouterError, Observation, Router},
    quic_connections::Config,
    synthetic_uz1_udp::{self, Candidate, Error as CandidateError},
};
use crate::{
    session_plan::SessionPlan,
    uz1_plan::{Asset, Protocol, Uz1Plan},
};
use sha2::{Digest, Sha256};

// SHA-256 именно офлайн-копии шаблона из прежней установки пользователя.
// Само совпадение hash не удостоверяет автора и не подтверждает живую работу.
const GOOGLE_QUIC_SHA256: [u8; 32] = [
    0xf4, 0x58, 0x9c, 0x57, 0x74, 0x9f, 0x95, 0x6b, 0xb3, 0x05, 0x38, 0x19, 0x7a, 0x52, 0x1d, 0x70,
    0x05, 0xf8, 0xb0, 0xa8, 0x72, 0x3b, 0x47, 0x07, 0xe7, 0x24, 0x05, 0xe5, 0x1d, 0xda, 0xc5, 0x0a,
];
const GOOGLE_QUIC_LEN: usize = 1200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    UnsupportedPlan,
    UntrustedAsset,
    Router(RouterError),
    Candidate(CandidateError),
}

/// Общая строгая проверка секции и синтетического шаблона для обеих моделей.
pub(super) fn validate_setup(
    plan: &SessionPlan,
    google_quic: &[u8],
) -> Result<(Uz1Plan, usize), Error> {
    let uz1 = plan.inspect_uz1().map_err(|_| Error::UnsupportedPlan)?;
    let indices = uz1.matching_sections(Protocol::Udp, 443);
    let [section] = indices.as_slice() else {
        return Err(Error::UnsupportedPlan);
    };
    let rule = &uz1.sections[*section];
    if uz1.capture_udp_ports != [443]
        || rule.ports != [443]
        || rule.repeats != 11
        || rule.fake_quic != [Asset::GoogleQuic]
    {
        return Err(Error::UnsupportedPlan);
    }
    if google_quic.len() != GOOGLE_QUIC_LEN
        || Sha256::digest(google_quic).as_slice() != GOOGLE_QUIC_SHA256
    {
        return Err(Error::UntrustedAsset);
    }
    Ok((uz1, *section))
}

/// Один снимок выбранных целей и стратегии на всё время модели. Шаблон
/// фиксируется в памяти, не перечитывается и не подменяется между событиями.
pub struct Model {
    plan: SessionPlan,
    uz1: Uz1Plan,
    section: usize,
    asset: Vec<u8>,
    router: Router,
}
impl Model {
    /// Поддерживается строго одна UDP/443 секция с одним Google QUIC-шаблоном
    /// и 11 повторами, как в предоставленном Uz1. Перекрывающиеся секции или
    /// другая комбинация не выбираются автоматически. Шаблон сверяется с
    /// офлайн-копией из старой установки и дальше неизменяем для этой модели.
    pub fn new(plan: SessionPlan, config: Config, google_quic: &[u8]) -> Result<Self, Error> {
        let (uz1, section) = validate_setup(&plan, google_quic)?;
        Ok(Self {
            plan,
            uz1,
            section,
            asset: google_quic.to_vec(),
            router: Router::new(config),
        })
    }
    /// None означает отсутствие офлайн-кандидата, НЕ решение об отправке
    /// оригинального пакета. Candidate содержит искусственные байты в памяти.
    /// Не сохранять их как разрешение для следующих событий.
    pub fn observe(
        &mut self,
        raw: &[u8],
        direction: Direction,
        now: u64,
    ) -> Result<Option<Candidate>, Error> {
        let event = self
            .router
            .observe(raw, direction, now)
            .map_err(Error::Router)?;
        let Observation::Tracked { handle, .. } = event else {
            return Ok(None);
        };
        if direction != Direction::Outbound {
            return Ok(None);
        }
        if !matches!(
            self.router
                .candidate(&self.plan, &handle, now)
                .map_err(Error::Router)?,
            Match::Domain(_)
        ) {
            return Ok(None);
        }
        match synthetic_uz1_udp::udp_candidate(
            &self.uz1,
            self.section,
            raw,
            Asset::GoogleQuic,
            |asset| (asset == Asset::GoogleQuic).then_some(self.asset.as_slice()),
        ) {
            Ok(candidate) => Ok(Some(candidate)),
            Err(e) => {
                self.router.invalidate();
                Err(Error::Candidate(e))
            }
        }
    }
    /// Сообщение вызывающего о пропусках, сбоях или недостоверном источнике.
    /// Для новой сессии необходим новый Model.
    pub fn invalidate(&mut self) {
        self.router.invalidate();
    }
}
