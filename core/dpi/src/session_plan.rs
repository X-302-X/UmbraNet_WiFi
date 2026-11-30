//! Неизменяемый снимок целей для будущего активного запуска.
//! Подготовка не открывает WinDivert и не подтверждает принадлежность пакетов.
use std::collections::{BTreeMap, BTreeSet};

use crate::autohostlist::AutoHostList;
use crate::engine::Engine;
use crate::selection::Snapshot;
use crate::strategy::{Action, Strategy};
use crate::traffic::filter::{HostList, IpSet};

#[derive(Debug, Clone)]
pub struct SessionPlan {
    snapshot: Snapshot,
    domains: HostList,
}

impl SessionPlan {
    /// Принимает только снимок, созданный Store на основе проверенного каталога.
    pub(crate) fn from_snapshot(snapshot: Snapshot) -> Result<Self, String> {
        if snapshot.domains.is_empty()
            && snapshot.manual_processes.is_empty()
            && snapshot.service_processes.values().all(BTreeSet::is_empty)
        {
            return Err("Выберите хотя бы один сервис, домен или процесс".into());
        }
        // Strategy имеет публичные поля: повторно валидируем даже ручные экземпляры.
        let encoded = serde_json::to_string(&snapshot.strategy).map_err(|e| e.to_string())?;
        Strategy::from_json(&encoded)?;
        let domains = HostList::from_lines(snapshot.domains.iter().map(String::as_str));
        Ok(Self { snapshot, domains })
    }

    pub fn strategy(&self) -> &Strategy {
        &self.snapshot.strategy
    }
    pub fn domains(&self) -> &BTreeSet<String> {
        &self.snapshot.domains
    }
    pub fn services(&self) -> &BTreeSet<String> {
        &self.snapshot.services
    }
    pub fn manual_domains(&self) -> &BTreeSet<String> {
        &self.snapshot.manual_domains
    }
    pub fn manual_processes(&self) -> &BTreeSet<String> {
        &self.snapshot.manual_processes
    }
    pub fn service_processes(&self) -> &BTreeMap<String, BTreeSet<String>> {
        &self.snapshot.service_processes
    }
    pub fn matches_domain(&self, hostname: &str) -> bool {
        self.domains.matches(hostname)
    }

    /// Предварительный результат для синтетической модели TCP, не разрешение
    /// изменять пакеты: события и token сами не подтверждают подлинность трафика.
    /// Совпадение по процессу здесь намеренно не поддерживается.
    pub fn offline_tcp_candidate(
        &self,
        connections: &mut crate::traffic::connections::Connections,
        key: &crate::flow::tracker::FlowKey,
        token: crate::traffic::connections::Token,
        now: u64,
    ) -> Result<crate::traffic::classifier::Match, crate::traffic::connections::Error> {
        let evidence = connections.evidence(key, token, now)?;
        Ok(crate::traffic::classifier::classify(
            &self.snapshot,
            &evidence,
            None,
        ))
    }

    /// Совпадение только в офлайн-модели QUIC. FlowKey, CID и Initial AEAD
    /// не удостоверяют отправителя или процесс, поэтому это не разрешение
    /// изменять пакеты и не подключение модели к активному движку.
    pub fn offline_quic_candidate(
        &self,
        connections: &mut crate::traffic::quic_connections::Connections,
        key: &crate::flow::tracker::FlowKey,
        token: crate::traffic::quic_connections::Token,
        now: u64,
    ) -> Result<crate::traffic::classifier::Match, crate::traffic::quic_connections::Error> {
        connections.target_candidate(key, token, &self.snapshot, now)
    }

    /// Анализ исходной Uz1 в неизменяемом снимке. Не выбирает пересекающиеся
    /// секции и не даёт разрешения на выполнение или открытие драйвера.
    pub fn inspect_uz1(&self) -> Result<crate::uz1_plan::Uz1Plan, String> {
        match self.snapshot.strategy.actions.as_slice() {
            [Action::LegacyUz1 { profile }] => crate::uz1_plan::Uz1Plan::parse(profile),
            _ => Err("Выбранная стратегия не является исходной Uz1".into()),
        }
    }

    /// Неполный список известных неподдерживаемых случаев, не разрешение на запуск.
    /// Двигатель пока не умеет надёжно сопоставлять процессы или обрабатывать UDP.
    pub fn check_known_limits(&self) -> Result<(), String> {
        if self
            .snapshot
            .strategy
            .actions
            .iter()
            .any(|action| matches!(action, Action::LegacyUz1 { .. }))
        {
            return Err("Стратегия Uz1 сохранена, но её аргументы ещё не поддерживаются движком; запуск запрещён".into());
        }
        if self.snapshot.domains.is_empty() {
            return Err(
                "Пока требуется хотя бы один выбранный домен: привязка по процессу не готова"
                    .into(),
            );
        }
        if !self.snapshot.manual_processes.is_empty()
            || self
                .snapshot
                .service_processes
                .values()
                .any(|p| !p.is_empty())
        {
            return Err(
                "Обработка выбранных процессов пока не готова; снимок сохранён, запуск запрещён"
                    .into(),
            );
        }
        if self
            .snapshot
            .strategy
            .actions
            .iter()
            .any(|action| matches!(action, Action::UdpFake { .. }))
        {
            return Err(
                "Обработка UDP пока не готова; выбранную стратегию запустить нельзя".into(),
            );
        }
        Ok(())
    }

    /// Фильтр захвата не является разрешением изменять попавшие в него пакеты.
    /// До реализации UDP и привязки процессов отклоняем неподдерживаемый план.
    pub fn active_capture_filter(&self) -> Result<&'static str, String> {
        self.check_known_limits()?;
        Ok(crate::capture::ACTIVE_TCP_WEB)
    }

    /// Создание двигателя для будущей сессии. Не разрешает открытие канала:
    /// глобальный guard остаётся обязательным, пока не готов живой pipeline.
    pub fn make_guarded_engine(&self, auto: Option<AutoHostList>) -> Result<Engine, String> {
        crate::safety::active_start_guard().map_err(str::to_string)?;
        self.make_offline_engine(auto)
    }

    /// Только для синтетических офлайн-проверок. Engine остаётся изменяемым и
    /// его публичные низкоуровневые методы сами по себе не защищены guard.
    /// Успех этой функции НЕ означает, что сетевой запуск безопасен.
    pub fn make_offline_engine(&self, auto: Option<AutoHostList>) -> Result<Engine, String> {
        self.check_known_limits()?;
        Ok(Engine::with_autohostlist(
            self.snapshot.strategy.clone(),
            self.domains.clone(),
            IpSet::default(),
            auto,
        ))
    }
}
