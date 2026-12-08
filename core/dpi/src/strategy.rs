use crate::traffic::application::{
    payload_allowed, payload_matches, validate_payload_filter, L7Payload,
};
use crate::traffic::desync::{auto_ttl, DesyncPlan, Fooling, SplitPos};
use serde::{Deserialize, Serialize};

impl Action {
    /// Фильтр `payload=` этого действия (zapret `payload=`), если задан.
    ///
    /// У `LuaDesync` поле `payload` — это байты кастомного payload, а не
    /// фильтр, поэтому там возвращается `None`.
    pub fn payload_filter(&self) -> Option<&str> {
        match self {
            Action::Fake { payload, .. }
            | Action::Split { payload, .. }
            | Action::Disorder { payload, .. }
            | Action::TlsRecordSplit { payload, .. }
            | Action::SeqOverlap { payload, .. }
            | Action::UdpFake { payload, .. }
            | Action::FakeDs { payload, .. } => payload.as_deref(),
            Action::PassThrough | Action::LegacyUz1 { .. } | Action::LuaDesync { .. } => None,
        }
    }
}

/// Позиция разреза TCP payload в JSON-конфигурации стратегии.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrategySplitPos {
    Offset(usize),
    Host,
    EndHost,
    Sld,
    Method,
    Mid,
}

/// Оригинальный формат профиля Uz1. Это сохранение исходных параметров,
/// а не их перевод в готовые действия движка. Никаких команд не выполняет.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyUz1 {
    pub id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub args: Vec<String>,
    pub hostlist: Vec<String>,
}

impl LegacyUz1 {
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.id != "uz1"
            || self.name.trim().is_empty()
            || !self.enabled
            || !self.hostlist.is_empty()
            || self.args.is_empty()
            || self.args.len() > 128
            || self
                .args
                .iter()
                .any(|arg| arg.is_empty() || arg.len() > 4096 || arg.contains('\0'))
        {
            return Err(
                "Неподдерживаемый профиль Uz1: требуется включённый профиль без встроенных целей"
                    .into(),
            );
        }
        Ok(())
    }
}

/// Метод маскировки (fooling) fake-пакета.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrategyFooling {
    Ttl(u8),
    AutoTtl {
        delta: u8,
        min: u8,
        max: u8,
    },
    BadSum,
    BadSeq(i32),
    Md5Sig,
    /// `tcp_ts=N`: прибавление N к TCP timestamp.
    /// В Flowseal 2.0.0 основной метод fooling, обычно `tcp_ts=-600000`.
    TcpTs(i32),
    /// Использование Lua-блоба для десинхронизации (как в zapret2).
    /// blob: имя файла в папке `lua/` (без .lua)
    /// args: аргументы для --lua-desync (порядок: блоб, функции, фулинг, повторения, payload)
    /// fooling: дополнительные методы фулинга (если не указаны в args)
    /// repeats: количество повторений (если не указано в args)
    /// payload: кастомный payload (если не указан в args)
    LuaDesync {
        blob: String,
        args: Vec<String>,
        fooling: Vec<StrategyFooling>,
        repeats: u8,
        payload: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    PassThrough,
    /// Только хранение старого формата; запуск и преобразование запрещены.
    LegacyUz1 {
        profile: LegacyUz1,
    },
    Fake {
        #[serde(default = "default_repeats")]
        repeats: u8,
        #[serde(default)]
        fooling: Vec<StrategyFooling>,
        /// Фильтр типов payload (zapret `payload=`): действует только когда
        /// классифицированный тип пакета входит в список. Нет поля —
        /// действие выполняется для любого типа (поведение без фильтра).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
    Split {
        positions: Vec<StrategySplitPos>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
    Disorder {
        positions: Vec<StrategySplitPos>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
    TlsRecordSplit {
        offset: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
    /// Перекрытие сегментов (seqovl). Сколько байт каждого следующего сегмента
    /// повторяют хвост предыдущего.
    SeqOverlap {
        bytes: usize,
        /// Образец вместо реальных байт (аналог split-seqovl-pattern).
        #[serde(default)]
        pattern: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
    UdpFake {
        #[serde(default = "default_udp_repeats")]
        repeats: u8,
        #[serde(default)]
        fooling: Vec<StrategyFooling>,
        /// Фильтр для UDP-пакетов: `quic_initial`, `discord_ip_discovery`,
        /// `stun` и т.п. Нет поля — берутся все пакеты, прошедшие шлюз
        /// детекта движка.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
    /// `fakedsplit` из zapret2: подделка перед каждой настоящей частью.
    ///
    /// Порядок: fake1 → real1 → fake1 → fake2 → real2 → fake2.
    /// `pos` — точка разреза (как в `Split`), `bytes` — seqovl,
    /// `pattern` — образец для поддельного содержимого.
    FakeDs {
        positions: Vec<StrategySplitPos>,
        #[serde(default)]
        bytes: usize,
        #[serde(default)]
        pattern: Option<String>,
        #[serde(default = "default_repeats")]
        repeats: u8,
        #[serde(default)]
        fooling: Vec<StrategyFooling>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
    /// Динамическая десинхронизация через Lua-движок (как в zapret2).
    /// Позволяет использовать blobs.lua и кастомные скрипты.
    LuaDesync {
        blob: String,
        args: Vec<String>,
        fooling: Vec<StrategyFooling>,
        repeats: u8,
        payload: Vec<u8>,
    },
}

fn default_repeats() -> u8 {
    1
}

fn default_udp_repeats() -> u8 {
    6
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Strategy {
    pub version: u32,
    pub id: String,
    pub name: String,
    pub actions: Vec<Action>,
}

impl Strategy {
    pub fn from_json(json: &str) -> Result<Self, String> {
        let strategy: Self = serde_json::from_str(json).map_err(|e| e.to_string())?;
        if strategy.version != 1
            || strategy.id.trim().is_empty()
            || strategy.name.trim().is_empty()
            || strategy.actions.is_empty()
        {
            return Err("Некорректная или неподдерживаемая стратегия".into());
        }
        if strategy
            .actions
            .iter()
            .any(|a| matches!(a, Action::LegacyUz1 { .. }))
        {
            match strategy.actions.as_slice() {
                [Action::LegacyUz1 { profile }]
                    if strategy.id == profile.id && strategy.name == profile.name =>
                {
                    profile.validate()?
                }
                _ => {
                    return Err(
                        "Старый профиль нельзя смешивать с действиями новой стратегии".into(),
                    )
                }
            }
        }
        // Ошибка в фильтре payload — уже при разборе, а не молчаливо
        // несовпадающий тип в рантайме.
        for action in &strategy.actions {
            if let Some(filter) = action.payload_filter() {
                validate_payload_filter(filter)?;
            }
        }
        Ok(strategy)
    }

    /// Загружает исходный JSON Uz1 без изменения его аргументов или подмены
    /// семантики. Остальные файлы разбираются только как обычные стратегии.
    pub fn from_profile_json(json: &str) -> Result<Self, String> {
        let value: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
        if value.get("args").is_none() {
            return Self::from_json(json);
        }
        // Повторно читаем исходную строку, чтобы serde не потерял повторные
        // ключи объекта при промежуточном разборе в Value.
        let profile: LegacyUz1 = serde_json::from_str(json).map_err(|e| e.to_string())?;
        profile.validate()?;
        Ok(Self {
            version: 1,
            id: profile.id.clone(),
            name: profile.name.clone(),
            actions: vec![Action::LegacyUz1 { profile }],
        })
    }

    pub fn is_legacy_uz1(&self) -> bool {
        matches!(self.actions.as_slice(), [Action::LegacyUz1 { .. }])
    }

    pub fn is_pass_through(&self) -> bool {
        self.actions.len() == 1 && self.actions[0] == Action::PassThrough
    }

    /// Преобразует действия стратегии в исполняемый `DesyncPlan` для порта.
    ///
    /// Для профилей Uz1 план собирается из секции, подходящей этому порту —
    /// раньше такие профили отвергались целиком.
    pub fn to_desync_plan_for_port(
        &self,
        server_ttl: Option<u8>,
        port: u16,
    ) -> Result<DesyncPlan, &'static str> {
        self.to_desync_plan_for_port_with_payload(server_ttl, port, L7Payload::Unknown)
    }

    /// `to_desync_plan_for_port` с классом payload: фильтры `payload=`
    /// применяются к действиям новой стратегии (legacy Uz1 своих фильтров
    /// не имеет и разбирается как раньше).
    pub fn to_desync_plan_for_port_with_payload(
        &self,
        server_ttl: Option<u8>,
        port: u16,
        payload: L7Payload,
    ) -> Result<DesyncPlan, &'static str> {
        if let Some(Action::LegacyUz1 { profile }) = self.actions.first() {
            let plan = crate::uz1_plan::Uz1Plan::parse(profile)
                .map_err(|_| "Не удалось разобрать аргументы Uz1")?;
            return plan
                .tcp_desync_plan(port)
                .ok_or("Для этого порта в Uz1 нет TCP-действий");
        }
        self.to_desync_plan_with_payload(server_ttl, payload)
    }

    /// Есть ли у профиля живое действие для этого TCP-порта.
    pub fn wants_tcp_port(&self, port: u16) -> bool {
        if let Some(Action::LegacyUz1 { profile }) = self.actions.first() {
            return crate::uz1_plan::Uz1Plan::parse(profile)
                .map(|plan| plan.has_tcp_actions(port))
                .unwrap_or(false);
        }
        true
    }

    /// Фильтр `payload=` для udp-fake-действия (zapret `udp_fake payload=`).
    pub fn udp_payload_filter(&self) -> Option<String> {
        for action in &self.actions {
            if let Action::UdpFake { payload, .. } = action {
                if let Some(filter) = payload {
                    return Some(filter.clone());
                }
            }
        }
        None
    }

    /// Сколько TCP-действий отсеяно фильтром `payload=` для этого класса
    /// payload (для статистики `payload_filtered`).
    pub fn tcp_actions_filtered(&self, payload: L7Payload) -> usize {
        self.actions
            .iter()
            .filter(|a| {
                !matches!(a, Action::UdpFake { .. })
                    && matches!(a.payload_filter(), Some(f) if !payload_matches(f, payload))
            })
            .count()
    }

    /// Преобразует действия стратегии в исполняемый `DesyncPlan` без
    /// контекста payload: фильтры `payload=` трактуются как `unknown`.
    pub fn to_desync_plan(&self, server_ttl: Option<u8>) -> Result<DesyncPlan, &'static str> {
        self.to_desync_plan_with_payload(server_ttl, L7Payload::Unknown)
    }

    /// `to_desync_plan` с классом payload потока: действия, чей фильтр
    /// `payload=` не совпал с классом, пропускаются (semantics zapret
    /// `payload=`).
    pub fn to_desync_plan_with_payload(
        &self,
        server_ttl: Option<u8>,
        payload: L7Payload,
    ) -> Result<DesyncPlan, &'static str> {
        if self
            .actions
            .iter()
            .any(|a| matches!(a, Action::LegacyUz1 { .. }))
        {
            // Плана без порта для Uz1 не существует: его секции привязаны к
            // портам. Живой путь использует `to_desync_plan_for_port`.
            return Err("Для Uz1 нужен порт: используйте to_desync_plan_for_port");
        }
        let mut plan = DesyncPlan {
            splits: Vec::new(),
            disorder: false,
            fake: false,
            fake_repeats: 1,
            fooling: Vec::new(),
            fake_payload: Vec::new(),
            tls_record_split: None,
            seq_overlap: None,
            overlap_pattern: Vec::new(),
            ip_id_zero: false,
            fake_each_part: false,
        };
        for action in &self.actions {
            if !payload_allowed(action.payload_filter(), Some(payload)) {
                // Фильтр payload не совпал с классом потока — действие не
                // участвует в этой сессии.
                continue;
            }
            match action {
                Action::PassThrough | Action::LegacyUz1 { .. } => {}
                Action::Fake {
                    repeats, fooling, ..
                } => {
                    plan.fake = true;
                    plan.fake_repeats = (*repeats).max(1);
                    for f in fooling {
                        let mapped = match *f {
                            StrategyFooling::Ttl(t) => Fooling::Ttl(t),
                            StrategyFooling::AutoTtl { delta, min, max } => {
                                let ttl = server_ttl
                                    .map(|st| auto_ttl(st, delta, min, max))
                                    .unwrap_or(min.max(1));
                                Fooling::Ttl(ttl)
                            }
                            StrategyFooling::BadSum => Fooling::BadSum,
                            StrategyFooling::BadSeq(d) => Fooling::BadSeq(d),
                            StrategyFooling::Md5Sig => Fooling::Md5Sig,
                            StrategyFooling::TcpTs(n) => Fooling::TcpTs(n),
                            StrategyFooling::LuaDesync { .. } => {
                                // LuaDesync обрабатывается отдельно в движке (engine.rs)
                                // Здесь оставляем базовый план для совместимости
                                Fooling::Ttl(1) // заглушка для плана, реальный вызов в engine
                            }
                        };
                        plan.fooling.push(mapped);
                    }
                }
                Action::Split { positions, .. } => {
                    for p in positions {
                        plan.splits.push(map_split_pos(p));
                    }
                }
                Action::Disorder { positions, .. } => {
                    plan.disorder = true;
                    for p in positions {
                        plan.splits.push(map_split_pos(p));
                    }
                }
                Action::TlsRecordSplit { offset, .. } => {
                    plan.tls_record_split = Some(*offset);
                }
                Action::FakeDs {
                    positions,
                    bytes,
                    pattern,
                    repeats,
                    fooling,
                    ..
                } => {
                    plan.fake_each_part = true;
                    plan.fake_repeats = (*repeats).max(1);
                    plan.seq_overlap = Some(*bytes);
                    plan.overlap_pattern = match pattern {
                        Some(name) if !name.is_empty() => {
                            crate::traffic::desync::load_overlap_pattern(name)
                        }
                        _ => Vec::new(),
                    };
                    for p in positions {
                        plan.splits.push(map_split_pos(p));
                    }
                    for f in fooling {
                        let mapped = match *f {
                            StrategyFooling::Ttl(t) => Fooling::Ttl(t),
                            StrategyFooling::AutoTtl { delta, min, max } => {
                                let ttl = server_ttl
                                    .map(|st| auto_ttl(st, delta, min, max))
                                    .unwrap_or(min.max(1));
                                Fooling::Ttl(ttl)
                            }
                            StrategyFooling::BadSum => Fooling::BadSum,
                            StrategyFooling::BadSeq(d) => Fooling::BadSeq(d),
                            StrategyFooling::Md5Sig => Fooling::Md5Sig,
                            StrategyFooling::TcpTs(n) => Fooling::TcpTs(n),
                            StrategyFooling::LuaDesync { .. } => Fooling::Ttl(1),
                        };
                        plan.fooling.push(mapped);
                    }
                }
                Action::SeqOverlap { bytes, pattern, .. } => {
                    plan.seq_overlap = Some(*bytes);
                    // Образец читается из папки ассетов по имени файла.
                    plan.overlap_pattern = match pattern {
                        Some(name) if !name.is_empty() => {
                            crate::traffic::desync::load_overlap_pattern(name)
                        }
                        _ => Vec::new(),
                    };
                }
                Action::UdpFake { .. } => {}
                Action::LuaDesync { .. } => {
                    // LuaDesync обрабатывается в engine.rs напрямую
                    plan.fake = true;
                    plan.fake_repeats = 1;
                    plan.fooling.push(Fooling::Ttl(1)); // заглушка
                }
            }
        }
        Ok(plan)
    }

    /// Параметры fake-пакетов для UDP (QUIC / Discord Voice).
    /// Возвращает `None`, если стратегия не содержит `udp_fake`.
    pub fn udp_fake(&self) -> Option<(u8, Vec<Fooling>)> {
        let mut result = None;
        for action in &self.actions {
            if let Action::UdpFake {
                repeats, fooling, ..
            } = action
            {
                let mapped = fooling
                    .iter()
                    .filter_map(|f| match *f {
                        StrategyFooling::Ttl(t) => Some(Fooling::Ttl(t)),
                        StrategyFooling::AutoTtl { min, .. } => Some(Fooling::Ttl(min.max(1))),
                        StrategyFooling::BadSum => Some(Fooling::BadSum),
                        // BadSeq/Md5Sig имеют смысл только для TCP.
                        StrategyFooling::TcpTs(n) => Some(Fooling::TcpTs(n)),
                        StrategyFooling::BadSeq(_) | StrategyFooling::Md5Sig => None,
                        // LuaDesync описывается отдельным действием Action::LuaDesync.
                        StrategyFooling::LuaDesync { .. } => None,
                    })
                    .collect();
                result = Some(((*repeats).max(1), mapped));
            }
            // UDP-путь для Lua-десинхронизации (zapret2, PR #18202).
            if let Action::LuaDesync { repeats, .. } = action {
                result = Some(((*repeats).max(1), vec![Fooling::Ttl(1)]));
            }
        }
        result
    }
}

fn map_split_pos(p: &StrategySplitPos) -> SplitPos {
    match *p {
        StrategySplitPos::Offset(o) => SplitPos::Offset(o),
        StrategySplitPos::Host => SplitPos::Host,
        StrategySplitPos::EndHost => SplitPos::EndHost,
        StrategySplitPos::Sld => SplitPos::Sld,
        StrategySplitPos::Method => SplitPos::Method,
        StrategySplitPos::Mid => SplitPos::Mid,
    }
}
