use crate::traffic::application::{
    payload_allowed, payload_matches, validate_payload_filter, L7Payload,
};
use crate::traffic::desync::{auto_ttl, DesyncPlan, Fooling, SplitPos};
use serde::{Deserialize, Serialize};

impl Action {
    /// Фильтр `payload=` этого действия, если задан.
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
            | Action::FakeDs { payload, .. }
            | Action::HostFakeSplit { payload, .. }
            | Action::IpfragUdp { payload, .. } => payload.as_deref(),
            Action::PassThrough
            | Action::LegacyUz1 { .. }
            | Action::LuaDesync { .. }
            | Action::Syndata { .. }
            | Action::Oob { .. }
            | Action::SynackSplit { .. }
            | Action::QuicUpgrade { .. }
            | Action::WgFake { .. }
            | Action::Wssize { .. } => None,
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
    /// Использование Lua-блоба для десинхронизации (как в upstream).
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
        /// Фильтр типов payload (`payload=`): действует только когда
        /// классифицированный тип пакета входит в список. Нет поля —
        /// действие выполняется для любого типа (поведение без фильтра).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
        /// Подмена SNI во фальшивом TLS ClientHello (`sni=` в zapret2).
        /// Длина имени может отличаться: служебные поля длин пересчитываются.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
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
        /// Фейковый QUIC Initial из встроенного набора (`blob=quic_google`);
        /// подставляется вместо копии оригинала только для QUIC Initial.
        /// Неизвестное имя — ошибка разбора стратегии.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        blob: Option<String>,
    },
    /// quic_upgrade (Flowseal): перед исходящим QUIC v1 Initial отправляется
    /// фейковый QUIC v2 Long Header с теми же connection ID.
    QuicUpgrade {
        #[serde(default)]
        fooling: Vec<StrategyFooling>,
    },
    /// IP-фрагментация UDP-датаграммы (zapret2 `ipfrag`, `ipfrag_pos_udp`):
    /// оригинал делится на два IP-фрагмента по границе `pos` от начала
    /// UDP-заголовка. `pos` кратен 8 и не меньше 8. `disorder` — фрагменты
    /// в обратном порядке (как `ipfrag_disorder`).
    IpfragUdp {
        #[serde(default = "default_ipfrag_pos_udp")]
        pos: usize,
        #[serde(default)]
        disorder: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
    /// wg_fake: decoy «WG handshake initiation» перед настоящим исходящим
    /// handshake (zapret2 `filter-l7=wireguard`). Fooling по умолчанию НЕТ:
    /// decoy должен дойти до DPI (ttl/badsum убьёт его раньше DPI).
    WgFake {
        #[serde(default = "default_udp_repeats")]
        repeats: u8,
        #[serde(default)]
        fooling: Vec<StrategyFooling>,
    },
    /// wssize: принудительное занижение TCP receive window и множителя
    /// window scale исходящих пакетов (аналог `wssize` в zapret2). Сервер
    /// вынужден слать мелкие сегменты, пока DPI inspecting отвечает, —
    /// способ для очень слабых соединений, медленный по природе.
    ///
    /// Движок применяет действие только к потокам, чей адрес сервера уже
    /// связан с доменом из hostlist (см. движок): первый «холодный» SYN
    /// не изменяется. Занижение заканчивается при первом входящем пакете
    /// с данными; дальше окно растёт по множителю `2^(scale-1)` на каждый
    /// чистый ACK (компенсация), пока не достигнет 65535.
    /// `wsize` — окно (1..=65535), `scale` — множитель (0..=14);
    /// увеличение масштаба блокируется, как в zapret2.
    Wssize {
        #[serde(default = "default_wssize")]
        wsize: u16,
        #[serde(default = "default_wssize_scale")]
        scale: u8,
    },
    /// `fakedsplit` (upstream-формат): подделка перед каждой настоящей частью.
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
        /// `fakeddisorder`: части в обратном порядке, seqovl на второй части.
        #[serde(default)]
        disorder: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
    /// Динамическая десинхронизация через Lua-движок (как в upstream).
    /// Позволяет использовать blobs.lua и кастомные скрипты.
    LuaDesync {
        blob: String,
        args: Vec<String>,
        fooling: Vec<StrategyFooling>,
        repeats: u8,
        payload: Vec<u8>,
    },
    /// Фаза 0: дописать данные в исходящий SYN (zapret2, `syndata`).
    /// Пустой `payload` — 16 нулевых байт, как в эталоне.
    Syndata {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        payload: Vec<u8>,
        #[serde(default)]
        fooling: Vec<StrategyFooling>,
    },
    /// OOB (zapret2): сдвиг seq на 1 в рукопожатии и вставка
    /// одного байта с флагом URG в первый исходящий пакет с данными.
    Oob {
        /// `b` (по умолчанию) | `e` | маркер (sld, host, offset:N, ...)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        urp: Option<String>,
        /// Байт OOB, по умолчанию 0x00.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        byte: Option<u8>,
    },
    /// Фаза 0 по входящему SYN-ACK: вместо него послать SYN, SYN+ACK
    /// или ACK+SYN (по явному включению, входящие пакеты по умолчанию
    /// не трогаются).
    SynackSplit {
        mode: SynackSplitMode,
    },
    /// `hostfakesplit` (zapret2): разрез по границам Host/SNI,
    /// фейковые hostname той же длины между настоящими частями.
    HostFakeSplit {
        /// Шаблон поддельного hostname (`host=www.google.com`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        /// Дополнительный разрез внутри hostname.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        midhost: Option<StrategySplitPos>,
        /// Разрез хвоста; половинки уходят в обратном порядке.
        /// `offset` = usize::MAX соответствует маркеру `-1`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        disorder_after: Option<StrategySplitPos>,
        #[serde(default)]
        nofake1: bool,
        #[serde(default)]
        nofake2: bool,
        #[serde(default = "default_repeats")]
        repeats: u8,
        #[serde(default)]
        fooling: Vec<StrategyFooling>,
        #[serde(default)]
        ip_id_zero: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
}

/// Режим `synack_split` (zapret2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SynackSplitMode {
    Syn,
    Synack,
    Acksyn,
}

fn default_repeats() -> u8 {
    1
}

fn default_udp_repeats() -> u8 {
    6
}

fn default_ipfrag_pos_udp() -> usize {
    8
}

fn default_wssize() -> u16 {
    1
}

fn default_wssize_scale() -> u8 {
    1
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
            if let Action::UdpFake {
                blob: Some(name), ..
            } = action
            {
                if crate::traffic::fakes::quic_blob(name).is_none() {
                    return Err(format!("Неизвестный встроенный блоб: {name}"));
                }
            }
            if let Action::IpfragUdp { pos, .. } = action {
                if *pos < 8 || pos % 8 != 0 || *pos > 9000 {
                    return Err("ipfrag_udp: pos должен быть кратен 8, в диапазоне 8..=9000".into());
                }
            }
            if let Action::WgFake { repeats, .. } = action {
                if *repeats > 32 {
                    return Err("wg_fake: repeats не больше 32".into());
                }
            }
            if let Action::Wssize { wsize, scale } = action {
                if *wsize == 0 {
                    return Err("wssize: wsize не меньше 1".into());
                }
                if *scale > 14 {
                    return Err("wssize: scale не больше 14".into());
                }
            }
            if let Action::Fake {
                sni: Some(name), ..
            } = action
            {
                validate_sni(name)?;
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

    /// Фильтр `payload=` для udp-fake-действия (`udp_fake payload=`).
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
                !matches!(a, Action::UdpFake { .. } | Action::IpfragUdp { .. })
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
    /// `payload=` не совпал с классом, пропускаются (семантика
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
            fake_each_part_reversed: false,
            host_fake_split: None,
            tls_sni: None,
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
                    repeats, fooling, sni, ..
                } => {
                    plan.fake = true;
                    plan.fake_repeats = (*repeats).max(1);
                    if plan.tls_sni.is_none() {
                        plan.tls_sni.clone_from(sni);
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
                    disorder,
                    ..
                } => {
                    plan.fake_each_part = true;
                    plan.fake_each_part_reversed = *disorder;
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
                Action::UdpFake { .. } | Action::QuicUpgrade { .. } => {}
                Action::IpfragUdp { .. } | Action::WgFake { .. } => {}
                // wssize исполняется движком отдельно (нужен учёт состояния
                // потока), в план этапа не входит.
                Action::Wssize { .. } => {}
                Action::LuaDesync { .. } => {
                    // LuaDesync обрабатывается в engine.rs напрямую
                    plan.fake = true;
                    plan.fake_repeats = 1;
                    plan.fooling.push(Fooling::Ttl(1)); // заглушка
                }
                Action::Syndata { .. } | Action::Oob { .. } | Action::SynackSplit { .. } => {
                    // Фаза 0: обрабатывается в engine.rs до построения плана
                }
                Action::HostFakeSplit {
                    host,
                    midhost,
                    disorder_after,
                    nofake1,
                    nofake2,
                    repeats,
                    fooling,
                    ip_id_zero,
                    ..
                } => {
                    plan.host_fake_split = Some(crate::traffic::desync::HostFakeSplitPlan {
                        host_template: host.clone(),
                        midhost: midhost.as_ref().map(map_split_pos),
                        disorder_after: disorder_after.as_ref().map(map_split_pos),
                        nofake1: *nofake1,
                        nofake2: *nofake2,
                    });
                    plan.fake_repeats = (*repeats).max(1);
                    plan.ip_id_zero = plan.ip_id_zero || *ip_id_zero;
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
            // UDP-путь для Lua-десинхронизации (upstream, PR #18202).
            if let Action::LuaDesync { repeats, .. } = action {
                result = Some(((*repeats).max(1), vec![Fooling::Ttl(1)]));
            }
        }
        result
    }

    /// Есть ли в стратегии хоть одно явное UDP-действие. Пока стратегия не
    /// упоминает UDP вообще, движок подставляет фейки по умолчанию
    /// (6 × ttl 3); явная конфигурация отключает этот скрытый дефолт.
    pub fn udp_explicitly_configured(&self) -> bool {
        self.actions.iter().any(|a| {
            matches!(
                a,
                Action::UdpFake { .. }
                    | Action::QuicUpgrade { .. }
                    | Action::IpfragUdp { .. }
                    | Action::WgFake { .. }
            )
        })
    }

    /// Имя встроенного QUIC-блоба для `udp_fake blob=...`, если задано.
    pub fn udp_fake_blob(&self) -> Option<String> {
        self.actions.iter().find_map(|action| match action {
            Action::UdpFake { blob, .. } => blob.clone(),
            _ => None,
        })
    }

    /// Fooling для действия `quic_upgrade`, если оно задано.
    pub fn quic_upgrade(&self) -> Option<Vec<Fooling>> {
        let mut result = None;
        for action in &self.actions {
            if let Action::QuicUpgrade { fooling } = action {
                let mapped = fooling
                    .iter()
                    .filter_map(|f| match *f {
                        StrategyFooling::Ttl(t) => Some(Fooling::Ttl(t)),
                        StrategyFooling::AutoTtl { min, .. } => Some(Fooling::Ttl(min.max(1))),
                        StrategyFooling::BadSum => Some(Fooling::BadSum),
                        StrategyFooling::TcpTs(n) => Some(Fooling::TcpTs(n)),
                        // BadSeq/Md5Sig имеют смысл только для TCP.
                        StrategyFooling::BadSeq(_) | StrategyFooling::Md5Sig => None,
                        StrategyFooling::LuaDesync { .. } => None,
                    })
                    .collect();
                // Без явного fooling пакет уходит с валидной контрольной суммой,
                // чтобы DPI гарантированно разобрал фейковый v2 заголовок.
                result = Some(mapped);
            }
        }
        result
    }

    /// (pos, disorder, payload-фильтр) для `ipfrag_udp`, если действие задано.
    pub fn ipfrag_udp(&self) -> Option<(usize, bool, Option<String>)> {
        self.actions.iter().find_map(|action| match action {
            Action::IpfragUdp {
                pos,
                disorder,
                payload,
            } => Some((*pos, *disorder, payload.clone())),
            _ => None,
        })
    }

    /// (wsize, scale) для `wssize`, если действие задано.
    pub fn wssize_config(&self) -> Option<(u16, u8)> {
        self.actions.iter().find_map(|action| match action {
            Action::Wssize { wsize, scale } => Some((*wsize, *scale)),
            _ => None,
        })
    }

    /// (repeats, fooling) для `wg_fake`, если действие задано.
    pub fn wg_fake(&self) -> Option<(u8, Vec<Fooling>)> {
        let mut result = None;
        for action in &self.actions {
            if let Action::WgFake { repeats, fooling } = action {
                let mapped = fooling
                    .iter()
                    .filter_map(|f| match *f {
                        StrategyFooling::Ttl(t) => Some(Fooling::Ttl(t)),
                        StrategyFooling::AutoTtl { min, .. } => Some(Fooling::Ttl(min.max(1))),
                        StrategyFooling::BadSum => Some(Fooling::BadSum),
                        StrategyFooling::TcpTs(n) => Some(Fooling::TcpTs(n)),
                        StrategyFooling::BadSeq(_) | StrategyFooling::Md5Sig => None,
                        StrategyFooling::LuaDesync { .. } => None,
                    })
                    .collect();
                result = Some(((*repeats).max(1), mapped));
            }
        }
        result
    }
}

/// Имя хоста для `sni=` в fake TLS: как в DNS, без схемы и пути.
fn validate_sni(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 253 {
        return Err("fake sni: длина имени должна быть 1..=253".into());
    }
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(format!("fake sni: недопустимая часть имени: {label:?}"));
        }
    }
    Ok(())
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
