use crate::traffic::application::{
    payload_allowed, payload_matches, validate_payload_filter, L7Payload,
};
use crate::traffic::desync::{
    auto_ttl, load_pattern_blob, DesyncPlan, FakeGroupPlan, Fooling, SplitPos, TcpSegPlan,
    TlsModOptions,
};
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
            | Action::IpfragUdp { payload, .. }
            | Action::UdpLen { payload, .. }
            | Action::Multidisorder { payload, .. }
            | Action::TcpSeg { payload, .. }
            | Action::HttpDomcase { payload, .. }
            | Action::HttpHostcase { payload, .. }
            | Action::HttpMethodeol { payload, .. }
            | Action::HttpUnixeol { payload, .. }
            | Action::DhtDn { payload, .. } => payload.as_deref(),
            Action::PassThrough
            | Action::LegacyUz1 { .. }
            | Action::LuaDesync { .. }
            | Action::Syndata { .. }
            | Action::Oob { .. }
            | Action::SynackSplit { .. }
            | Action::Synack { .. }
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
    HostPlus(usize),
    HostMinus(usize),
    EndHost,
    EndHostPlus(usize),
    EndHostMinus(usize),
    Sld,
    SldPlus(usize),
    SldMinus(usize),
    /// Начало метки второго уровня (zapret2 `sld`).
    SldStart,
    /// `sld+N` в zapret2 (напр. `{"sld_start_plus":3}`).
    SldStartPlus(usize),
    SldStartMinus(usize),
    /// Середина метки второго уровня (zapret2 `midsld`).
    MidSld,
    /// `midsld+N` в zapret2 (напр. `{"midsld_plus":2}`).
    MidSldPlus(usize),
    MidSldMinus(usize),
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
    /// `tcp_ack=N`: сдвиг acknowledgment number fake-пакета
    /// (Flowseal ALT11: `tcp_ack=-66000` вместе с `bad_seq`).
    BadAck(i32),
    /// `ip_id=zero`: нулевой IPv4 ID fake-пакета/сегментов.
    IpIdZero,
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

/// `tls_mod` для fake-пакета (zapret2): модификации копии настоящего
/// ClientHello перед отправкой как fake. Настоящий пакет не меняется.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategyTlsMod {
    /// Случайные поля random и session id.
    #[serde(default)]
    pub rnd: bool,
    /// Session id скопировать из настоящего ClientHello (после rnd).
    #[serde(default)]
    pub dupsid: bool,
    /// Случайный SNI той же длины.
    #[serde(default)]
    pub rndsni: bool,
    /// Конкретный SNI для fake (`sni=`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// Увеличить длины так, будто настоящий payload — padding fake-записи.
    #[serde(default)]
    pub padencap: bool,
}

impl StrategyTlsMod {
    pub fn to_options(&self) -> TlsModOptions {
        TlsModOptions {
            rnd: self.rnd,
            dupsid: self.dupsid,
            rndsni: self.rndsni,
            sni: self.sni.clone(),
            padencap: self.padencap,
        }
    }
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
        /// `tls_mod` для fake-копии ClientHello (zapret2): rnd,
        /// dupsid, rndsni, sni=, padencap. Настоящий пакет не меняется.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls_mod: Option<StrategyTlsMod>,
        /// Именованный blob вместо копии настоящего payload
        /// (`fake:blob=zero4` в Flowseal ALT11): `zero4`, `stun`/`stun2`,
        /// файлы образцов или алиасы QUIC/ClientHello из реестра движка.
        /// Без поля fake копирует настоящий payload (как раньше).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        blob: Option<String>,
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
    /// `udplen` (zapret2): изменить длину исходящего UDP payload.
    /// `increment > 0` — дописать байты образца (пустой — нули);
    /// `< 0` — обрезать хвост, но не до нуля. `min`/`max` ограничивают
    /// исходную длину, на которую действие вообще применяется.
    UdpLen {
        #[serde(default = "default_udp_len_increment")]
        increment: i32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max: Option<usize>,
        /// Имя образца (`tls_clienthello_….bin`, `stun.bin`,
        /// `quic_google`…), циклически с `pattern_offset`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pattern: Option<String>,
        #[serde(default)]
        pattern_offset: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
    /// `multidisorder` (zapret2): разрезы + части в обратном порядке,
    /// перекрытие `seqovl` ставится на вторую часть исходного порядка
    /// (не на первую, как в обычном disorder+seqovl).
    Multidisorder {
        positions: Vec<StrategySplitPos>,
        /// Байт образца перед второй частью; 0 — без перекрытия.
        /// Применяется только если меньше первого разреза.
        #[serde(default)]
        seqovl: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pattern: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
    /// `tcpseg` (zapret2): перед настоящим пакетом отправить дубликат
    /// диапазона `[from, to)` отдельным сегментом, seq которого сдвинут
    /// на `from - seqovl`, с `seqovl` байтами образца в начале.
    TcpSeg {
        from: StrategySplitPos,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<StrategySplitPos>,
        #[serde(default)]
        seqovl: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pattern: Option<String>,
        #[serde(default)]
        fooling: Vec<StrategyFooling>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
    /// HTTP tamper (`http_domcase`): чередование регистра имени хоста.
    HttpDomcase {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
    /// HTTP tamper (`http_hostcase`): написание заголовка Host.
    HttpHostcase {
        /// Ровно 4 ASCII-символа, например `hOsT`.
        #[serde(default = "default_host_spell")]
        spell: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
    /// HTTP tamper (`http_methodeol`): CRLF в начало, минус 2 байта UA.
    /// Ставить последним из HTTP-модов.
    HttpMethodeol {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
    /// HTTP tamper (`http_unixeol`): CRLF → LF в заголовках, добивка UA.
    HttpUnixeol {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
    /// `synack` (zapret2, «TCB turnaround»): перед исходящим SYN ушёл
    /// дубль с флагом ACK. Через NAT не работает (предупреждение upstream).
    Synack {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
    /// `dht_dn` (zapret2): поддельный элемент словаря в начале DHT —
    /// сообщение начинается с `dN:`, а не с сигнатурных `d1:`/`d2:`.
    DhtDn {
        #[serde(default = "default_dht_dn")]
        dn: u32,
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

fn default_udp_len_increment() -> i32 {
    2
}

fn default_host_spell() -> String {
    "host".to_string()
}

fn default_dht_dn() -> u32 {
    3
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
            if let Action::Fake {
                tls_mod: Some(tm), ..
            } = action
            {
                if let Some(name) = &tm.sni {
                    validate_sni(name)?;
                }
            }
            if let Action::Fake {
                blob: Some(name), ..
            } = action
            {
                if name.is_empty() || load_pattern_blob(name).is_empty() {
                    return Err(format!("Неизвестный blob для fake: {name}"));
                }
            }
            if let Action::UdpLen {
                increment,
                min,
                max,
                pattern,
                ..
            } = action
            {
                if !(-1500..=1500).contains(increment) {
                    return Err("udp_len: increment должен быть в диапазоне -1500..=1500".into());
                }
                if let (Some(min), Some(max)) = (min, max) {
                    if min > max {
                        return Err("udp_len: min не может быть больше max".into());
                    }
                }
                if let Some(name) = pattern {
                    if !name.is_empty() && load_pattern_blob(name).is_empty() {
                        return Err(format!("Неизвестный образец для udp_len: {name}"));
                    }
                }
            }
            if let Action::Multidisorder {
                pattern: Some(name),
                ..
            } = action
            {
                if !name.is_empty() && load_pattern_blob(name).is_empty() {
                    return Err(format!("Неизвестный образец для multidisorder: {name}"));
                }
            }
            if let Action::TcpSeg {
                pattern: Some(name),
                ..
            } = action
            {
                if !name.is_empty() && load_pattern_blob(name).is_empty() {
                    return Err(format!("Неизвестный образец для tcp_seg: {name}"));
                }
            }
            if let Action::HttpHostcase { spell, .. } = action {
                if spell.len() != 4 || !spell.is_ascii() {
                    return Err("http_hostcase: spell должен быть ровно 4 ASCII-символа".into());
                }
            }
            if let Action::DhtDn { dn, .. } = action {
                if *dn == 0 || *dn > 99 {
                    return Err("dht_dn: dn должен быть в диапазоне 1..=99".into());
                }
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
                !matches!(
                    a,
                    Action::UdpFake { .. }
                        | Action::IpfragUdp { .. }
                        | Action::UdpLen { .. }
                        | Action::DhtDn { .. }
                )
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
            multidisorder: false,
            tls_mod: None,
            tcpseg: None,
            extra_fakes: Vec::new(),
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
                    repeats,
                    fooling,
                    sni,
                    tls_mod,
                    blob,
                    ..
                } => {
                    let mut mapped_fooling: Vec<Fooling> = Vec::new();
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
                            StrategyFooling::BadAck(d) => Fooling::BadAck(d),
                            StrategyFooling::IpIdZero => Fooling::IpIdZero,
                            StrategyFooling::Md5Sig => Fooling::Md5Sig,
                            StrategyFooling::TcpTs(n) => Fooling::TcpTs(n),
                            StrategyFooling::LuaDesync { .. } => {
                                // LuaDesync обрабатывается отдельно в движке (engine.rs)
                                // Здесь оставляем базовый план для совместимости
                                Fooling::Ttl(1) // заглушка для плана, реальный вызов в engine
                            }
                        };
                        if mapped == Fooling::IpIdZero {
                            // `ip_id=zero` у fake в Flowseal ALT11 относится
                            // и к настоящим сегментам multisplit.
                            plan.ip_id_zero = true;
                        }
                        mapped_fooling.push(mapped);
                    }
                    let payload = match blob {
                        Some(name) if !name.is_empty() => load_pattern_blob(name),
                        _ => Vec::new(),
                    };
                    let group_tls_mod = tls_mod.as_ref().map(|t| t.to_options());
                    if !plan.fake && plan.extra_fakes.is_empty() {
                        // Первый fake-инстанс — основная группа плана.
                        plan.fake = true;
                        plan.fake_repeats = (*repeats).max(1);
                        plan.fake_payload = payload;
                        plan.tls_sni.clone_from(sni);
                        plan.tls_mod = group_tls_mod;
                        plan.fooling.extend(mapped_fooling);
                    } else {
                        // Последующие — отдельные группы цепочки zapret2:
                        // раньше они перезаписывали repeats и молча теряли
                        // чужие blob/tls_mod.
                        plan.extra_fakes.push(FakeGroupPlan {
                            payload,
                            repeats: (*repeats).max(1),
                            fooling: mapped_fooling,
                            tls_mod: group_tls_mod,
                            sni: sni.clone(),
                        });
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
                            StrategyFooling::BadAck(d) => Fooling::BadAck(d),
                            StrategyFooling::IpIdZero => Fooling::IpIdZero,
                            StrategyFooling::Md5Sig => Fooling::Md5Sig,
                            StrategyFooling::TcpTs(n) => Fooling::TcpTs(n),
                            StrategyFooling::LuaDesync { .. } => Fooling::Ttl(1),
                        };
                        if mapped == Fooling::IpIdZero {
                            plan.ip_id_zero = true;
                        }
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
                Action::Multidisorder {
                    positions,
                    seqovl,
                    pattern,
                    ..
                } => {
                    plan.disorder = true;
                    plan.multidisorder = true;
                    if *seqovl > 0 {
                        plan.seq_overlap = Some(*seqovl);
                    }
                    plan.overlap_pattern = match pattern {
                        Some(name) if !name.is_empty() => load_pattern_blob(name),
                        _ => Vec::new(),
                    };
                    for p in positions {
                        plan.splits.push(map_split_pos(p));
                    }
                }
                Action::TcpSeg {
                    from,
                    to,
                    seqovl,
                    pattern,
                    fooling,
                    ..
                } => {
                    let mapped_fooling = fooling
                        .iter()
                        .filter_map(|f| match *f {
                            StrategyFooling::Ttl(t) => Some(Fooling::Ttl(t)),
                            StrategyFooling::AutoTtl { delta, min, max } => {
                                let ttl = server_ttl
                                    .map(|st| auto_ttl(st, delta, min, max))
                                    .unwrap_or(min.max(1));
                                Some(Fooling::Ttl(ttl))
                            }
                            StrategyFooling::BadSum => Some(Fooling::BadSum),
                            StrategyFooling::BadSeq(d) => Some(Fooling::BadSeq(d)),
                            StrategyFooling::BadAck(d) => Some(Fooling::BadAck(d)),
                            StrategyFooling::IpIdZero => Some(Fooling::IpIdZero),
                            StrategyFooling::Md5Sig => Some(Fooling::Md5Sig),
                            StrategyFooling::TcpTs(n) => Some(Fooling::TcpTs(n)),
                            StrategyFooling::LuaDesync { .. } => None,
                        })
                        .collect();
                    plan.tcpseg = Some(TcpSegPlan {
                        from: map_split_pos(from),
                        to: to.as_ref().map(map_split_pos),
                        seqovl: *seqovl,
                        pattern: match pattern {
                            Some(name) if !name.is_empty() => load_pattern_blob(name),
                            _ => Vec::new(),
                        },
                        fooling: mapped_fooling,
                    });
                }
                Action::UdpFake { .. } | Action::QuicUpgrade { .. } => {}
                // Исполняются движком отдельно от TCP-плана:
                // http-моды правят payload до плана, udp_len/dht_dn —
                // в UDP-ветке, synack — на исходящем SYN.
                Action::UdpLen { .. }
                | Action::DhtDn { .. }
                | Action::HttpDomcase { .. }
                | Action::HttpHostcase { .. }
                | Action::HttpMethodeol { .. }
                | Action::HttpUnixeol { .. }
                | Action::Synack { .. } => {}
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
                            StrategyFooling::BadAck(d) => Fooling::BadAck(d),
                            StrategyFooling::IpIdZero => Fooling::IpIdZero,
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
                        StrategyFooling::IpIdZero => Some(Fooling::IpIdZero),
                        StrategyFooling::BadSeq(_) | StrategyFooling::BadAck(_) | StrategyFooling::Md5Sig => None,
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
                    | Action::UdpLen { .. }
                    | Action::DhtDn { .. }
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
                        StrategyFooling::IpIdZero => Some(Fooling::IpIdZero),
                        StrategyFooling::BadSeq(_) | StrategyFooling::BadAck(_) | StrategyFooling::Md5Sig => None,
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
                        StrategyFooling::IpIdZero => Some(Fooling::IpIdZero),
                        StrategyFooling::BadSeq(_) | StrategyFooling::BadAck(_) | StrategyFooling::Md5Sig => None,
                        StrategyFooling::LuaDesync { .. } => None,
                    })
                    .collect();
                result = Some(((*repeats).max(1), mapped));
            }
        }
        result
    }

    /// Параметры `udp_len`, если действие задано:
    /// `(increment, min, max, pattern_bytes, pattern_offset, payload_filter)`.
    pub fn udp_len_config(
        &self,
    ) -> Option<(i32, Option<usize>, Option<usize>, Vec<u8>, usize, Option<String>)> {
        self.actions.iter().find_map(|action| match action {
            Action::UdpLen {
                increment,
                min,
                max,
                pattern,
                pattern_offset,
                payload,
            } => Some((
                *increment,
                *min,
                *max,
                match pattern {
                    Some(name) if !name.is_empty() => load_pattern_blob(name),
                    _ => Vec::new(),
                },
                *pattern_offset,
                payload.clone(),
            )),
            _ => None,
        })
    }

    /// Параметр `dht_dn` (dn, фильтр payload), если действие задано.
    pub fn dht_dn_config(&self) -> Option<(u32, Option<String>)> {
        self.actions.iter().find_map(|action| match action {
            Action::DhtDn { dn, payload } => Some((*dn, payload.clone())),
            _ => None,
        })
    }

    /// Включено ли действие `synack`.
    pub fn has_synack(&self) -> bool {
        self.actions
            .iter()
            .any(|a| matches!(a, Action::Synack { .. }))
    }

    /// Есть ли в стратегии хотя бы один HTTP-мод.
    pub fn has_http_mod(&self) -> bool {
        self.actions.iter().any(|a| {
            matches!(
                a,
                Action::HttpDomcase { .. }
                    | Action::HttpHostcase { .. }
                    | Action::HttpMethodeol { .. }
                    | Action::HttpUnixeol { .. }
            )
        })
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
        StrategySplitPos::HostPlus(n) => SplitPos::HostPlus(n),
        StrategySplitPos::HostMinus(n) => SplitPos::HostMinus(n),
        StrategySplitPos::EndHost => SplitPos::EndHost,
        StrategySplitPos::EndHostPlus(n) => SplitPos::EndHostPlus(n),
        StrategySplitPos::EndHostMinus(n) => SplitPos::EndHostMinus(n),
        StrategySplitPos::Sld => SplitPos::Sld,
        StrategySplitPos::SldPlus(n) => SplitPos::SldPlus(n),
        StrategySplitPos::SldMinus(n) => SplitPos::SldMinus(n),
        StrategySplitPos::SldStart => SplitPos::SldStart,
        StrategySplitPos::SldStartPlus(n) => SplitPos::SldStartPlus(n),
        StrategySplitPos::SldStartMinus(n) => SplitPos::SldStartMinus(n),
        StrategySplitPos::MidSld => SplitPos::MidSld,
        StrategySplitPos::MidSldPlus(n) => SplitPos::MidSldPlus(n),
        StrategySplitPos::MidSldMinus(n) => SplitPos::MidSldMinus(n),
        StrategySplitPos::Method => SplitPos::Method,
        StrategySplitPos::Mid => SplitPos::Mid,
    }
}
