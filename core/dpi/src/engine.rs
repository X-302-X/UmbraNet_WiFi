//! Активный цикл обработки трафика (Engine Loop):
//! связывает DivertChannel, HostList/IpSet, кэш server_ttl для AutoTtl,
//! TCP/TLS desync и UDP/QUIC/Discord desync.

use crate::autohostlist::{failure_kind, AutoHostList};
use crate::strategy::{Action, Strategy, StrategyFooling};
use crate::flow::tracker::{FlowKey, Transport};
use crate::traffic::application::{
    classify_tcp_payload, classify_udp_payload, inspect_tcp, payload_matches, Evidence,
};
use crate::traffic::desync::{
    add_tcp_acknowledgment, add_tcp_flag, add_tcp_sequence, apply_desync, apply_oob_byte,
    build_syndata_packet, clear_tcp_flag, resolve_split_positions, Fooling, SplitPos,
};
use crate::traffic::http_tamper;
use crate::traffic::udp_desync::{apply_udp_len, dht_tamper, is_dht, rebuild_udp_with_payload};
use crate::traffic::filter::{HostList, IpSet};
use crate::traffic::lua;
use crate::traffic::packet::{parse_ip, Protocol};
use crate::traffic::quic_tracker::{Observation, QuicTracker};
use crate::traffic::quic_upgrade;
use crate::traffic::udp_desync::{
    apply_udp_desync, build_fake_udp, is_discord_voice_or_stun, is_quic_initial,
};
use crate::traffic::wssize;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[cfg(all(windows, target_arch = "x86_64"))]
use std::io;
#[cfg(all(windows, target_arch = "x86_64"))]
use std::sync::atomic::AtomicBool;
#[cfg(all(windows, target_arch = "x86_64"))]
use std::sync::mpsc::Sender;

/// Ограничение кэша TTL, чтобы долгая сессия не росла бесконечно.
const MAX_TTL_ENTRIES: usize = 4096;

/// Сколько живёт запись «этот домен ушёл на этот адрес» для autohostlist.
const PENDING_TTL_SECS: u64 = 30;

/// Сколько живёт привязка «этот IP принадлежит выбранному домену».
///
/// Привязка появляется, когда через TCP-сессию с этим адресом прошёл
/// ClientHello/HTTP Host из hostlist. Именно она даёт право трогать UDP/QUIC
/// на этом адресе: сам по себе адрес назначения ничего не подтверждает,
/// но адрес, на который браузер уже отправил SNI нужного домена, — уже да.
const UDP_BINDING_TTL_SECS: u64 = 600;

/// Ограничение таблицы привязок адресов.
const MAX_UDP_BINDINGS: usize = 4096;

/// Сколько секунд держим в таблице поток с включённым OOB.
const OOB_FLOW_TTL_SECS: u64 = 180;

/// Сколько секунд держим scoped-привязку адреса для wssize.
const WS_BINDING_TTL_SECS: u64 = 600;

/// Сколько секунд держим в таблице поток с включённым wssize.
const WS_FLOW_TTL_SECS: u64 = 180;

/// Сколько OOB-потоков держим одновременно.
const MAX_OOB_FLOWS: usize = 4096;

/// Сколько доменов держим в отчёте для журнала.
const MAX_REPORTED_HOSTS: usize = 32;

/// Затрагивает ли план сам TCP-пакет.
///
/// `apply_desync` всегда пересчитывает контрольные суммы, поэтому план без
/// сплитов, фейка и TLS-разбиения нельзя применять: это изменило бы пакет,
/// который стратегия вообще не должна трогать.
/// Параметры UDP-фейков: пока стратегия не упоминает UDP вообще —
/// (6 × ttl 3). Явная конфигурация UDP (quic_upgrade, wg_fake, ipfrag_udp,
/// udp_fake) отключает скрытый дефолт: пользователь уже настроил UDP сам.
fn udp_desync_or_default(strategy: &Strategy) -> (u8, Vec<Fooling>) {
    match strategy.udp_fake() {
        Some(v) => v,
        None if strategy.udp_explicitly_configured() => (0, Vec::new()),
        None => (6, vec![Fooling::Ttl(3)]),
    }
}

fn plan_wants_tcp(plan: &crate::traffic::desync::DesyncPlan) -> bool {
    // `fake_repeats` по умолчанию равен 1 даже без fake-действия, поэтому
    // ориентируемся только на реальные признаки вмешательства.
    !plan.splits.is_empty()
        || plan.disorder
        || plan.fake
        || plan.tls_record_split.is_some()
        || plan.fake_each_part
        || plan.fake_each_part_reversed
        || plan.host_fake_split.is_some()
        || plan.multidisorder
        || plan.tcpseg.is_some()
}

fn parse_urp_marker(marker: &str) -> Option<SplitPos> {
    match marker {
        "sld" => Some(SplitPos::Sld),
        "host" => Some(SplitPos::Host),
        "endhost" | "end_host" => Some(SplitPos::EndHost),
        "method" => Some(SplitPos::Method),
        "mid" => Some(SplitPos::Mid),
        _ => marker
            .strip_prefix("offset:")
            .and_then(|v| v.parse::<usize>().ok())
            .map(SplitPos::Offset),
    }
}

/// Позиция вставки OOB-байта и значение urgent pointer (по zapret2 `oob`).
fn oob_position(payload: &[u8], urp: Option<&str>) -> (usize, u16) {
    match urp.map(str::trim) {
        None | Some("") | Some("b") => (0, 0),
        Some("e") => (payload.len(), (payload.len() as u16).wrapping_add(1)),
        Some(marker) => {
            let pos = parse_urp_marker(marker)
                .and_then(|m| resolve_split_positions(payload, &[m]).into_iter().next());
            match pos {
                Some(p) if p <= payload.len() => (p, (p as u16).wrapping_add(1)),
                _ => (0, 0),
            }
        }
    }
}

pub struct Engine {
    pub strategy: Strategy,
    pub hostlist: HostList,
    pub ipset: IpSet,
    pub auto: Option<AutoHostList>,
    udp_repeats: u8,
    udp_fooling: Vec<Fooling>,
    server_ttl: HashMap<IpAddr, u8>,
    /// (адрес назначения, порт) -> (домен, время) для реакции на RST.
    pending: HashMap<(IpAddr, u16), (String, std::time::Instant)>,
    /// Адреса, на которые ушёл домен из hostlist: разрешение трогать UDP.
    udp_bindings: HashMap<IpAddr, std::time::Instant>,
    /// Адреса, на которые ушёл scoped-домен (например, googlevideo.com):
    /// разрешение трогать wssize при заданном `wssize_scope`.
    ws_bindings: HashMap<IpAddr, std::time::Instant>,
    /// Если задан, wssize применяется только к потокам на адреса `ws_bindings`,
    /// а не ко всем адресам hostlist (режим «Медленный режим YouTube»).
    wssize_scope: Option<HostList>,
    /// Потоки с включённым `oob`: (src, sport, dst, dport) исходящий ориентир.
    oob_flows: HashMap<(IpAddr, u16, IpAddr, u16), (std::time::Instant, bool)>,
    /// Потоки с включённым `wssize`: то же ключевание, учёт окна и compensation.
    ws_flows: HashMap<(IpAddr, u16, IpAddr, u16), (std::time::Instant, wssize::WsFlow)>,
    /// Живые QUIC Initial потоки для SNI (hostlist) без TCP-связывания.
    quic_tracker: QuicTracker,
    /// Счётчики для журнала: сколько пакетов реально изменено.
    stats: EngineStats,
    /// Когда движок начал работу (для поля uptime).
    started_at: std::time::Instant,
}

/// Наблюдаемые счётчики работы движка (без содержимого трафика).
///
/// Все поля — числа, кроме `hosts`: это короткий список распознанных доменов,
/// чтобы после «Стоп» было видно, что именно сработало.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngineStats {
    /// Пакетов прошло через обработчик.
    pub seen: u64,
    /// TCP-пакетов, для которых построен и применён desync-план.
    pub tcp_desynced: u64,
    /// UDP-пакетов, для которых применён udp_desync.
    pub udp_desynced: u64,
    /// Доменов распознано по SNI/HTTP Host и сверено с hostlist.
    pub hosts_matched: u64,
    /// Сколько раз адрес получил право на UDP-обработку.
    pub udp_bindings: u64,
    /// Пакетов, изменённых по факту (сегменты и fake-копии без оригинала).
    pub packets_changed: u64,
    /// Сколько секунд движок работает.
    pub uptime_secs: u64,
    /// Уникальные домены, которые реально совпали с hostlist (не больше 32).
    pub hosts: Vec<String>,
    /// TCP-пакетов без распознанного домена (SNI/Host не найден).
    pub tcp_no_host: u64,
    /// TLS ClientHello с расширением ECH: имя назначения скрыто побайтово.
    pub tcp_ech: u64,
    /// TCP-пакетов, где домен распознан, но его нет в hostlist.
    pub tcp_host_miss: u64,
    /// TCP-пакетов, обработанных по запомненному адресу сервера (без SNI).
    pub tcp_by_address: u64,
    /// UDP-пакетов, отброшенных: адрес не привязан к домену из hostlist.
    pub udp_unbound: u64,
    /// Пакетов, где фильтр `payload=` отсеял хотя бы одно действие
    /// (TCP) или не совпал с udp_fake payload-фильтром (UDP).
    pub payload_filtered: u64,
    /// Исходящих QUIC Initial, по которым SNI совпал с hostlist.
    pub quic_sni_matched: u64,
    /// Исходящих QUIC Initial, по которым SNI распознан, но его нет в hostlist.
    pub quic_sni_miss: u64,
    /// Сколько раз таблица QUIC-потоков была заполнена (новые не отслеживались).
    pub quic_flows_full: u64,
    /// UDP-пакетов, заменённых парой IP-фрагментов (ipfrag_udp).
    pub ipfrag_applied: u64,
    /// Исходящих WG handshake initiation, перед которыми отправлены decoy.
    pub wg_faked: u64,
    /// Исходящих TCP-пакетов с заниженным окном или window scale (wssize).
    pub wssize_clamped: u64,
    /// Исходящих TCP-пакетов с компенсированно увеличенным окном (wssize).
    pub wssize_compensated: u64,
    /// Исходящих HTTP-пакетов, изменённых tamper-модами.
    pub http_tampered: u64,
    /// Исходящих UDP-пакетов, чья длина изменена `udp_len`.
    pub udp_len_applied: u64,
    /// Исходящих DHT-пакетов, изменённых `dht_dn`.
    pub dht_applied: u64,
    /// Исходящих SYN, перед которыми ушёл дубль SYN+ACK (`synack`).
    pub synack_sent: u64,
}

impl Engine {
    pub fn new(strategy: Strategy, hostlist: HostList, ipset: IpSet) -> Self {
        Self::with_autohostlist(strategy, hostlist, ipset, None)
    }

    pub fn with_autohostlist(
        strategy: Strategy,
        hostlist: HostList,
        ipset: IpSet,
        auto: Option<AutoHostList>,
    ) -> Self {
        let (udp_repeats, udp_fooling) = udp_desync_or_default(&strategy);
        Self {
            strategy,
            hostlist,
            ipset,
            auto,
            udp_repeats,
            udp_fooling,
            server_ttl: HashMap::new(),
            pending: HashMap::new(),
            udp_bindings: HashMap::new(),
            ws_bindings: HashMap::new(),
            wssize_scope: None,
            oob_flows: HashMap::new(),
            ws_flows: HashMap::new(),
            quic_tracker: QuicTracker::new(),
            stats: EngineStats::default(),
            started_at: std::time::Instant::now(),
        }
    }

    /// Снимок счётчиков (для интерфейса и журнала).
    pub fn stats(&self) -> EngineStats {
        let mut snapshot = self.stats.clone();
        snapshot.uptime_secs = self.started_at.elapsed().as_secs();
        snapshot
    }

    /// Домены, автоматически добавленные из-за сбоев.
    pub fn auto_domains(&self) -> Vec<String> {
        self.auto.as_ref().map(|a| a.domains()).unwrap_or_default()
    }

    pub fn clear_auto(&mut self) -> Result<(), String> {
        match &mut self.auto {
            Some(auto) => auto.clear(),
            None => Ok(()),
        }
    }

    fn host_allowed(&self, host: &str) -> bool {
        // Autohostlist не должна расширять явно выбранную область.
        self.hostlist.matches(host)
    }

    /// Пакет к адресу, куда ранее ушёл домен из hostlist. Нужен для соединений
    /// без SNI: браузер уже знает адрес и открывает сокет без имени в
    /// ClientHello — по имени такой пакет не опознать.
    fn address_allowed(&self, ip: IpAddr) -> bool {
        self.udp_target_bound(ip)
    }

    /// Заменяет активную стратегию без пересоздания движка.
    pub fn set_strategy(&mut self, strategy: Strategy) {
        let (repeats, fooling) = udp_desync_or_default(&strategy);
        self.strategy = strategy;
        self.udp_repeats = repeats;
        self.udp_fooling = fooling;
        self.server_ttl.clear();
        self.udp_bindings.clear();
        self.ws_flows.clear();
        self.quic_tracker.clear();
        self.ws_bindings.clear();
    }

    /// Ограничить wssize scoped-адресами (например, googlevideo.com).
    /// Вызывается до запуска движка; `None` — прежнее поведение (все адреса hostlist).
    pub fn set_wssize_scope(&mut self, scope: Option<HostList>) {
        self.wssize_scope = scope;
    }

    fn extract_ips(raw: &[u8]) -> Option<(IpAddr, IpAddr, u8)> {
        if raw.len() < 20 {
            return None;
        }
        match raw[0] >> 4 {
            4 => {
                let src = IpAddr::V4(Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]));
                let dst = IpAddr::V4(Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]));
                Some((src, dst, raw[8]))
            }
            6 if raw.len() >= 40 => {
                let mut s = [0u8; 16];
                let mut d = [0u8; 16];
                s.copy_from_slice(&raw[8..24]);
                d.copy_from_slice(&raw[24..40]);
                Some((
                    IpAddr::V6(Ipv6Addr::from(s)),
                    IpAddr::V6(Ipv6Addr::from(d)),
                    raw[7],
                ))
            }
            _ => None,
        }
    }

    fn remember_ttl(&mut self, ip: IpAddr, ttl: u8) {
        if self.server_ttl.len() >= MAX_TTL_ENTRIES && !self.server_ttl.contains_key(&ip) {
            self.server_ttl.clear();
        }
        self.server_ttl.insert(ip, ttl);
    }

    /// Запоминает, что на этот адрес ушёл домен из hostlist.
    ///
    /// Это единственное основание трогать UDP/QUIC: адрес назначения сам по
    /// себе не подтверждает сервис, а адрес, куда браузер отправил нужный SNI, —
    /// подтверждает.
    /// Адрес, куда ушёл домен из hostlist. Право трогать UDP **и** досылать
    /// TCP-пакеты без SNI к тому же серверу (статика, картинки, повторные
    /// соединения по уже известному адресу).
    fn bind_udp_target(&mut self, ip: IpAddr) {
        let now = std::time::Instant::now();
        self.udp_bindings
            .retain(|_, at| now.duration_since(*at).as_secs() <= UDP_BINDING_TTL_SECS);
        if self.udp_bindings.len() >= MAX_UDP_BINDINGS && !self.udp_bindings.contains_key(&ip) {
            self.udp_bindings.clear();
        }
        if self.udp_bindings.insert(ip, now).is_none() {
            self.stats.udp_bindings += 1;
        }
    }

    fn ws_target_bound(&self, ip: IpAddr) -> bool {
        match self.ws_bindings.get(&ip) {
            Some(at) => at.elapsed().as_secs() <= WS_BINDING_TTL_SECS,
            None => false,
        }
    }

    /// Запоминает, что на адрес ушёл домен из scoped-списка (wssize scope).
    fn bind_ws_target(&mut self, ip: IpAddr, host: &str) {
        let scoped = matches!(&self.wssize_scope, Some(scope) if scope.matches(host));
        if !scoped {
            return;
        }
        let now = std::time::Instant::now();
        self.ws_bindings
            .retain(|_, at| now.duration_since(*at).as_secs() <= WS_BINDING_TTL_SECS);
        if self.ws_bindings.len() >= MAX_UDP_BINDINGS && !self.ws_bindings.contains_key(&ip) {
            self.ws_bindings.clear();
        }
        self.ws_bindings.insert(ip, now);
    }

    /// Освежает привязку wssize по адресу, когда имя не распознано, но адрес
    /// уже связан (тот же повторяющийся доступ, что в bind_udp_target).
    fn refresh_ws_target(&mut self, ip: IpAddr) {
        if self.wssize_scope.is_some() && self.ws_bindings.contains_key(&ip) {
            self.ws_bindings.insert(ip, std::time::Instant::now());
        }
    }

    fn udp_target_bound(&self, ip: IpAddr) -> bool {
        match self.udp_bindings.get(&ip) {
            Some(at) => at.elapsed().as_secs() <= UDP_BINDING_TTL_SECS,
            None => false,
        }
    }

    /// Запоминает распознанный домен для отчёта (не больше 32).
    fn record_host(&mut self, host: &str) {
        if self.stats.hosts.len() < MAX_REPORTED_HOSTS
            && !self.stats.hosts.iter().any(|h| h == host)
        {
            self.stats.hosts.push(host.to_string());
        }
    }

    fn map_fooling_list(&self, fooling: &[StrategyFooling], sttl: Option<u8>) -> Vec<Fooling> {
        fooling
            .iter()
            .filter_map(|f| match *f {
                StrategyFooling::Ttl(t) => Some(Fooling::Ttl(t)),
                StrategyFooling::AutoTtl { delta, min, max } => {
                    let ttl = sttl
                        .map(|st| crate::traffic::desync::auto_ttl(st, delta, min, max))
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
            .collect()
    }

    /// Параметры `syndata` (payload, fooling), если действие включено.
    fn syndata_config(&self) -> Option<(Vec<u8>, Vec<Fooling>)> {
        for action in &self.strategy.actions {
            if let Action::Syndata { payload, fooling } = action {
                let sttl = None;
                return Some((payload.clone(), self.map_fooling_list(fooling, sttl)));
            }
        }
        None
    }

    /// Параметры `oob` (urp, байт), если действие включено.
    fn oob_config(&self) -> Option<(Option<String>, u8)> {
        for action in &self.strategy.actions {
            if let Action::Oob { urp, byte } = action {
                return Some((urp.clone(), byte.unwrap_or(0x00)));
            }
        }
        None
    }

    /// Режим `synack_split`, если действие включено.
    fn synack_split_mode(&self) -> Option<crate::strategy::SynackSplitMode> {
        for action in &self.strategy.actions {
            if let Action::SynackSplit { mode } = action {
                return Some(*mode);
            }
        }
        None
    }

    fn remember_oob_flow(&mut self, src: IpAddr, sport: u16, dst: IpAddr, dport: u16, data_sent: bool) {
        let now = std::time::Instant::now();
        self.oob_flows
            .retain(|_, (at, _)| now.duration_since(*at).as_secs() <= OOB_FLOW_TTL_SECS);
        let key = (src, sport, dst, dport);
        if self.oob_flows.len() >= MAX_OOB_FLOWS && !self.oob_flows.contains_key(&key) {
            self.oob_flows.clear();
        }
        self.oob_flows.insert(key, (now, data_sent));
    }

    fn prune_oob_flows(&mut self) {
        let now = std::time::Instant::now();
        self.oob_flows
            .retain(|_, (at, _)| now.duration_since(*at).as_secs() <= OOB_FLOW_TTL_SECS);
    }

    fn prune_ws_flows(&mut self) {
        let now = std::time::Instant::now();
        self.ws_flows
            .retain(|_, (at, _)| now.duration_since(*at).as_secs() <= WS_FLOW_TTL_SECS);
    }

    /// Ключ исходящего TCP-потока, как в `oob_flows`.
    fn ws_key(parsed: &crate::traffic::packet::Packet<'_>) -> (IpAddr, u16, IpAddr, u16) {
        (
            parsed.source,
            parsed.source_port,
            parsed.destination,
            parsed.destination_port,
        )
    }

    /// wssize: занижение окна исходящего TCP-потока к уже связанному адресу.
    ///
    /// Применяется только после того, как на адрес ушёл выбранный домен
    /// (та же привязка, что и для UDP), — «холодный» первый SYN не меняется.
    /// Возвращает изменённый пакет или `None`, если трогать нечего.
    fn wssize_outgoing(
        &mut self,
        raw: &[u8],
        parsed: &crate::traffic::packet::Packet<'_>,
    ) -> Option<Vec<u8>> {
        let (wsize, scale) = self.strategy.wssize_config()?;
        if !self.address_allowed(parsed.destination) {
            return None;
        }
        if self.wssize_scope.is_some() && !self.ws_target_bound(parsed.destination) {
            return None;
        }
        let tcp = parsed.tcp.as_ref()?;
        self.prune_ws_flows();
        let key = Self::ws_key(parsed);
        // RST/FIN завершают учёт потока.
        if tcp.flags & 0x05 != 0 {
            self.ws_flows.remove(&key);
            return None;
        }
        let syn = tcp.flags & 0x3f == 0x02;
        let now = std::time::Instant::now();
        if syn {
            let clamp = wssize::clamp_syn(raw, wsize, scale)?;
            self.ws_flows.insert(
                key,
                (
                    now,
                    wssize::WsFlow {
                        syn_scale: clamp.syn_scale,
                        past_data: false,
                        cutoff: false,
                    },
                ),
            );
            if clamp.packet != raw {
                self.stats.wssize_clamped += 1;
            }
            return Some(clamp.packet);
        }
        let (at, mut state) = self.ws_flows.get(&key).copied()?;
        if state.cutoff {
            // Окно растёт только после первого исходящего пакета с данными,
            // с множителем 2^(scale-1), потолок 65535 (как в wssize-compensate).
            if state.past_data {
                if let Some(orig) = state.syn_scale {
                    if orig > 1 {
                        let mult = 1u32 << (orig - 1);
                        if let Some(packet) = wssize::compensate_window(raw, mult) {
                            self.stats.wssize_compensated += 1;
                            return Some(packet);
                        }
                    }
                }
            }
            return None;
        }
        if !parsed.payload.is_empty() {
            state.past_data = true;
            self.ws_flows.insert(key, (at, state));
        }
        match wssize::clamp_window(raw, wsize) {
            Some(packet) => {
                self.stats.wssize_clamped += 1;
                Some(packet)
            }
            None => None,
        }
    }

    /// Первый входящий пакет с данными снимает занижение с потока (wssize cutoff).
    fn wssize_incoming(&mut self, parsed: &crate::traffic::packet::Packet<'_>) {
        if parsed.protocol != Protocol::Tcp {
            return;
        }
        let Some(tcp) = parsed.tcp.as_ref() else {
            return;
        };
        // Во входящем пакете src/dst перевёрнуты относительно исходящей записи.
        let key = (
            parsed.destination,
            parsed.destination_port,
            parsed.source,
            parsed.source_port,
        );
        if tcp.flags & 0x05 != 0 {
            self.ws_flows.remove(&key);
            return;
        }
        if parsed.payload.is_empty() {
            return;
        }
        if let Some((_, state)) = self.ws_flows.get_mut(&key) {
            state.cutoff = true;
        }
    }

    /// Обрабатывает один перехваченный IP-пакет.
    /// Возвращает список пакетов для отправки обратно в сеть.
    pub fn process_packet(&mut self, raw: &[u8], outbound: bool) -> Vec<Vec<u8>> {
        self.stats.seen += 1;
        let Some((src_ip, dst_ip, ttl)) = Self::extract_ips(raw) else {
            return vec![raw.to_vec()];
        };

        // На входящих пакетах запоминаем TTL сервера для AutoTtl
        // и ловим RST, чтобы пополнить autohostlist.
        if !outbound {
            if !self.strategy.is_pass_through() {
                // synack_split: входящий SYN-ACK заменяем разобранными частями.
                if let Some(mode) = self.synack_split_mode() {
                    if let Ok(parsed) = parse_ip(raw) {
                        let is_syn_ack = parsed.protocol == Protocol::Tcp
                            && parsed
                                .tcp
                                .map(|tcp| tcp.flags & 0x3f == 0x12)
                                .unwrap_or(false)
                            && parsed.payload.is_empty();
                        if is_syn_ack {
                            let mut out = Vec::with_capacity(2);
                            match mode {
                                crate::strategy::SynackSplitMode::Syn => {
                                    if let Ok(p) = clear_tcp_flag(raw, 0x10) {
                                        out.push(p);
                                    }
                                }
                                crate::strategy::SynackSplitMode::Synack => {
                                    if let Ok(p) = clear_tcp_flag(raw, 0x10) {
                                        out.push(p);
                                    }
                                    if let Ok(p) = clear_tcp_flag(raw, 0x02) {
                                        out.push(p);
                                    }
                                }
                                crate::strategy::SynackSplitMode::Acksyn => {
                                    if let Ok(p) = clear_tcp_flag(raw, 0x02) {
                                        out.push(p);
                                    }
                                    if let Ok(p) = clear_tcp_flag(raw, 0x10) {
                                        out.push(p);
                                    }
                                }
                            }
                            if !out.is_empty() {
                                self.stats.tcp_desynced += 1;
                                self.stats.packets_changed += out.len() as u64;
                                return out;
                            }
                        }
                    }
                }
                // oob: номер подтверждения входящего пакета сдвигается на 1,
                // чтобы клиентский стек увидел согласованное окно.
                if let Ok(parsed) = parse_ip(raw) {
                    if parsed.protocol == Protocol::Tcp {
                        let key = (
                            parsed.destination,
                            parsed.destination_port,
                            parsed.source,
                            parsed.source_port,
                        );
                        if let Some((at, _)) = self.oob_flows.get(&key).copied() {
                            if at.elapsed().as_secs() <= OOB_FLOW_TTL_SECS {
                                if let Ok(shifted) = add_tcp_acknowledgment(raw, 1) {
                                    self.stats.packets_changed += 1;
                                    return vec![shifted];
                                }
                            }
                        }
                    }
                }
            }
            if let Ok(p) = parse_ip(raw) {
                self.wssize_incoming(&p);
            }
            self.remember_ttl(src_ip, ttl);
            if let Ok(parsed) = parse_ip(raw) {
                if failure_kind(raw).is_some() {
                    // Ключ — адрес сервера и его порт (у входящего source_port = 443).
                    let key = (src_ip, parsed.source_port);
                    if let Some((host, at)) = self.pending.get(&key) {
                        if at.elapsed().as_secs() <= PENDING_TTL_SECS {
                            if let Some(auto) = &mut self.auto {
                                auto.record(host);
                            }
                        }
                    }
                }
            }
            return vec![raw.to_vec()];
        }

        if self.strategy.is_pass_through() {
            return vec![raw.to_vec()];
        }

        let Ok(parsed) = parse_ip(raw) else {
            return vec![raw.to_vec()];
        };

        // Чистка устаревших записей OOB-потоков.
        let now = std::time::Instant::now();
        self.oob_flows
            .retain(|_, (at, _)| now.duration_since(*at).as_secs() <= OOB_FLOW_TTL_SECS);

        // wssize: занижение окна для потоков к связанным адресам.
        let ws_packet = self.wssize_outgoing(raw, &parsed);
        let raw: &[u8] = match &ws_packet {
            Some(packet) => packet.as_slice(),
            None => raw,
        };

        // Фаза 0 (SYN): syndata и oob должны увидеть SYN до всего остального.
        if parsed.protocol == Protocol::Tcp {
            let tcp_flags = parsed.tcp.map(|tcp| tcp.flags).unwrap_or(0);
            let syn_only = tcp_flags & 0x3f == 0x02;
            if syn_only {
                // synack: дубль SYN+ACK перед настоящим SYN (TCB turnaround).
                let synack_copy = if self.strategy.has_synack() {
                    add_tcp_flag(raw, 0x10).ok()
                } else {
                    None
                };
                let syndata = self.syndata_config();
                let oob = self.oob_config();
                if syndata.is_some() || oob.is_some() {
                    let mut packet = raw.to_vec();
                    let mut failed = false;
                    if let Some((blob, fooling)) = syndata {
                        match build_syndata_packet(&packet, &blob, &fooling) {
                            Ok(p) => packet = p,
                            Err(_) => failed = true,
                        }
                    }
                    if !failed && oob.is_some() {
                        match add_tcp_sequence(&packet, -1) {
                            Ok(p) => packet = p,
                            Err(_) => failed = true,
                        }
                        self.remember_oob_flow(src_ip, parsed.source_port, dst_ip, parsed.destination_port, false);
                    }
                    self.stats.tcp_desynced += 1;
                    if failed {
                        return vec![raw.to_vec()];
                    }
                    self.stats.packets_changed += 1;
                    if let Some(copy) = synack_copy {
                        self.stats.synack_sent += 1;
                        return vec![copy, packet];
                    }
                    return vec![packet];
                }
                if let Some(copy) = synack_copy {
                    self.stats.synack_sent += 1;
                    self.stats.tcp_desynced += 1;
                    self.stats.packets_changed += 1;
                    return vec![copy, raw.to_vec()];
                }
            }
            // oob: первый пакет потока после SYN — сдвиг seq, а при наличии
            // данных — вставка OOB-байта. Следующие пакеты не трогаем.
            if let Some((urp, byte)) = self.oob_config() {
                let key = (src_ip, parsed.source_port, dst_ip, parsed.destination_port);
                self.prune_oob_flows();
                if let Some((at, data_sent)) = self.oob_flows.get(&key).copied() {
                    if at.elapsed().as_secs() <= OOB_FLOW_TTL_SECS && !data_sent {
                        let mut packet = match add_tcp_sequence(raw, -1) {
                            Ok(p) => p,
                            Err(_) => return vec![raw.to_vec()],
                        };
                        if !parsed.payload.is_empty() {
                            let (insert_at, urgent_pointer) =
                                oob_position(parsed.payload, urp.as_deref());
                            match apply_oob_byte(&packet, insert_at, byte, urgent_pointer) {
                                Ok(p) => packet = p,
                                Err(_) => return vec![raw.to_vec()],
                            }
                            self.oob_flows.insert(key, (at, true));
                        }
                        self.stats.tcp_desynced += 1;
                        self.stats.packets_changed += 1;
                        return vec![packet];
                    }
                }
            }
        }

        if parsed.payload.is_empty() {
            return vec![raw.to_vec()];
        }

        match parsed.protocol {
            Protocol::Tcp => {
                // Это только синтаксический разбор одного payload, а не доказательство
                // начала TCP-потока.
                // Для пакета к уже известному серверу имя не требуется: браузер
                // переиспользует соединение и не присылает SNI повторно. Без этого
                // статика и картинки (аватарки) оставались без обхода.
                let host = match inspect_tcp(parsed.payload, true) {
                    Evidence::HttpHost(host) | Evidence::TlsServerName(host) => host,
                    Evidence::EncryptedClientHello => {
                        self.stats.tcp_ech += 1;
                        if self.address_allowed(dst_ip) {
                            self.stats.tcp_by_address += 1;
                            "".to_string()
                        } else {
                            self.stats.tcp_no_host += 1;
                            return vec![raw.to_vec()];
                        }
                    }
                    Evidence::Unknown => {
                        if self.address_allowed(dst_ip) {
                            self.stats.tcp_by_address += 1;
                            "".to_string()
                        } else {
                            self.stats.tcp_no_host += 1;
                            return vec![raw.to_vec()];
                        }
                    }
                };
                // IP/CDN может быть общим, а autohostlist — не явный выбор пользователя.
                // Пустой host означает «разрешено по адресу», проверять нечего.
                if !host.is_empty() && !self.host_allowed(&host) {
                    self.stats.tcp_host_miss += 1;
                    return vec![raw.to_vec()];
                }
                if !host.is_empty() {
                    self.stats.hosts_matched += 1;
                }
                if !host.is_empty() {
                    self.record_host(&host);
                }
                // Адрес, на который ушёл выбранный домен: теперь можно трогать и UDP,
                // и последующие TCP-пакеты к нему без SNI.
                self.bind_udp_target(dst_ip);
                if host.is_empty() {
                    self.refresh_ws_target(dst_ip);
                } else {
                    self.bind_ws_target(dst_ip, &host);
                }
                self.pending
                    .retain(|_, (_, at)| at.elapsed().as_secs() <= PENDING_TTL_SECS);
                if self.pending.len() >= MAX_TTL_ENTRIES {
                    self.pending.clear();
                }
                self.pending.insert(
                    (dst_ip, parsed.destination_port),
                    (host, std::time::Instant::now()),
                );

                let sttl = self.server_ttl.get(&dst_ip).copied();

                // --- HTTP tamper (zapret2): правка payload до Lua/плана ---
                // Применяется только после проверки hostlist выше: всё,
                // что выбрано в главном меню/диспетчере, идёт через нас.
                let http_l7 = classify_tcp_payload(parsed.payload);
                let mut tampered_buf: Vec<u8> = Vec::new();
                let mut http_changed = false;
                if self.strategy.has_http_mod() && http_l7 == crate::traffic::application::L7Payload::HttpReq {
                    let mut current: Option<Vec<u8>> = None;
                    for action in &self.strategy.actions {
                        let allowed = match action.payload_filter() {
                            Some(f) => payload_matches(f, http_l7),
                            None => true,
                        };
                        if !allowed {
                            continue;
                        }
                        let base: &[u8] = current.as_deref().unwrap_or(raw);
                        let modified = match action {
                            Action::HttpDomcase { .. } => {
                                http_tamper::tamper_http_packet(base, http_tamper::http_domcase)
                            }
                            Action::HttpHostcase { spell, .. } => {
                                http_tamper::tamper_http_packet(base, |p| {
                                    http_tamper::http_hostcase(p, spell.as_bytes())
                                })
                            }
                            Action::HttpMethodeol { .. } => http_tamper::tamper_http_packet(
                                base,
                                http_tamper::http_methodeol,
                            ),
                            Action::HttpUnixeol { .. } => {
                                http_tamper::tamper_http_packet(base, http_tamper::http_unixeol)
                            }
                            _ => None,
                        };
                        if let Some(modified) = modified {
                            current = Some(modified);
                        }
                    }
                    if let Some(modified) = current {
                        if modified.as_slice() != raw {
                            http_changed = true;
                            tampered_buf = modified;
                        }
                    }
                }
                if http_changed {
                    self.stats.http_tampered += 1;
                    self.stats.packets_changed += 1;
                }
                let raw: &[u8] = if http_changed {
                    &tampered_buf
                } else {
                    raw
                };

                // --- Lua-десинхронизация (upstream, PR #18202) ---
                let lua_action = self.strategy.actions.iter().find_map(|a| {
                    if let Action::LuaDesync {
                        blob,
                        args,
                        fooling,
                        repeats,
                        payload,
                    } = a
                    {
                        Some((blob, args, fooling, *repeats, payload))
                    } else {
                        None
                    }
                });

                if let Some((blob, args, fooling, repeats, payload)) = lua_action {
                    // Вызов Lua-движка (по документации upstream)
                    match lua::execute_desync(
                        blob, args, fooling, repeats, payload, raw, outbound, sttl,
                    ) {
                        Ok(packets) => {
                            let original = raw.to_vec();
                            let changed = packets.iter().filter(|p| **p != original).count() as u64;
                            if changed > 0 {
                                self.stats.tcp_desynced += 1;
                                self.stats.packets_changed += changed;
                            }
                            return packets;
                        }
                        Err(_) => return vec![raw.to_vec()],
                    }
                }

                // Класс payload (фильтр `payload=`): фильтры решают,
                // участвует ли действие в этой сессии.
                let l7 = classify_tcp_payload(parsed.payload);
                if self.strategy.tcp_actions_filtered(l7) > 0 {
                    self.stats.payload_filtered += 1;
                }
                // План строится для конкретного порта: профили Uz1 держат
                // разные действия на разные порты, и единого плана у них нет.
                let Ok(plan) = self.strategy.to_desync_plan_for_port_with_payload(
                    sttl,
                    parsed.destination_port,
                    l7,
                ) else {
                    return vec![raw.to_vec()];
                };
                // Стратегия без единого TCP-действия (например, только udp_fake)
                // не должна вмешиваться в TCP: даже пересчёт checksum — это
                // изменение пакета на проводе.
                if !plan_wants_tcp(&plan) {
                    return vec![raw.to_vec()];
                }
                match apply_desync(raw, &plan) {
                    Ok(packets) => {
                        if packets.len() > 1 {
                            self.stats.tcp_desynced += 1;
                        }
                        // Изменённые пакеты: все сегменты и fake-копии, которые
                        // не совпадают с исходником байт-в-байт.
                        let original = raw.to_vec();
                        let changed = packets.iter().filter(|p| **p != original).count() as u64;
                        if changed > 0 {
                            self.stats.packets_changed += changed;
                        }
                        packets
                    }
                    // Известные ограничения (нет payload, слишком много сегментов) — не ошибка.
                    Err(_) => vec![raw.to_vec()],
                }
            }
            Protocol::Udp => {
                // UDP трогаем только для адресов, куда уже ушёл домен из hostlist.
                // Исключение: исходящий QUIC Initial к 443 — SNI внутри него
                // расшифровывается, и при совпадении с hostlist адрес связывается
                // так же, как по TCP (zapret2 делает то же самое).
                if !self.udp_target_bound(dst_ip)
                    && outbound
                    && parsed.destination_port == 443
                    && is_quic_initial(parsed.payload)
                    && (self.ipset.is_empty() || self.ipset.contains(dst_ip))
                {
                    let local = SocketAddr::new(src_ip, parsed.source_port);
                    let remote = SocketAddr::new(dst_ip, parsed.destination_port);
                    if let Some(key) = FlowKey::new(local, remote, Transport::Udp) {
                        let now_ms = self.started_at.elapsed().as_millis() as u64;
                        match self.quic_tracker.observe(key, parsed.payload, now_ms) {
                            Observation::Sni(host) => {
                                if self.host_allowed(&host) {
                                    self.bind_udp_target(dst_ip);
                                    self.bind_ws_target(dst_ip, &host);
                                    self.record_host(&host);
                                    self.stats.quic_sni_matched += 1;
                                } else {
                                    self.stats.quic_sni_miss += 1;
                                }
                            }
                            Observation::Full => self.stats.quic_flows_full += 1,
                            Observation::Pending => {}
                        }
                    }
                }
                // wg_fake: у WireGuard нет SNI — единственный способ связать
                // адрес с действием — форма handshake initiation. Действие
                // включается явно, как filter-l7=wireguard в zapret2.
                if !self.udp_target_bound(dst_ip)
                    && outbound
                    && self.strategy.wg_fake().is_some()
                    && crate::traffic::wireguard::is_wireguard_initiation(parsed.payload)
                {
                    self.bind_udp_target(dst_ip);
                    self.refresh_ws_target(dst_ip);
                }
                // Голосовой handshake Discord (IP Discovery / STUN) однозначен
                // по сигнатуре: привязка по адресу голосового сервера не
                // получается — адрес не несёт SNI и не проходит через TCP.
                // Фейки — копии оригинала с bad_sum/ttl=2; оригинал не трогаем.
                let voice_signature = outbound && is_discord_voice_or_stun(parsed.payload);
                // dht_dn включается явно в стратегии; сигнатура DHT —
                // единственный способ связать действие с peer-адресом
                // (SNI у него нет), как wg_fake выше, но без привязки
                // адреса: прочий UDP этого peer'а мы не трогаем.
                let dht_signature = outbound
                    && self.strategy.dht_dn_config().is_some()
                    && is_dht(parsed.payload);
                if !self.udp_target_bound(dst_ip) && !voice_signature && !dht_signature {
                    self.stats.udp_unbound += 1;
                    return vec![raw.to_vec()];
                }
                let ip_matched = self.ipset.is_empty() || self.ipset.contains(dst_ip);
                if !ip_matched {
                    return vec![raw.to_vec()];
                }
                let mut prelude: Vec<Vec<u8>> = Vec::new();
                // wg_fake: decoy «handshake initiation» перед настоящим.
                if outbound {
                    if let Some((repeats, fooling)) = self.strategy.wg_fake() {
                        if crate::traffic::wireguard::is_wireguard_initiation(parsed.payload) {
                            let decoy = crate::traffic::wireguard::wg_decoy();
                            for _ in 0..repeats {
                                if let Ok(packet) = build_fake_udp(raw, &fooling, &decoy) {
                                    prelude.push(packet);
                                }
                            }
                            if !prelude.is_empty() {
                                self.stats.wg_faked += 1;
                            }
                        }
                    }
                }
                // quic_upgrade: фейковый v2 Long Header перед QUIC v1 Initial.
                if outbound {
                    if let Some(fooling) = self.strategy.quic_upgrade() {
                        if let Some(payload) =
                            quic_upgrade::build_upgrade_payload(parsed.payload)
                        {
                            if let Ok(packet) = build_fake_udp(raw, &fooling, &payload) {
                                prelude.push(packet);
                            }
                        }
                    }
                }
                let mut desynced = None;
                if !self.udp_fooling.is_empty()
                    && (is_quic_initial(parsed.payload)
                        || is_discord_voice_or_stun(parsed.payload))
                {
                    // Фильтр `payload=` у udp_fake: несовпавший класс потока
                    // (например, STUN при фильтре quic_initial) не фейкаем.
                    let allowed = match self.strategy.udp_payload_filter() {
                        Some(filter) => {
                            if payload_matches(&filter, classify_udp_payload(parsed.payload)) {
                                true
                            } else {
                                self.stats.payload_filtered += 1;
                                false
                            }
                        }
                        None => true,
                    };
                    if allowed {
                        // blob=quic_google: чужой Initial вместо копии оригинала,
                        // но только когда пакет — QUIC Initial.
                        let blob = if is_quic_initial(parsed.payload) {
                            self.strategy
                                .udp_fake_blob()
                                .and_then(|name| crate::traffic::fakes::quic_blob(&name))
                        } else {
                            None
                        };
                        match apply_udp_desync(
                            raw,
                            self.udp_repeats,
                            &self.udp_fooling,
                            blob.unwrap_or(&[]),
                        ) {
                            Ok(packets) => {
                                if packets.len() > 1 {
                                    self.stats.udp_desynced += 1;
                                }
                                desynced = Some(packets);
                            }
                            Err(_) => {}
                        }
                    }
                }
                let mut packets = desynced.unwrap_or_else(|| vec![raw.to_vec()]);
                if !prelude.is_empty() {
                    let mut merged = prelude;
                    merged.append(&mut packets);
                    packets = merged;
                }
                // udp_len / dht_dn: правят последний (оригинальный) пакет
                // после fake-прелюдий, до ipfrag — как последовательность
                // lua-desync инстансов в zapret2 (fake…, затем модификация).
                if outbound {
                    if let Some((increment, min, max, pattern, offset, filter)) =
                        self.strategy.udp_len_config()
                    {
                        let allowed = match filter.as_deref() {
                            Some(f) => {
                                let hit =
                                    payload_matches(f, classify_udp_payload(parsed.payload));
                                if !hit {
                                    self.stats.payload_filtered += 1;
                                }
                                hit
                            }
                            None => true,
                        };
                        if allowed {
                            if let Some(last) = packets.pop() {
                                match apply_udp_len(&last, increment, min, max, &pattern, offset)
                                {
                                    Ok(Some(modified)) => {
                                        self.stats.udp_len_applied += 1;
                                        packets.push(modified);
                                    }
                                    _ => packets.push(last),
                                }
                            }
                        }
                    }
                    if let Some((dn, filter)) = self.strategy.dht_dn_config() {
                        let allowed = match filter.as_deref() {
                            Some(f) => {
                                let hit =
                                    payload_matches(f, classify_udp_payload(parsed.payload));
                                if !hit {
                                    self.stats.payload_filtered += 1;
                                }
                                hit
                            }
                            None => true,
                        };
                        if allowed {
                            if let Some(last) = packets.pop() {
                                let rebuilt = parse_ip(&last).ok().and_then(|p| {
                                    if p.protocol != Protocol::Udp {
                                        return None;
                                    }
                                    let tampered = dht_tamper(p.payload, dn)?;
                                    rebuild_udp_with_payload(&last, &tampered).ok()
                                });
                                match rebuilt {
                                    Some(modified) => {
                                        self.stats.dht_applied += 1;
                                        packets.push(modified);
                                    }
                                    None => packets.push(last),
                                }
                            }
                        }
                    }
                }
                // ipfrag_udp: оригинал заменяем двумя IP-фрагментами.
                if outbound {
                    if let Some((pos, disorder, filter)) = self.strategy.ipfrag_udp() {
                        let allowed = match filter.as_deref() {
                            Some(f) => {
                                let hit =
                                    payload_matches(f, classify_udp_payload(parsed.payload));
                                if !hit {
                                    self.stats.payload_filtered += 1;
                                }
                                hit
                            }
                            None => true,
                        };
                        if allowed {
                            if let Some(last) = packets.pop() {
                                match crate::traffic::ipfrag::fragment_udp(&last, pos, disorder) {
                                    Ok(frags) => {
                                        packets.extend(frags);
                                        self.stats.ipfrag_applied += 1;
                                    }
                                    Err(_) => packets.push(last),
                                }
                            }
                        }
                    }
                }
                let changed = packets.iter().filter(|p| p.as_slice() != raw).count() as u64;
                if changed > 0 {
                    self.stats.packets_changed += changed;
                }
                packets
            }
        }
    }

    /// Цикл с передачей ошибок наружу (для интерфейса).
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub fn run_channel_with_events(
        &mut self,
        channel: &crate::capture::windivert::DivertChannel,
        stop_flag: &AtomicBool,
        events: Option<Sender<String>>,
    ) -> io::Result<()> {
        let result = self.run_channel(channel, stop_flag);
        if let (Err(error), Some(tx)) = (&result, events) {
            let _ = tx.send(format!("Движок остановлен: {error}"));
        }
        result
    }

    /// Цикл обработки по уже открытому каналу (нужен для внешней остановки).
    ///
    /// Каждый пакет проходит через `process_packet`: TCP с распознанным
    /// SNI/HTTP Host и подходящий под стратегию — изменяется, остальное
    /// возвращается в сеть без изменений.
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub fn run_channel(
        &mut self,
        channel: &crate::capture::windivert::DivertChannel,
        stop_flag: &AtomicBool,
    ) -> io::Result<()> {
        // Контроллер должен сначала установить флаг, затем выполнить Shutdown(RECV).
        // Цикл отправит оригиналы оставшейся очереди до ERROR_NO_DATA.
        // Это не является подтверждением закрытия handle или выгрузки драйвера.
        crate::capture::packet_loop::run(channel, stop_flag, |raw, addr| {
            let outbound = addr.outbound();
            self.process_packet(raw, outbound)
        })
    }

    /// То же, что `run_channel`, но периодически публикует счётчики наружу.
    ///
    /// Блокировка берётся не на каждом пакете, а раз в `STATS_PUBLISH_EVERY`
    /// пакетов: это дешевле и не мешает обработке трафика.
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub fn run_channel_with_stats(
        &mut self,
        channel: &crate::capture::windivert::DivertChannel,
        stop_flag: &AtomicBool,
        shared: &std::sync::Mutex<EngineStats>,
    ) -> io::Result<()> {
        const STATS_PUBLISH_EVERY: u64 = 128;
        let mut since_publish: u64 = 0;
        let result = crate::capture::packet_loop::run(channel, stop_flag, |raw, addr| {
            let outbound = addr.outbound();
            let packets = self.process_packet(raw, outbound);
            since_publish += 1;
            if since_publish >= STATS_PUBLISH_EVERY {
                since_publish = 0;
                if let Ok(mut slot) = shared.lock() {
                    *slot = self.stats();
                }
            }
            packets
        });
        // Финальный снимок: последние пакеты тоже должны попасть в отчёт.
        if let Ok(mut slot) = shared.lock() {
            *slot = self.stats();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_packet(payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 40 + payload.len()];
        let len = p.len() as u16;
        p[0] = 0x45;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p[8] = 64;
        p[9] = 6; // TCP
        p[12..16].copy_from_slice(&[192, 0, 2, 1]);
        p[16..20].copy_from_slice(&[203, 0, 113, 53]);
        p[20..22].copy_from_slice(&50000u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        // TCP header: data offset 5 (20 bytes), PSH+ACK
        p[32] = 5 << 4;
        p[33] = 0x18;
        p[40..].copy_from_slice(payload);
        p
    }

    fn udp_packet(payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 28 + payload.len()];
        let len = p.len() as u16;
        p[0] = 0x45;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&[192, 0, 2, 1]);
        p[16..20].copy_from_slice(&[203, 0, 113, 53]);
        p[20..22].copy_from_slice(&50000u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        p
    }

    /// Собирает минимальный TLS ClientHello с заданным SNI.
    fn client_hello(host: &str) -> Vec<u8> {
        let name = host.as_bytes();
        let mut sni = Vec::new();
        sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sni.push(0); // host_name
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);

        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]); // cipher suite
        body.push(1); // compression
        body.push(0);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = Vec::new();
        hs.push(0x01); // client_hello
        let len = body.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(0x16); // handshake
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    fn strategy_with_fake_and_udp() -> Strategy {
        Strategy::from_json(include_str!(
            "../../../strtegs_Uz/youtube-discord-ultra.json"
        ))
        .unwrap()
    }

    #[test]
    fn tcp_client_hello_for_selected_domain_is_desynced() {
        let mut engine = Engine::new(
            strategy_with_fake_and_udp(),
            HostList::from_lines(["youtube.com", "googlevideo.com"]),
            IpSet::default(),
        );
        let raw = tcp_packet(&client_hello("www.youtube.com"));
        let out = engine.process_packet(&raw, true);
        assert!(
            out.len() > 1 || out.first() != Some(&raw),
            "пакеты должны быть изменены (fake/сегменты), получено {out:?}"
        );
        let stats = engine.stats();
        assert_eq!(stats.hosts_matched, 1);
        assert_eq!(stats.tcp_desynced, 1);
        assert_eq!(stats.udp_bindings, 1, "адрес должен получить UDP-привязку");
    }

    #[test]
    fn tcp_client_hello_for_foreign_domain_is_untouched() {
        let mut engine = Engine::new(
            strategy_with_fake_and_udp(),
            HostList::from_lines(["youtube.com"]),
            IpSet::default(),
        );
        let raw = tcp_packet(&client_hello("example.com"));
        assert_eq!(engine.process_packet(&raw, true), vec![raw]);
        assert_eq!(engine.stats().hosts_matched, 0);
        assert_eq!(engine.stats().udp_bindings, 0);
    }

    #[test]
    fn udp_is_touched_only_after_tcp_binding() {
        let mut engine = Engine::new(
            strategy_with_fake_and_udp(),
            HostList::from_lines(["youtube.com"]),
            IpSet::default(),
        );
        let mut quic = vec![0u8; 40];
        quic[..5].copy_from_slice(&[0xc0, 0, 0, 0, 1]); // long header, Initial
        let datagram = udp_packet(&quic);

        // До привязки UDP возвращается как есть.
        assert_eq!(
            engine.process_packet(&datagram, true),
            vec![datagram.clone()]
        );

        // Проходит ClientHello нужного домена на тот же адрес — появляется привязка.
        let hello = tcp_packet(&client_hello("www.youtube.com"));
        let _ = engine.process_packet(&hello, true);

        // Теперь QUIC на этот адрес обрабатывается.
        let out = engine.process_packet(&datagram, true);
        assert!(
            out.len() > 1 || out.first() != Some(&datagram),
            "после привязки UDP должен изменяться"
        );
        assert_eq!(engine.stats().udp_desynced, 1);
    }

    #[test]
    fn inbound_packets_are_never_modified() {
        let mut engine = Engine::new(
            strategy_with_fake_and_udp(),
            HostList::from_lines(["youtube.com"]),
            IpSet::default(),
        );
        let raw = tcp_packet(&client_hello("www.youtube.com"));
        assert_eq!(engine.process_packet(&raw, false), vec![raw]);
    }

    const RFC9001: &[u8] = include_bytes!("../tests/fixtures/uz1/quic_rfc9001_client_initial.bin");

    fn quic_strategy(json_actions: &str) -> Strategy {
        Strategy::from_json(&format!(
            r#"{{"version":1,"id":"t","name":"t","actions":[{json_actions}]}}"#
        ))
        .unwrap()
    }

    fn udp_payload(packet: &[u8]) -> Vec<u8> {
        parse_ip(packet).unwrap().payload.to_vec()
    }

    #[test]
    fn quic_sni_binds_target_and_desyncs_initial() {
        let mut engine = Engine::new(
            quic_strategy(r#"{"udp_fake":{"repeats":2,"fooling":[{"ttl":4}]}}"#),
            HostList::from_lines(["example.com"]),
            IpSet::default(),
        );
        let datagram = udp_packet(RFC9001);
        let out = engine.process_packet(&datagram, true);
        assert_eq!(out.len(), 3);
        assert_eq!(udp_payload(&out[0]).as_slice(), RFC9001);
        assert_eq!(out.last().unwrap(), &datagram);
        assert_eq!(engine.stats().quic_sni_matched, 1);
        assert_eq!(engine.stats().udp_bindings, 1);
        assert_eq!(engine.stats().udp_desynced, 1);
        assert_eq!(engine.stats().hosts, vec!["example.com".to_string()]);
        // Повторный Initial на тот же адрес: уже привязан, дешифрование не нужно.
        assert_eq!(engine.process_packet(&datagram, true).len(), 3);
    }

    #[test]
    fn quic_sni_outside_hostlist_is_untouched() {
        let mut engine = Engine::new(
            quic_strategy(r#"{"udp_fake":{"repeats":2,"fooling":[{"ttl":4}]}}"#),
            HostList::from_lines(["youtube.com"]),
            IpSet::default(),
        );
        let datagram = udp_packet(RFC9001);
        assert_eq!(engine.process_packet(&datagram, true), vec![datagram]);
        assert_eq!(engine.stats().quic_sni_miss, 1);
        assert_eq!(engine.stats().quic_sni_matched, 0);
        assert_eq!(engine.stats().udp_desynced, 0);
    }

    #[test]
    fn quic_blob_replaces_fake_payload() {
        let mut engine = Engine::new(
            quic_strategy(
                r#"{"udp_fake":{"repeats":2,"fooling":[{"ttl":4}],"blob":"quic_google"}}"#,
            ),
            HostList::from_lines(["example.com"]),
            IpSet::default(),
        );
        let datagram = udp_packet(RFC9001);
        let out = engine.process_packet(&datagram, true);
        assert_eq!(out.len(), 3);
        let fake = crate::traffic::fakes::quic_blob("quic_google").unwrap();
        assert_eq!(udp_payload(&out[0]).as_slice(), fake);
        assert_eq!(udp_payload(&out[1]).as_slice(), fake);
        assert_eq!(out.last().unwrap(), &datagram);
    }

    #[test]
    fn unknown_quic_blob_fails_strategy_parse() {
        let json = r#"{"version":1,"id":"t","name":"t","actions":[{"udp_fake":{"repeats":1,"fooling":[],"blob":"nope"}}]}"#;
        assert!(Strategy::from_json(json).is_err());
    }

    #[test]
    fn quic_upgrade_sends_v2_fake_before_original() {
        let mut engine = Engine::new(
            quic_strategy(r#"{"quic_upgrade":{}}"#),
            HostList::from_lines(["example.com"]),
            IpSet::default(),
        );
        let datagram = udp_packet(RFC9001);
        let out = engine.process_packet(&datagram, true);
        assert_eq!(out.len(), 2);
        let payload = udp_payload(&out[0]);
        assert_eq!(payload.len(), 1200);
        assert_eq!(&payload[..5], &[0xd0, 0x6b, 0x33, 0x43, 0xcf]);
        assert_eq!(out[1], datagram);
        assert_eq!(engine.stats().packets_changed, 1);
    }

    #[test]
    fn quic_upgrade_is_silent_for_foreign_host() {
        let mut engine = Engine::new(
            quic_strategy(r#"{"quic_upgrade":{}}"#),
            HostList::from_lines(["youtube.com"]),
            IpSet::default(),
        );
        let datagram = udp_packet(RFC9001);
        assert_eq!(engine.process_packet(&datagram, true), vec![datagram]);
    }

    #[test]
    fn quic_upgrade_and_udp_fake_combine_in_order() {
        let mut engine = Engine::new(
            quic_strategy(
                r#"{"quic_upgrade":{}},{"udp_fake":{"repeats":1,"fooling":[{"ttl":3}]}}"#,
            ),
            HostList::from_lines(["example.com"]),
            IpSet::default(),
        );
        let datagram = udp_packet(RFC9001);
        let out = engine.process_packet(&datagram, true);
        assert_eq!(out.len(), 3);
        assert_eq!(&udp_payload(&out[0])[..5], &[0xd0, 0x6b, 0x33, 0x43, 0xcf]);
        assert_eq!(udp_payload(&out[1]).as_slice(), RFC9001);
        assert_eq!(out[2], datagram);
        assert_eq!(engine.stats().udp_desynced, 1);
    }

    const WG_TYPES: [(usize, u8); 4] = [(148, 1), (92, 2), (64, 3), (32, 4)];

    fn wg_packet(len: usize, type_byte: u8) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = type_byte;
        for (i, b) in p[4..].iter_mut().enumerate() {
            *b = (i as u8) ^ 0x5a;
        }
        p
    }

    #[test]
    fn wg_fake_sends_decoys_and_binds_target() {
        let mut engine = Engine::new(
            quic_strategy(r#"{"wg_fake":{"repeats":3}}"#),
            HostList::from_lines(std::iter::empty()),
            IpSet::default(),
        );
        let datagram = udp_packet(&wg_packet(148, 1));
        let out = engine.process_packet(&datagram, true);
        assert_eq!(out.len(), 4);
        for p in &out[..3] {
            assert!(crate::traffic::wireguard::is_wireguard_initiation(
                parse_ip(p).unwrap().payload
            ));
        }
        assert_eq!(out.last().unwrap(), &datagram);
        assert_eq!(engine.stats().wg_faked, 1);
        // Повторный handshake: адрес связан, decoy продолжают уходить.
        assert_eq!(engine.process_packet(&datagram, true).len(), 4);
    }

    #[test]
    fn wg_non_initiation_shapes_are_untouched() {
        let mut engine = Engine::new(
            quic_strategy(r#"{"wg_fake":{"repeats":3}}"#),
            HostList::from_lines(std::iter::empty()),
            IpSet::default(),
        );
        for (len, type_byte) in WG_TYPES.iter().skip(1) {
            let datagram = udp_packet(&wg_packet(*len, *type_byte));
            assert_eq!(engine.process_packet(&datagram, true), vec![datagram]);
        }
        assert_eq!(engine.stats().wg_faked, 0);
    }

    #[test]
    fn ipfrag_splits_bound_quic_packet() {
        let mut engine = Engine::new(
            quic_strategy(r#"{"ipfrag_udp":{"pos":8}}"#),
            HostList::from_lines(["example.com"]),
            IpSet::default(),
        );
        let datagram = udp_packet(RFC9001);
        let out = engine.process_packet(&datagram, true);
        assert_eq!(out.len(), 2);
        // offset/MF: первый фрагмент MF=1 offset=0, второй offset=1.
        assert_eq!(u16::from_be_bytes([out[0][6], out[0][7]]) & 0x2000, 0x2000);
        assert_eq!(u16::from_be_bytes([out[1][6], out[1][7]]) >> 3, 1);
        assert_eq!(&out[0][4..6], &out[1][4..6], "один identification");
        // Сборка == исходная UDP-датаграмма.
        let mut l4 = out[0][20..28].to_vec();
        l4.extend_from_slice(&out[1][20..]);
        assert_eq!(l4, datagram[20..]);
        assert_eq!(engine.stats().ipfrag_applied, 1);
    }

    #[test]
    fn ipfrag_disorder_sends_offset_fragment_first() {
        let mut engine = Engine::new(
            quic_strategy(r#"{"ipfrag_udp":{"pos":8,"disorder":true}}"#),
            HostList::from_lines(["example.com"]),
            IpSet::default(),
        );
        let datagram = udp_packet(RFC9001);
        let out = engine.process_packet(&datagram, true);
        assert_eq!(out.len(), 2);
        assert_eq!(u16::from_be_bytes([out[0][6], out[0][7]]) >> 3, 1);
        assert_eq!(u16::from_be_bytes([out[1][6], out[1][7]]) & 0x2000, 0x2000);
    }

    #[test]
    fn ipfrag_invalid_pos_fails_strategy_parse() {
        let json = r#"{"version":1,"id":"t","name":"t","actions":[{"ipfrag_udp":{"pos":4}}]}"#;
        assert!(Strategy::from_json(json).is_err());
        let json = r#"{"version":1,"id":"t","name":"t","actions":[{"ipfrag_udp":{"pos":12}}]}"#;
        assert!(Strategy::from_json(json).is_err());
        let json = r#"{"version":1,"id":"t","name":"t","actions":[{"wg_fake":{"repeats":33}}]}"#;
        assert!(Strategy::from_json(json).is_err());
    }
}
