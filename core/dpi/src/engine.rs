//! Активный цикл обработки трафика (Engine Loop):
//! связывает DivertChannel, HostList/IpSet, кэш server_ttl для AutoTtl,
//! TCP/TLS desync и UDP/QUIC/Discord desync.

use crate::autohostlist::{failure_kind, AutoHostList};
use crate::strategy::{Action, Strategy};
use crate::traffic::application::{
    classify_tcp_payload, classify_udp_payload, inspect_tcp, payload_matches, Evidence,
};
use crate::traffic::desync::{apply_desync, Fooling};
use crate::traffic::filter::{HostList, IpSet};
use crate::traffic::lua;
use crate::traffic::packet::{parse_ip, Protocol};
use crate::traffic::udp_desync::{apply_udp_desync, is_discord_voice_or_stun, is_quic_initial};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

/// Сколько доменов держим в отчёте для журнала.
const MAX_REPORTED_HOSTS: usize = 32;

/// Затрагивает ли план сам TCP-пакет.
///
/// `apply_desync` всегда пересчитывает контрольные суммы, поэтому план без
/// сплитов, фейка и TLS-разбиения нельзя применять: это изменило бы пакет,
/// который стратегия вообще не должна трогать.
fn plan_wants_tcp(plan: &crate::traffic::desync::DesyncPlan) -> bool {
    // `fake_repeats` по умолчанию равен 1 даже без fake-действия, поэтому
    // ориентируемся только на реальные признаки вмешательства.
    !plan.splits.is_empty() || plan.disorder || plan.fake || plan.tls_record_split.is_some()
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
    /// TCP-пакетов, где домен распознан, но его нет в hostlist.
    pub tcp_host_miss: u64,
    /// TCP-пакетов, обработанных по запомненному адресу сервера (без SNI).
    pub tcp_by_address: u64,
    /// UDP-пакетов, отброшенных: адрес не привязан к домену из hostlist.
    pub udp_unbound: u64,
    /// Пакетов, где фильтр `payload=` отсеял хотя бы одно действие
    /// (TCP) или не совпал с udp_fake payload-фильтром (UDP).
    pub payload_filtered: u64,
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
        let (udp_repeats, udp_fooling) = strategy.udp_fake().unwrap_or((6, vec![Fooling::Ttl(3)]));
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
        let (repeats, fooling) = strategy.udp_fake().unwrap_or((6, vec![Fooling::Ttl(3)]));
        self.strategy = strategy;
        self.udp_repeats = repeats;
        self.udp_fooling = fooling;
        self.server_ttl.clear();
        self.udp_bindings.clear();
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

    fn udp_target_bound(&self, ip: IpAddr) -> bool {
        match self.udp_bindings.get(&ip) {
            Some(at) => at.elapsed().as_secs() <= UDP_BINDING_TTL_SECS,
            None => false,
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
                    Evidence::EncryptedClientHello | Evidence::Unknown => {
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
                if !host.is_empty()
                    && self.stats.hosts.len() < MAX_REPORTED_HOSTS
                    && !self.stats.hosts.iter().any(|h| h == &host)
                {
                    self.stats.hosts.push(host.clone());
                }
                // Адрес, на который ушёл выбранный домен: теперь можно трогать и UDP,
                // и последующие TCP-пакеты к нему без SNI.
                self.bind_udp_target(dst_ip);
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

                // --- Lua-десинхронизация (zapret2, PR #18202) ---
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
                    // Вызов Lua-движка (как в zapret2 manual.en.md)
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

                // Класс payload (zapret `payload=`): фильтры решают,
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
                // Сами по себе порт, формат или IP принадлежность не подтверждают.
                if !self.udp_target_bound(dst_ip) {
                    self.stats.udp_unbound += 1;
                    return vec![raw.to_vec()];
                }
                let ip_matched = self.ipset.is_empty() || self.ipset.contains(dst_ip);
                if !ip_matched {
                    return vec![raw.to_vec()];
                }
                if self.udp_fooling.is_empty() {
                    return vec![raw.to_vec()];
                }
                if is_quic_initial(parsed.payload) || is_discord_voice_or_stun(parsed.payload) {
                    // Фильтр `payload=` у udp_fake: несовпавший класс потока
                    // (например, STUN при фильтре quic_initial) не фейкаем.
                    if let Some(filter) = self.strategy.udp_payload_filter() {
                        if !payload_matches(&filter, classify_udp_payload(parsed.payload)) {
                            self.stats.payload_filtered += 1;
                            return vec![raw.to_vec()];
                        }
                    }
                    match apply_udp_desync(raw, self.udp_repeats, &self.udp_fooling, &[]) {
                        Ok(packets) => {
                            if packets.len() > 1 {
                                self.stats.udp_desynced += 1;
                            }
                            let original = raw.to_vec();
                            let changed = packets.iter().filter(|p| **p != original).count() as u64;
                            if changed > 0 {
                                self.stats.packets_changed += changed;
                            }
                            packets
                        }
                        Err(_) => vec![raw.to_vec()],
                    }
                } else {
                    vec![raw.to_vec()]
                }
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
}
