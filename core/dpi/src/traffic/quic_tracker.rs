//! Живое наблюдение исходящих QUIC Initial ради SNI для hostlist
//! (как делает zapret2: расшифровка Initial, затем ClientHello).
//! Только outbound UDP/443; входящие пакеты не отслеживаются.
//! Поток заводится по пятёрке; расшифровка использует собственный connection ID,
//! подтверждения личности отправителя НЕТ (ключи Initial общедоступны).
//! Ошибка содержимого отзывает только свой поток; таблица остаётся рабочей.
//! Coalesced-пакеты, Retry, миграция и IPv6-расширения не поддерживаются.
use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use super::application::Evidence;
use super::quic_crypto::CryptoPrefix;
use super::quic_initial;
use crate::flow::tracker::FlowKey;

const MAX_FLOWS: usize = 256;
const MAX_PREFIX: usize = 4096;
const MAX_PACKETS_PER_FLOW: u64 = 16;
const IDLE_MS: u64 = 30_000;

pub enum Observation {
    /// SNI ещё не собран (пакет не подошёл или ClientHello не завершён).
    Pending,
    /// SNI выделен при этом пакете; поток из таблицы убран.
    Sni(String),
    /// Таблица потоков заполнена, новый поток не заведён.
    Full,
}

struct Flow {
    version: quic_initial::Version,
    dcid: Vec<u8>,
    scid: Vec<u8>,
    largest_pn: u64,
    packets: u64,
    prefix: CryptoPrefix,
    last_ms: u64,
    last_hash: [u8; 32],
}

pub struct QuicTracker {
    flows: BTreeMap<FlowKey, Flow>,
}

impl Default for QuicTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl QuicTracker {
    pub fn new() -> Self {
        Self {
            flows: BTreeMap::new(),
        }
    }

    fn sweep(&mut self, now_ms: u64) {
        self.flows
            .retain(|_, flow| now_ms.saturating_sub(flow.last_ms) < IDLE_MS);
    }

    pub fn clear(&mut self) {
        self.flows.clear();
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// Разбирает datagram как Initial потока этого ключа.
    /// `now_ms` — монотонные миллисекунды от старта движка.
    pub fn observe(&mut self, key: FlowKey, datagram: &[u8], now_ms: u64) -> Observation {
        self.sweep(now_ms);
        match self.flows.remove(&key) {
            Some(flow) => self.observe_known(key, flow, datagram, now_ms),
            None => self.observe_new(key, datagram, now_ms),
        }
    }

    fn observe_new(&mut self, key: FlowKey, datagram: &[u8], now_ms: u64) -> Observation {
        if self.flows.len() >= MAX_FLOWS {
            return Observation::Full;
        }
        // Ожидание 0: для первого пакета абсолютный pn не важен, важна
        // согласованность последующих. Ключи Initial выводятся из DCID,
        // авторизация здесь не устанавливается.
        let Ok(initial) = quic_initial::open_client_initial(datagram, 0) else {
            return Observation::Pending;
        };
        if initial.consumed != datagram.len() || initial.connection_id.is_empty() {
            return Observation::Pending;
        }
        let mut prefix = match CryptoPrefix::new(MAX_PREFIX) {
            Ok(p) => p,
            Err(_) => return Observation::Pending,
        };
        if prefix.insert_plaintext(&initial.plaintext).is_err() {
            return Observation::Pending;
        }
        match prefix.evidence() {
            Ok(Evidence::TlsServerName(host)) => Observation::Sni(host),
            Ok(Evidence::Unknown) => {
                self.flows.insert(
                    key,
                    Flow {
                        version: initial.version,
                        dcid: initial.connection_id,
                        scid: initial.source_connection_id,
                        largest_pn: initial.packet_number,
                        packets: 1,
                        prefix,
                        last_ms: now_ms,
                        last_hash: Sha256::digest(datagram).into(),
                    },
                );
                Observation::Pending
            }
            // ECH или ошибка — поток отбрасываем.
            _ => Observation::Pending,
        }
    }

    fn observe_known(
        &mut self,
        key: FlowKey,
        mut flow: Flow,
        datagram: &[u8],
        now_ms: u64,
    ) -> Observation {
        let hash: [u8; 32] = Sha256::digest(datagram).into();
        let Some(expected) = flow.largest_pn.checked_add(1) else {
            return Observation::Pending;
        };
        let initial = match quic_initial::open_client_initial(datagram, expected) {
            Ok(p) => Some(p),
            Err(_) => {
                // Повторная передача того же Initial (тот же pn, байты совпадают) —
                // не ошибка; любое иное расхождение отзывает поток.
                match quic_initial::open_client_initial(datagram, flow.largest_pn) {
                    Ok(p) if p.packet_number == flow.largest_pn && hash == flow.last_hash => None,
                    _ => return Observation::Pending,
                }
            }
        };
        let Some(initial) = initial else {
            flow.last_ms = now_ms;
            self.flows.insert(key, flow);
            return Observation::Pending;
        };
        if initial.consumed != datagram.len()
            || initial.version != flow.version
            || initial.connection_id != flow.dcid
            || initial.source_connection_id != flow.scid
            || flow.packets >= MAX_PACKETS_PER_FLOW
        {
            return Observation::Pending;
        }
        if flow.prefix.insert_plaintext(&initial.plaintext).is_err() {
            return Observation::Pending;
        }
        flow.largest_pn = initial.packet_number.max(flow.largest_pn);
        flow.packets += 1;
        flow.last_ms = now_ms;
        flow.last_hash = hash;
        match flow.prefix.evidence() {
            Ok(Evidence::TlsServerName(host)) => Observation::Sni(host),
            Ok(Evidence::Unknown) => {
                self.flows.insert(key, flow);
                Observation::Pending
            }
            _ => Observation::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::tracker::Transport;
    use std::net::{Ipv4Addr, SocketAddr};

    const V1: &[u8] = include_bytes!("../../tests/fixtures/uz1/quic_rfc9001_client_initial.bin");

    fn key() -> FlowKey {
        FlowKey::new(
            SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 50000),
            SocketAddr::new(Ipv4Addr::new(203, 0, 113, 53).into(), 443),
            Transport::Udp,
        )
        .unwrap()
    }

    #[test]
    fn sni_is_extracted_and_flow_is_dropped() {
        let mut tracker = QuicTracker::new();
        match tracker.observe(key(), V1, 0) {
            Observation::Sni(host) => assert_eq!(host, "example.com"),
            _ => panic!("ожидался SNI из клиентского Initial"),
        }
        assert_eq!(tracker.len(), 0);
    }

    #[test]
    fn undecryptable_packets_do_not_create_flows() {
        let mut tracker = QuicTracker::new();
        let mut junk = V1.to_vec();
        junk[100] ^= 1;
        assert!(matches!(tracker.observe(key(), &junk, 0), Observation::Pending));
        assert_eq!(tracker.len(), 0);
    }

    #[test]
    fn idle_flows_are_swept() {
        let mut tracker = QuicTracker::new();
        // Пакет без завершённого ClientHello: заворачиваем CRYPTO-префикс
        // в не-Initial мусор нельзя — поэтому используем опустошённый префикс
        // через повторный observe не получится; проверяем sweep напрямую.
        tracker.flows.insert(
            key(),
            Flow {
                version: quic_initial::Version::V1,
                dcid: vec![1],
                scid: vec![],
                largest_pn: 0,
                packets: 1,
                prefix: CryptoPrefix::new(MAX_PREFIX).unwrap(),
                last_ms: 0,
                last_hash: [0; 32],
            },
        );
        tracker.sweep(IDLE_MS + 1);
        assert_eq!(tracker.len(), 0);
    }
}
