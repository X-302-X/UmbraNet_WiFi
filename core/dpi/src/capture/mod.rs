//! Подготовка пассивного наблюдения; ничего не запускается при открытии приложения.
//! Настоящая сетевая работа требует отдельной Windows-проверки.
use crate::catalog::Catalog;
use crate::selection::{Selection, Snapshot};

pub mod active_stop;
pub mod active_supervisor;
pub mod address;
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
mod io_guard;
pub mod original_ledger;
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
pub(crate) mod packet_loop;
// Только экспериментальный handoff; реальный Engine его не вызывает.
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
#[allow(dead_code)]
mod worker_handoff;
// Экспериментальный ограниченный аварийный drain: к WinDivert и engine не
// подключён. Требует отдельной проверки политики и жизненного цикла.
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
#[allow(dead_code)]
mod fault_drain;
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
mod service_wait;
pub mod tcp_checksum;

/// Двусторонний фильтр активного режима: TCP-веб и QUIC.
///
/// UDP нужен на том же канале, иначе QUIC-пакеты до движка не доходят.
/// Право изменять UDP решает сам движок: он трогает только адреса, куда уже
/// ушёл домен из hostlist (привязка по TCP-сессии).
/// Голос Discord идёт по UDP в диапазонах 19294–19344 и 50000–65535.
/// Без них Discord вообще не доходил до движка — не «плохо обходился», а
/// не перехватывался. Обработка UDP внутри движка по-прежнему разрешена
/// только для адресов, куда ушёл домен из hostlist.
// Фильтр живого захвата. Порты совпадают с тем, что запрашивает профиль
// обхода DPI (`--wf-tcp=80,443,2053,2083,2087,2096,8443 --wf-udp=443`), иначе
// часть действий стратегии уходит в порты, которые никто не слушает.
// UDP-диапазоны 19294-19344 и 50000-65535 оставлены только для голоса
// Discord: без выбора сервиса Discord они открывают захват шире заявленного.
pub const ACTIVE_TCP_WEB: &str = "!loopback and !impostor and ((outbound and (tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443 or udp.DstPort == 443)) or (inbound and (tcp.SrcPort == 80 or tcp.SrcPort == 443 or tcp.SrcPort == 2053 or tcp.SrcPort == 2083 or tcp.SrcPort == 2087 or tcp.SrcPort == 2096 or tcp.SrcPort == 8443 or udp.SrcPort == 443)))";
/// Тот же фильтр плюс голосовые UDP-порты Discord — только когда выбран сервис.
pub const ACTIVE_TCP_WEB_VOICE: &str = "!loopback and !impostor and ((outbound and (tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443 or udp.DstPort == 443 or (udp.DstPort >= 19294 and udp.DstPort <= 19344) or (udp.DstPort >= 50000 and udp.DstPort <= 65535))) or (inbound and (tcp.SrcPort == 80 or tcp.SrcPort == 443 or tcp.SrcPort == 2053 or tcp.SrcPort == 2083 or tcp.SrcPort == 2087 or tcp.SrcPort == 2096 or tcp.SrcPort == 8443 or udp.SrcPort == 443)))";

const WEB: &str = "outbound and !loopback and (tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443 or udp.DstPort == 443)";
const WEB_AND_DISCORD_VOICE: &str = "outbound and !loopback and (tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443 or udp.DstPort == 443 or (udp.DstPort >= 19294 and udp.DstPort <= 19344) or (udp.DstPort >= 50000 and udp.DstPort <= 65535))";
const FLOW_WEB: &str = "outbound and ((protocol == 6 and (remotePort == 80 or remotePort == 443 or remotePort == 2053 or remotePort == 2083 or remotePort == 2087 or remotePort == 2096 or remotePort == 8443)) or (protocol == 17 and remotePort == 443))";
const FLOW_WEB_AND_DISCORD_VOICE: &str = "outbound and ((protocol == 6 and (remotePort == 80 or remotePort == 443 or remotePort == 2053 or remotePort == 2083 or remotePort == 2087 or remotePort == 2096 or remotePort == 8443)) or (protocol == 17 and (remotePort == 443 or (remotePort >= 19294 and remotePort <= 19344) or (remotePort >= 50000 and remotePort <= 65535))))";

/// Только предварительный выбор копий для диагностики, не решение об обходе.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapturePlan {
    include_discord_voice: bool,
}

impl CapturePlan {
    /// Пассивная TCP-диагностика использует собственный фиксированный фильтр;
    /// выбранные цели не ограничивают её обзор портов.
    pub fn tcp_metadata_diagnostic() -> Self {
        Self {
            include_discord_voice: false,
        }
    }

    pub fn from_snapshot(snapshot: &Snapshot) -> Option<Self> {
        if snapshot.domains.is_empty() && snapshot.manual_processes.is_empty() {
            return None;
        }
        Some(Self {
            // Голосовые порты Discord включаются при выборе сервиса. Выбор
            // процесса `discord.exe` их НЕ включает: указать, что приложение
            // крутится у пользователя, не значит выбрать его трафик целью
            // обхода. Иначе одно имя в списке процессов расширяло захват
            // далеко за пределы того, что пользователь отметил.
            include_discord_voice: snapshot.services.contains("discord"),
        })
    }

    /// Строит план из текущего выбора без запуска стратегии или двигателя.
    pub fn from_selection(
        catalog: &Catalog,
        selection: &Selection,
    ) -> Result<Option<Self>, String> {
        if selection.active_domains(catalog)?.is_empty() && selection.manual_processes().is_empty()
        {
            return Ok(None);
        }
        Ok(Some(Self {
            include_discord_voice: selection.selected_services().contains("discord"),
        }))
    }

    pub fn includes_discord_voice(&self) -> bool {
        self.include_discord_voice
    }

    pub fn filter(&self) -> &'static str {
        if self.include_discord_voice {
            WEB_AND_DISCORD_VOICE
        } else {
            WEB
        }
    }

    /// На FLOW применяются те же категории портов, что и в пассивном NETWORK.
    pub fn flow_filter(&self) -> &'static str {
        if self.include_discord_voice {
            FLOW_WEB_AND_DISCORD_VOICE
        } else {
            FLOW_WEB
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub mod driver_service;
#[cfg(any(test, all(windows, target_arch = "x86_64", feature = "loopback-probe")))]
mod loopback_exchange;
#[cfg(all(windows, target_arch = "x86_64", feature = "loopback-probe"))]
pub mod loopback_probe;
#[cfg(all(windows, target_arch = "x86_64"))]
pub mod reflect;
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
mod reflect_wire;
#[cfg(all(windows, target_arch = "x86_64"))]
pub mod windivert;
