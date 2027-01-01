use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::State;
#[cfg(all(windows, target_arch = "x86_64"))]
use umbranet_dpi::layout::AppPaths;
use umbranet_dpi::store::{Store, View};

pub struct DpiState(Mutex<Result<Store, String>>);

impl DpiState {
    pub fn new() -> Self {
        let store = app_root().and_then(|root| Store::open_portable(&root));
        Self(Mutex::new(store))
    }
}

pub(crate) fn app_root() -> Result<PathBuf, String> {
    if cfg!(debug_assertions) {
        return Ok(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".."));
    }
    std::env::current_exe()
        .map_err(|e| format!("Не удалось определить папку программы: {e}"))?
        .parent()
        .map(|p| p.to_path_buf())
        .ok_or_else(|| "Не удалось определить папку программы".into())
}

#[tauri::command]
pub fn dpi_get(state: State<'_, DpiState>) -> Result<View, String> {
    let locked = state
        .0
        .lock()
        .map_err(|_| "Хранилище DPI недоступно".to_string())?;
    match &*locked {
        Ok(store) => store.view(),
        Err(error) => Err(error.clone()),
    }
}

#[tauri::command]
pub async fn dpi_apply(
    state: State<'_, DpiState>,
    action: String,
    value: String,
    enabled: bool,
) -> Result<View, String> {
    let mut locked = state
        .0
        .lock()
        .map_err(|_| "Хранилище DPI недоступно".to_string())?;
    match &mut *locked {
        Ok(store) => store.apply(&action, &value, enabled),
        Err(error) => Err(error.clone()),
    }
}

#[derive(Clone)]
struct StopView {
    phase: &'static str, // idle, recovering, stopping, complete, failed
    message: Option<String>,
    owned_closed: bool,
    auto_fault: bool,
    service_status: Option<&'static str>,
    probe_phase: &'static str,
    probe_message: Option<String>,
    probe_blocked: bool,
}
impl StopView {
    fn check_probe_clear(&self) -> Result<(), String> {
        if self.probe_phase == "running" || self.probe_blocked {
            Err("Loopback-проверка выполняется или её закрытие не подтверждено; остальные операции WinDivert заблокированы".into())
        } else {
            Ok(())
        }
    }
    fn probe_json(&self) -> serde_json::Value {
        serde_json::json!({"phase": self.probe_phase, "message": self.probe_message, "blocked": self.probe_blocked})
    }
    fn json(&self) -> serde_json::Value {
        serde_json::json!({"phase":self.phase, "message":self.message,
            "owned_closed":self.owned_closed, "auto_fault":self.auto_fault, "service_status":self.service_status})
    }
}
pub struct DiagnosticState(
    Arc<umbranet_dpi::diagnostics::session::Diagnostics>,
    Arc<Mutex<StopView>>,
);
impl DiagnosticState {
    pub fn probe_running_or_unknown(&self) -> bool {
        self.1
            .lock()
            .map(|gate| gate.probe_phase == "running")
            .unwrap_or(true)
    }
    pub fn new() -> Self {
        Self(
            Arc::new(umbranet_dpi::diagnostics::session::Diagnostics::new(
                std::time::Duration::from_secs(30),
            )),
            Arc::new(Mutex::new(StopView {
                phase: "idle",
                message: None,
                owned_closed: false,
                auto_fault: false,
                service_status: None,
                probe_phase: "idle",
                probe_message: None,
                probe_blocked: false,
            })),
        )
    }
}

#[tauri::command]
pub fn dpi_control_status(state: State<'_, DiagnosticState>) -> Result<serde_json::Value, String> {
    state
        .1
        .lock()
        .map(|v| v.json())
        .map_err(|_| "Состояние общей остановки недоступно".to_string())
}

#[tauri::command]
pub fn dpi_diagnostic_status(
    state: State<'_, DiagnosticState>,
) -> Result<umbranet_dpi::diagnostics::session::View, String> {
    state.0.view()
}

#[tauri::command]
pub fn dpi_loopback_status(state: State<'_, DiagnosticState>) -> Result<serde_json::Value, String> {
    state
        .1
        .lock()
        .map(|gate| gate.probe_json())
        .map_err(|_| "Состояние loopback-проверки недоступно".into())
}

/// Ручной opt-in тест в отдельном процессе, без запуска DPI.
#[tauri::command]
pub fn dpi_loopback_start(
    diagnostic: State<'_, DiagnosticState>,
    strategy: State<'_, StrategyState>,
) -> Result<serde_json::Value, String> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let mut gate = diagnostic
            .1
            .lock()
            .map_err(|_| "Состояние общей остановки недоступно".to_string())?;
        gate.check_probe_clear()?;
        if matches!(gate.phase, "stopping" | "recovering" | "failed") {
            return Err("Предыдущая остановка DPI не подтверждена".into());
        }
        let view = diagnostic.0.view()?;
        if view.busy
            || matches!(
                view.phase,
                umbranet_dpi::diagnostics::session::Phase::Error
                    | umbranet_dpi::diagnostics::session::Phase::StopFailed
            )
        {
            return Err("Сначала завершите пассивную проверку и устраните её ошибки".into());
        }
        let inner = strategy.try_lock()?;
        if inner.running_id.is_some()
            || inner.channel.is_some()
            || inner.worker.is_some()
            || inner.supervisor.is_some()
            || inner.stop.is_some()
        {
            return Err("Сначала полностью остановите DPI".into());
        }
        let dll = AppPaths::new(&app_root()?).driver_dll();
        let helper = dll
            .parent()
            .ok_or("Не найдена папка драйвера")?
            .join("loopback_probe.exe");
        gate.probe_phase = "running";
        gate.probe_message = Some("Выполняется локальная проверка в отдельном процессе".into());
        let shared = diagnostic.1.clone();
        let spawn = std::thread::Builder::new().name("umbra-loopback-supervisor".into()).spawn(move || {
            let result = std::panic::catch_unwind(|| umbranet_dpi::loopback_job::run(&helper, std::time::Duration::from_secs(40)));
            if let Ok(mut gate) = shared.lock() {
                match result {
                    Ok(outcome) => {
                        gate.probe_phase = if outcome.success { "finished" } else { "error" };
                        gate.probe_blocked = outcome.spawned && !outcome.success;
                        gate.probe_message = Some(outcome.detail);
                    }
                    Err(_) => {
                        gate.probe_phase = "error";
                        gate.probe_blocked = true;
                        gate.probe_message = Some("Ошибка наблюдения за тестом; процесс и закрытие WinDivert не подтверждены".into());
                    }
                }
            }
        });
        if let Err(e) = spawn {
            gate.probe_phase = "error";
            gate.probe_message = Some(format!("Не удалось создать поток запуска проверки: {e}"));
            return Err(gate.probe_message.clone().unwrap());
        }
        drop(inner);
        Ok(gate.probe_json())
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = (diagnostic, strategy);
        Err("Loopback-проверка доступна только в Windows x64".into())
    }
}

#[tauri::command]
pub fn dpi_diagnostic_clear_events(state: State<'_, DiagnosticState>) -> Result<(), String> {
    state.0.clear_events()
}

#[tauri::command]
pub async fn dpi_diagnostic_start(
    dpi: State<'_, DpiState>,
    diagnostic: State<'_, DiagnosticState>,
) -> Result<umbranet_dpi::diagnostics::session::View, String> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        use umbranet_dpi::diagnostics::windows::WindowsBackend;
        // Start is serialized against the stop reservation.
        let gate = diagnostic
            .1
            .lock()
            .map_err(|_| "Состояние общей остановки недоступно".to_string())?;
        gate.check_probe_clear()?;
        if matches!(gate.phase, "stopping" | "recovering" | "failed") {
            return Err("Общая остановка не подтверждена; диагностика заблокирована".into());
        }
        let (plan, selected) = {
            let locked = dpi
                .0
                .lock()
                .map_err(|_| "Хранилище DPI недоступно".to_string())?;
            match &*locked {
                Ok(store) => store.diagnostic_setup()?,
                Err(error) => return Err(error.clone()),
            }
        };
        let path = AppPaths::new(&app_root()?).driver_dll();
        diagnostic
            .0
            .start(Arc::new(WindowsBackend::new(path)), plan, selected)
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = (dpi, diagnostic);
        Err("Диагностика доступна только в Windows x64".into())
    }
}

/// Отдельный пассивный NETWORK SNIFF: включает трафик других приложений на
/// web-портах, не применяет стратегии и не доказывает отсутствие LSO.
#[tauri::command]
pub async fn dpi_tcp_diagnostic_start(
    diagnostic: State<'_, DiagnosticState>,
    strategy: State<'_, StrategyState>,
) -> Result<umbranet_dpi::diagnostics::session::View, String> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let gate = diagnostic
            .1
            .lock()
            .map_err(|_| "Состояние общей остановки недоступно".to_string())?;
        gate.check_probe_clear()?;
        if matches!(gate.phase, "stopping" | "recovering" | "failed") {
            return Err("Общая остановка не подтверждена; диагностика заблокирована".into());
        }
        let inner = strategy.try_lock()?;
        if inner.running_id.is_some()
            || inner.channel.is_some()
            || inner.worker.is_some()
            || inner.supervisor.is_some()
            || inner.stop.is_some()
        {
            return Err("Сначала полностью остановите активный DPI".into());
        }
        let path = AppPaths::new(&app_root()?).driver_dll();
        diagnostic.0.start(
            Arc::new(umbranet_dpi::diagnostics::windows::TcpMetadataBackend::new(
                path,
            )),
            umbranet_dpi::capture::CapturePlan::tcp_metadata_diagnostic(),
            std::collections::BTreeSet::new(),
        )
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = (diagnostic, strategy);
        Err("Диагностика доступна только в Windows x64".into())
    }
}

#[tauri::command]
pub async fn dpi_diagnostic_stop(
    state: State<'_, DiagnosticState>,
) -> Result<umbranet_dpi::diagnostics::session::View, String> {
    state.0.stop()
}

// ---- Пресеты стратегий и управление активным движком ----

use std::sync::atomic::AtomicBool;
use umbranet_dpi::autohostlist::AutoHostList;
use umbranet_dpi::profiles::{Profiles, Summary};

#[cfg(all(windows, target_arch = "x86_64"))]
type SharedChannel = Arc<umbranet_dpi::capture::windivert::DivertChannel>;
#[cfg(not(all(windows, target_arch = "x86_64")))]
type SharedChannel = ();

pub struct StrategyView {
    pub strategies: Vec<Summary>,
    pub selected: Option<String>,
    pub running: bool,
    pub running_id: Option<String>,
    pub last_error: Option<String>,
    pub auto_domains: Vec<String>,
}

impl StrategyView {
    /// Без derive-зависимостей: мост использует только serde_json, который уже есть.
    pub fn to_json(&self) -> String {
        let strategies: Vec<String> = self
            .strategies
            .iter()
            .map(|s| {
                format!(
                    "{{\"id\":{},\"name\":{},\"file\":{},\"implementation_pending\":{}}}",
                    quote(&s.id),
                    quote(&s.name),
                    quote(&s.file),
                    s.implementation_pending
                )
            })
            .collect();
        let auto: Vec<String> = self.auto_domains.iter().map(|d| quote(d)).collect();
        format!(
            "{{\"strategies\":[{}],\"selected\":{},\"running\":{},\"running_id\":{},\"last_error\":{},\"auto_domains\":[{}]}}",
            strategies.join(","),
            opt(&self.selected),
            self.running,
            opt(&self.running_id),
            opt(&self.last_error),
            auto.join(",")
        )
    }
}

fn quote(value: &str) -> String {
    serde_json::Value::String(value.to_string()).to_string()
}

fn opt(value: &Option<String>) -> String {
    match value {
        Some(text) => quote(text),
        None => "null".to_string(),
    }
}

pub struct StrategyState {
    inner: Arc<Mutex<StrategyInner>>,
}

struct StrategyInner {
    profiles: Result<Profiles, String>,
    stop: Option<Arc<AtomicBool>>,
    channel: Option<SharedChannel>,
    worker: Option<umbranet_dpi::capture::active_stop::Worker>,
    supervisor: Option<Arc<umbranet_dpi::capture::active_supervisor::Supervisor>>,
    events: Option<std::sync::mpsc::Receiver<String>>,
    /// Счётчики движка, которые рабочий поток обновляет, а UI читает.
    #[cfg(all(windows, target_arch = "x86_64"))]
    live_stats: Option<Arc<Mutex<umbranet_dpi::engine::EngineStats>>>,
    running_id: Option<String>,
    last_error: Option<String>,
    auto_domains: Vec<String>,
}

impl StrategyState {
    pub fn new() -> Self {
        let profiles = app_root()
            .map(|root| umbranet_dpi::layout::AppPaths::new(&root).strategy_dir())
            .and_then(|dir| Profiles::load(&dir))
            .and_then(|p| {
                p.ensure_selected()?;
                Ok(p)
            });
        Self {
            inner: Arc::new(Mutex::new(StrategyInner {
                profiles,
                stop: None,
                channel: None,
                worker: None,
                supervisor: None,
                events: None,
                #[cfg(all(windows, target_arch = "x86_64"))]
                live_stats: None,
                running_id: None,
                last_error: None,
                auto_domains: Vec::new(),
            })),
        }
    }

    fn try_lock(&self) -> Result<std::sync::MutexGuard<'_, StrategyInner>, String> {
        self.inner
            .lock()
            .map_err(|_| "Состояние стратегий недоступно".to_string())
    }
}

fn drain_events(inner: &mut StrategyInner) {
    if let Some(rx) = &inner.events {
        while let Ok(text) = rx.try_recv() {
            inner.last_error = Some(text);
        }
    }
    // Не считать worker освобождённым только по событию ошибки.
    // До включения активного Start требуется автоматический безопасный cleanup.
}

fn build_view(inner: &mut StrategyInner) -> StrategyView {
    let (strategies, selected, profiles_error) = match &inner.profiles {
        Ok(profiles) => (profiles.list(), profiles.selected_id(), None),
        Err(error) => (Vec::new(), None, Some(error.clone())),
    };
    StrategyView {
        strategies,
        selected,
        running: inner.running_id.is_some(),
        running_id: inner.running_id.clone(),
        last_error: profiles_error.or_else(|| inner.last_error.clone()),
        auto_domains: inner.auto_domains.clone(),
    }
}

#[tauri::command]
pub fn dpi_strategy_list(state: State<'_, StrategyState>) -> Result<String, String> {
    let mut inner = state.try_lock()?;
    drain_events(&mut inner);
    Ok(build_view(&mut inner).to_json())
}

#[tauri::command]
pub fn dpi_strategy_select(state: State<'_, StrategyState>, id: String) -> Result<String, String> {
    let mut inner = state.try_lock()?;
    if inner.running_id.is_some()
        || inner.channel.is_some()
        || inner.worker.is_some()
        || inner.supervisor.is_some()
        || inner.stop.is_some()
    {
        return Err("Сначала полностью остановите DPI, затем меняйте стратегию".into());
    }
    {
        let profiles = match &inner.profiles {
            Ok(profiles) => profiles,
            Err(error) => return Err(error.clone()),
        };
        profiles.select(&id)?;
    }
    inner.last_error = None;
    Ok(build_view(&mut inner).to_json())
}

/// Включает активный движок на выбранной стратегии.
/// Требует прав администратора и наличия WinDivert.dll рядом с драйвером.
#[tauri::command]
pub async fn dpi_engine_start(
    state: State<'_, StrategyState>,
    diagnostic: State<'_, DiagnosticState>,
    dpi: State<'_, DpiState>,
) -> Result<String, String> {
    // Эта блокировка остаётся до безопасного запуска, автоочистки и Windows-проверок.
    umbranet_dpi::safety::active_start_guard().map_err(str::to_string)?;
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        // Сериализуем подготовку, открытие и публикацию с общей остановкой и диагностикой.
        let mut gate = diagnostic
            .1
            .lock()
            .map_err(|_| "Состояние общей остановки недоступно".to_string())?;
        gate.check_probe_clear()?;
        if matches!(gate.phase, "stopping" | "recovering" | "failed") {
            return Err("Предыдущая остановка DPI не подтверждена".into());
        }
        if diagnostic.0.view()?.busy {
            return Err("Сначала остановите пассивную проверку".into());
        }
        // Обе блокировки держатся одновременно, поэтому выбранный профиль и
        // цели фиксируются вместе, до открытия канала и запуска рабочего потока.
        let mut inner = state.try_lock()?;
        let (id, plan, dll) = {
            if inner.running_id.is_some() {
                return Ok(build_view(&mut inner).to_json());
            }
            let profiles = match &inner.profiles {
                Ok(p) => p,
                Err(error) => return Err(error.clone()),
            };
            let store = dpi
                .0
                .lock()
                .map_err(|_| "Хранилище DPI недоступно".to_string())?;
            let store = match &*store {
                Ok(store) => store,
                Err(error) => return Err(error.clone()),
            };
            let plan = store.prepare_selected_session(profiles)?;
            // «Медленный режим YouTube»: wssize только для googlevideo.com,
            // включается переключателем в настройках (dpi-settings.json).
            let plan = if crate::dpi_settings::slow_youtube_enabled() {
                plan.with_wssize_scope(Some(umbranet_dpi::traffic::filter::HostList::from_lines([
                    "googlevideo.com",
                ])))
            } else {
                plan
            };
            plan.check_known_limits()?;
            let id = plan.strategy().id.clone();
            let paths = AppPaths::new(&app_root()?);
            // Без файлов драйвера открывать нечего: это не «небезопасно», а «нечего запускать».
            umbranet_dpi::safety::check_driver_files(&paths.driver_dll(), &paths.driver_sys())?;
            (id, plan, paths.driver_dll())
        };
        let filter = plan.active_capture_filter()?;
        let auto = AutoHostList::load(&AppPaths::new(&app_root()?).strategy_dir());
        let auto_domains = auto.domains();
        // Движок обрабатывает пакеты в живом цикле (run_channel -> process_packet).
        let mut engine = plan.make_guarded_engine(Some(auto))?;

        let channel = match umbranet_dpi::capture::windivert::DivertChannel::open(&dll, filter) {
            Ok(channel) => Arc::new(channel),
            Err(e) => {
                inner.last_error = Some(format!("Не удалось открыть WinDivert: {e}"));
                return Ok(build_view(&mut inner).to_json());
            }
        };

        let stop = Arc::new(AtomicBool::new(false));
        let supervisor = Arc::new(umbranet_dpi::capture::active_supervisor::Supervisor::new());
        let thread_stop = Arc::clone(&stop);
        let thread_channel = Arc::clone(&channel);
        let thread_supervisor = Arc::clone(&supervisor);
        let thread_gate = Arc::clone(&diagnostic.1);
        let thread_strategy = Arc::clone(&state.inner);
        let (events_tx, events_rx) = std::sync::mpsc::channel::<String>();
        // Счётчики, которые рабочий поток обновляет, а UI читает раз в 10 секунд.
        let live_stats = Arc::new(Mutex::new(umbranet_dpi::engine::EngineStats::default()));
        let thread_stats = Arc::clone(&live_stats);
        let handle = match std::thread::Builder::new().name("umbra-dpi-worker".into()).spawn(move || {
            let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                engine.run_channel_with_stats(&thread_channel, &thread_stop, &thread_stats)
            })) {
                Ok(result) => result.map_err(|error| error.to_string()),
                Err(_) => Err("panic рабочего потока DPI".to_string()),
            };
            if let Some(report) = thread_supervisor.finish_worker(&*thread_channel, &thread_stop, &result, || {
                if let Ok(mut gate) = thread_gate.lock() {
                    if gate.phase == "idle" {
                        gate.phase = "recovering";
                        gate.message = Some("Рабочий поток DPI завершился неожиданно; закрываем собственный канал".into());
                    }
                }
            }) {
                let _ = events_tx.send(report.message.clone());
                // Если пользователь уже запросил Stop, итог установит его поток.
                // Порядок блокировок совпадает с запуском и остановкой: gate → strategy.
                if let Ok(mut gate) = thread_gate.lock() {
                    if gate.phase == "recovering" || gate.phase == "idle" || gate.phase == "failed" || (gate.phase == "stopping" && report.after_failed_user_shutdown) {
                        let stopping = gate.phase == "stopping";
                        let previous = gate.message.take();
                        if !stopping { gate.phase = "failed"; }
                        gate.owned_closed = report.owned_closed;
                        gate.auto_fault = true;
                        gate.message = Some(match previous { Some(text) => format!("{text}; {}", report.message), None => report.message.clone() });
                        if let Ok(mut strategy) = thread_strategy.lock() {
                            strategy.last_error = Some(report.message.clone());
                            strategy.running_id = None;
                        }
                    }
                }
                Err(report.message)
            } else {
                if let Err(error) = &result { let _ = events_tx.send(format!("Движок остановлен: {error}")); }
                result
            }
        }) {
            Ok(handle) => handle,
            Err(error) => {
                // Поток не создан; только этот поток владеет каналом.
                use umbranet_dpi::capture::active_stop::ActiveChannel;
                let shutdown = channel.shutdown_recv();
                let close = channel.close_checked();
                let message = format!("Не удалось создать поток DPI: {error}; shutdown: {}; close: {}", shutdown.err().map_or_else(|| "ok".into(), |e| e.to_string()), close.as_ref().err().map_or_else(|| "ok".into(), |e| e.to_string()));
                gate.phase = "failed";
                gate.owned_closed = close.is_ok();
                gate.message = Some(message.clone());
                inner.last_error = Some(message.clone());
                if close.is_err() { inner.channel = Some(channel); }
                return Err(message);
            }
        };

        inner.stop = Some(stop);
        inner.channel = Some(channel);
        inner.worker = Some(handle);
        inner.supervisor = Some(supervisor);
        inner.events = Some(events_rx);
        inner.live_stats = Some(live_stats);
        inner.auto_domains = auto_domains;
        inner.running_id = Some(id);
        inner.last_error = None;
        *gate = StopView {
            phase: "idle",
            message: None,
            owned_closed: false,
            auto_fault: false,
            service_status: None,
            probe_phase: "idle",
            probe_message: None,
            probe_blocked: false,
        };
        Ok(build_view(&mut inner).to_json())
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = (state, diagnostic, dpi);
        Err("Активный движок доступен только в Windows x64".into())
    }
}

// Порядок: собственный shutdown -> join -> проверенное close -> диагностика -> SCM.
// Всё потенциально блокирующее выполняется только в выделенном потоке.
#[cfg(all(windows, target_arch = "x86_64"))]
fn run_common_stop(
    strategy: Arc<Mutex<StrategyInner>>,
    diagnostics: Arc<umbranet_dpi::diagnostics::session::Diagnostics>,
    control: Arc<Mutex<StopView>>,
) -> Result<(Option<String>, &'static str), String> {
    use umbranet_dpi::capture::active_stop::Outcome;
    use umbranet_dpi::capture::active_supervisor::StopClaim;
    let (flag, channel, worker, supervisor, claim) = {
        let mut inner = strategy
            .lock()
            .map_err(|_| "Состояние DPI недоступно".to_string())?;
        let flag = inner.stop.clone().ok_or("Нет флага остановки DPI")?;
        let channel = inner.channel.clone().ok_or("Нет канала DPI")?;
        let supervisor = inner
            .supervisor
            .clone()
            .ok_or("Нет координатора остановки DPI")?;
        if inner.worker.is_none() {
            return Err("Нет потока DPI".into());
        }
        // Владельца выбираем только после успешного создания потока Stop.
        let claim = supervisor.reserve_user_stop();
        if claim == StopClaim::AlreadyClaimed {
            return Err("Владелец остановки DPI уже выбран".into());
        }
        let worker = inner.worker.take().ok_or("Нет потока DPI")?;
        (flag, channel, worker, supervisor, claim)
    };
    let worker_error = match supervisor.stop(claim, &*channel, &flag, worker) {
        Outcome::ShutdownFailed { worker, error } => {
            // Сохраняем handle даже при ошибке shutdown. Поток может ещё работать;
            // его результат нельзя объявить успешным или потерять.
            if let Ok(mut inner) = strategy.lock() {
                drain_events(&mut inner);
                let message = match &inner.last_error {
                    Some(previous) => format!("{error}; {previous}"),
                    None => error,
                };
                inner.worker = Some(worker);
                return Err(message);
            }
            return Err(format!("{error}; состояние потока DPI недоступно"));
        }
        Outcome::CloseFailed { error } => return Err(error),
        Outcome::Closed { worker_error } => worker_error,
    };
    // Даже после join и close нельзя уничтожать единственного владельца
    // неопределённого оригинала. Неизвестность mutex также не считается пустой
    // ячейкой; в этом случае ресурсы остаются в состоянии ошибки.
    let retained_status = supervisor
        .retained_failure_status()
        .map_err(|_| "Состояние сохранённой записи DPI недоступно".to_string())?;
    // Подтверждённое удаление записи тоже не превращает прежнюю ошибку в успех.
    let keep_supervisor = retained_status.present || retained_status.discarded_after_acknowledgement;
    {
        let mut inner = strategy
            .lock()
            .map_err(|_| "Состояние DPI недоступно после закрытия".to_string())?;
        inner.channel = None;
        inner.stop = None;
        if !keep_supervisor {
            inner.supervisor = None;
        }
        inner.running_id = None;
        drain_events(&mut inner);
        inner.events = None;
    }
    drop(channel);
    {
        let mut view = control
            .lock()
            .map_err(|_| "Состояние общей остановки недоступно".to_string())?;
        view.owned_closed = true;
        view.message = worker_error.clone();
    }
    if keep_supervisor {
        // Удаление записи не отменяет неопределённость исходной отправки и не
        // разрешает автоматически повторить её или остановить общую службу.
        let message = if retained_status.present {
            "Сохранена неопределённая запись DPI; доставка не подтверждена. Закрытие приложения уничтожит запись; общая служба автоматически не останавливалась"
        } else {
            "Запись DPI удалена после подтверждения; доставка не подтверждена, общая служба автоматически не останавливалась"
        };
        return Err(message.into());
    }
    // Диагностический handle тоже нужно закрыть до остановки общей службы.
    let mut view = diagnostics.view()?;
    if view.busy {
        view = diagnostics.stop()?;
    }
    let begin = std::time::Instant::now();
    while view.busy && view.phase != umbranet_dpi::diagnostics::session::Phase::StopFailed {
        if begin.elapsed() >= std::time::Duration::from_secs(10) {
            return Err("Пассивная проверка ещё не закрыта; общая служба не остановлена".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        view = diagnostics.view()?;
    }
    if view.busy || view.phase == umbranet_dpi::diagnostics::session::Phase::Error {
        return Err(format!(
            "Не подтверждено закрытие пассивной проверки: {}. Общая служба не остановлена",
            view.message
                .unwrap_or_else(|| "состояние неизвестно".into())
        ));
    }
    let service = umbranet_dpi::capture::driver_service::request_stop_and_confirm(
        std::time::Duration::from_secs(10),
    )
    .map_err(|e| format!("Не подтверждена остановка службы WinDivert: {e}"))?;
    // Это статус SCM, не подтверждение выгрузки всех экземпляров драйвера.
    Ok((worker_error, service.status))
}

#[tauri::command]
pub fn dpi_engine_stop(
    state: State<'_, StrategyState>,
    diagnostic: State<'_, DiagnosticState>,
) -> Result<serde_json::Value, String> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let mut gate = diagnostic
            .1
            .lock()
            .map_err(|_| "Состояние общей остановки недоступно".to_string())?;
        gate.check_probe_clear()?;
        if gate.phase == "stopping" {
            return Ok(gate.json());
        }
        // После подтверждённого автоматического закрытия та же кнопка Stop
        // может явно запросить остановку общей службы. Не повторяем close handle.
        if gate.phase == "failed" && !(gate.auto_fault && gate.owned_closed) {
            return Err(gate
                .message
                .clone()
                .unwrap_or_else(|| "Остановка не подтверждена".into()));
        }
        {
            let inner = state.try_lock()?;
            if inner.running_id.is_none()
                && inner.channel.is_none()
                && inner.worker.is_none()
                && inner.supervisor.is_none()
                && inner.stop.is_none()
            {
                return Err(
                    "Активная сессия DPI не запущена; общая служба не останавливалась".into(),
                );
            }
            if inner.stop.is_none()
                || inner.channel.is_none()
                || inner.worker.is_none()
                || inner.supervisor.is_none()
            {
                gate.phase = "failed";
                gate.message =
                    Some("Состояние ресурсов DPI неполное; остановка не подтверждена".into());
                return Err(gate.message.clone().unwrap());
            }
        }
        *gate = StopView {
            phase: "stopping",
            message: None,
            owned_closed: false,
            auto_fault: false,
            service_status: None,
            probe_phase: "idle",
            probe_message: None,
            probe_blocked: false,
        };
        let strategy = state.inner.clone();
        let diagnostics = diagnostic.0.clone();
        let control = diagnostic.1.clone();
        let spawn = std::thread::Builder::new().name("umbra-dpi-stop".into()).spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_common_stop(strategy, diagnostics, control.clone())));
            if let Ok(mut gate) = control.lock() {
                match outcome {
                    Ok(Ok((worker_error, service))) => {
                        gate.service_status = Some(service);
                        if let Some(error) = worker_error { gate.phase = "failed"; gate.message = Some(error); }
                        else { gate.phase = "complete"; }
                    }
                    Ok(Err(error)) => {
                        gate.phase = "failed";
                        gate.message = Some(match gate.message.take() { Some(previous) => format!("{previous}; {error}"), None => error });
                    }
                    Err(_) => {
                        gate.phase = "failed";
                        let error = "Ошибка общей остановки DPI (panic); состояние ресурсов не подтверждено";
                        gate.message = Some(match gate.message.take() { Some(previous) => format!("{previous}; {error}"), None => error.into() });
                    }
                }
            }
        });
        if let Err(error) = spawn {
            gate.phase = "failed";
            gate.message = Some(format!("Не удалось запустить остановку DPI: {error}. Рабочий поток может продолжать работу; общая служба не останавливалась."));
            return Err(gate.message.clone().unwrap());
        }
        Ok(gate.json())
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = (state, diagnostic);
        Err("Остановка DPI доступна только в Windows x64".into())
    }
}

/// Очищает автоматически собранный список доменов.
/// Счётчики работающего движка для журнала UI.
///
/// Читаются раз в 10 секунд, пока DPI запущен. Отдают только числа и короткий
/// список доменов — никакого содержимого трафика.
#[tauri::command]
pub fn dpi_engine_stats(state: State<'_, StrategyState>) -> Result<String, String> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let inner = state.try_lock()?;
        let running = inner.running_id.is_some();
        let armed = opt(&inner.running_id);
        let snapshot = match &inner.live_stats {
            Some(shared) => shared
                .lock()
                .map_err(|_| "Счётчики движка недоступны".to_string())?
                .clone(),
            None => umbranet_dpi::engine::EngineStats::default(),
        };
        let hosts: Vec<String> = snapshot.hosts.iter().map(|h| quote(h)).collect();
        return Ok(format!(
            "{{\"running\":{},\"seen\":{},\"tcp_desynced\":{},\"udp_desynced\":{},\"hosts_matched\":{},\"udp_bindings\":{},\"packets_changed\":{},\"uptime_secs\":{},\"payload_filtered\":{},\"tcp_ech\":{},\"tcp_no_host\":{},\"tcp_host_miss\":{},\"tcp_by_address\":{},\"udp_unbound\":{},\"quic_sni_matched\":{},\"quic_sni_miss\":{},\"quic_flows_full\":{},\"ipfrag_applied\":{},\"wg_faked\":{},\"wssize_clamped\":{},\"wssize_compensated\":{},\"http_tampered\":{},\"udp_len_applied\":{},\"dht_applied\":{},\"synack_sent\":{},\"strategy\":{},\"hosts\":[{}]}}",
            running,
            snapshot.seen,
            snapshot.tcp_desynced,
            snapshot.udp_desynced,
            snapshot.hosts_matched,
            snapshot.udp_bindings,
            snapshot.packets_changed,
            snapshot.uptime_secs,
            snapshot.payload_filtered,
            snapshot.tcp_ech,
            snapshot.tcp_no_host,
            snapshot.tcp_host_miss,
            snapshot.tcp_by_address,
            snapshot.udp_unbound,
            snapshot.quic_sni_matched,
            snapshot.quic_sni_miss,
            snapshot.quic_flows_full,
            snapshot.ipfrag_applied,
            snapshot.wg_faked,
            snapshot.wssize_clamped,
            snapshot.wssize_compensated,
            snapshot.http_tampered,
            snapshot.udp_len_applied,
            snapshot.dht_applied,
            snapshot.synack_sent,
            armed,
            hosts.join(",")
        ));
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = state;
        Ok("{\"running\":false,\"seen\":0,\"tcp_desynced\":0,\"udp_desynced\":0,\"hosts_matched\":0,\"udp_bindings\":0,\"packets_changed\":0,\"uptime_secs\":0,\"payload_filtered\":0,\"tcp_ech\":0,\"tcp_no_host\":0,\"tcp_host_miss\":0,\"tcp_by_address\":0,\"udp_unbound\":0,\"quic_sni_matched\":0,\"quic_sni_miss\":0,\"quic_flows_full\":0,\"ipfrag_applied\":0,\"wg_faked\":0,\"wssize_clamped\":0,\"wssize_compensated\":0,\"http_tampered\":0,\"udp_len_applied\":0,\"dht_applied\":0,\"synack_sent\":0,\"strategy\":null,\"hosts\":[]}".to_string())
    }
}

/// Проверка работоспособности выбранной стратегии: настоящие HTTPS-запросы
/// мимо системного прокси (curl --noproxy '*') через запущенный движок.
/// При выключенном движке — ошибка: замер измеряет стратегию, а не «интернет».
#[tauri::command]
pub fn dpi_strategy_probe(state: State<'_, StrategyState>) -> Result<String, String> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        {
            let inner = state.try_lock()?;
            if inner.running_id.is_none() {
                return Err(
                    "Сначала запустите DPI: проверка измеряет стратегию, а не интернет".into(),
                );
            }
        }
        const TARGETS: [&str; 3] = [
            "https://www.youtube.com/",
            "https://i.ytimg.com/",
            "https://googlevideo.com/",
        ];
        // Три curl.exe независимы — запускаем параллельно: суммарное время
        // проверки ~10 с вместо до 30 при последовательном обходе.
        fn probe_one(url: &str) -> serde_json::Value {
            let output = std::process::Command::new("curl.exe")
                .args([
                    "--noproxy", "*", "-sS", "-m", "10", "-o", "NUL",
                    "-w", "%{http_code} %{time_total}", url,
                ])
                .output();
            match output {
                Ok(out) => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let mut parts = stdout.split_whitespace();
                    let code = parts.next().unwrap_or("000").to_string();
                    let seconds = parts
                        .next()
                        .and_then(|value| value.parse::<f64>().ok())
                        .unwrap_or(0.0);
                    let stderr: String = String::from_utf8_lossy(&out.stderr)
                        .trim()
                        .chars()
                        .take(200)
                        .collect();
                    serde_json::json!({
                        "url": url,
                        "ok": out.status.success(),
                        "http_code": code,
                        "millis": (seconds * 1000.0).round() as u64,
                        "curl_code": out.status.code().unwrap_or(-1),
                        "error": stderr,
                    })
                }
                Err(error) => serde_json::json!({
                    "url": url,
                    "ok": false,
                    "http_code": "000",
                    "millis": 0,
                    "curl_code": -1,
                    "error": format!("curl не найден: {error}"),
                }),
            }
        }
        let handles: Vec<std::thread::JoinHandle<serde_json::Value>> = TARGETS
            .iter()
            .map(|url| {
                let url = url.to_string();
                std::thread::spawn(move || probe_one(&url))
            })
            .collect();
        let mut rows = Vec::with_capacity(TARGETS.len());
        for (index, handle) in handles.into_iter().enumerate() {
            // Порядок строк фиксированный: youtube, i.ytimg, googlevideo.
            match handle.join() {
                Ok(row) => rows.push(row),
                Err(_) => rows.push(serde_json::json!({
                    "url": TARGETS[index],
                    "ok": false,
                    "http_code": "000",
                    "millis": 0,
                    "curl_code": -1,
                    "error": "поток проверки завершился с паникой",
                })),
            }
        }
        return Ok(serde_json::json!({
            "proxy": "bypassed",
            "engine_running": true,
            "targets": rows,
        })
        .to_string());
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = state;
        Err("Проверка доступна только в Windows x64".into())
    }
}

#[tauri::command]
pub fn dpi_autohostlist_clear(state: State<'_, StrategyState>) -> Result<String, String> {
    let mut inner = state.try_lock()?;
    let dir = umbranet_dpi::layout::AppPaths::new(&app_root()?).strategy_dir();
    let mut auto = AutoHostList::load(&dir);
    auto.clear()?;
    inner.auto_domains = Vec::new();
    Ok(build_view(&mut inner).to_json())
}

#[cfg(test)]
mod loopback_gate_tests {
    use super::*;
    #[test]
    fn running_and_unconfirmed_probe_exclude_other_windivert_operations() {
        let state = DiagnosticState::new();
        let mut gate = state.1.lock().unwrap();
        assert!(gate.check_probe_clear().is_ok());
        gate.probe_phase = "running";
        assert!(gate.check_probe_clear().is_err());
        gate.probe_phase = "error";
        gate.probe_blocked = true;
        assert!(gate.check_probe_clear().is_err());
        gate.probe_blocked = false;
        assert!(gate.check_probe_clear().is_ok());
    }
}
