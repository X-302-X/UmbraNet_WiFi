"use strict";

(() => {
  const search = document.querySelector("#catalog-search");
  const groups = [...document.querySelectorAll(".catalog-group")];
  const empty = document.querySelector("#catalog-empty");
  search.addEventListener("input", () => {
    const query = search.value.trim().toLocaleLowerCase("ru");
    let found = 0;
    for (const group of groups) {
      let groupFound = 0;
      for (const row of group.querySelectorAll("[data-service]")) {
        const matches = row.dataset.service.includes(query);
        row.hidden = !matches;
        if (matches) { found++; groupFound++; }
      }
      group.hidden = groupFound === 0;
    }
    empty.hidden = found !== 0;
  });

  const notice = document.querySelector("#action-notice");
  const mainButton = document.querySelector(".action-start");
  const mainText = mainButton.querySelector("span");
  const restartButton = document.querySelector(".action-restart");
  let noticeTimer;
  function showNotice(text, error = false) {
    notice.textContent = text;
    notice.classList.toggle("is-error", error);
    notice.hidden = false;
    clearTimeout(noticeTimer);
    // Ошибку не скрываем по таймеру: пользователь должен успеть её прочитать.
    if (!error) noticeTimer = setTimeout(() => { notice.hidden = true; }, 6000);
  }
  // Кнопка «Перезапуск» пока ничего не делает и молчит: подсказки-заглушки убраны.

  // Mode and route pickers are visual until network components are connected.
  const modes = [...document.querySelectorAll("[data-mode]")];
  const comboTabs = [...document.querySelectorAll("[data-route-tab]")];
  const comboGroup = document.querySelector("#combo-tabs");
  const panels = { vpn: document.querySelector("#route-vpn"), dpi: document.querySelector("#route-dpi") };
  // Приложение стартует в режиме DPI: только он управляет движком,
  // поэтому «Старт» работает сразу, без ручного переключения.
  let currentMode = "dpi";
  let comboView = "vpn";
  const invoke = window.__TAURI_INTERNALS__?.invoke;
  let dpiRunning = null; // null = состояние не подтверждено
  let controlBusy = false;
  let stopUnconfirmed = false;
  let faultNeedsStop = false;
  let awaitingRecovery = false;
  let dpiWatchTimer = null;
  // Отчёт о счётчиках движка в журнал — раз в 10 секунд, пока DPI работает.
  const STATS_INTERVAL_MS = 10000;
  let statsTimer = null;
  let watchError = null;
  let recoveryNotified = false;

  function scheduleDpiWatch() {
    if (dpiWatchTimer !== null || (!awaitingRecovery && (dpiRunning !== true || stopUnconfirmed))) return;
    dpiWatchTimer = setTimeout(watchDpi, 1500);
  }
  async function watchDpi() {
    dpiWatchTimer = null;
    if (!awaitingRecovery && (dpiRunning !== true || stopUnconfirmed)) return;
    if (controlBusy) { scheduleDpiWatch(); return; }
    try {
      const control = parseStop(await invoke("dpi_control_status"));
      if (controlBusy || (!awaitingRecovery && (dpiRunning !== true || stopUnconfirmed))) { scheduleDpiWatch(); return; }
      if (awaitingRecovery) {
        if (control.phase === "failed" && control.auto_fault && control.owned_closed) {
          applyAutoFault(control);
          renderMain();
        } else scheduleDpiWatch();
        return;
      }
      if (watchError) { window.umbraJournal?.add("system", "Доступ к состоянию DPI восстановлен."); watchError = null; }
      if (control.phase === "recovering" && !recoveryNotified) {
        const text = control.message || "Рабочий поток DPI завершился неожиданно; закрываем собственный канал.";
        recoveryNotified = true;
        window.umbraJournal?.add("error", text);
        showNotice(text, true);
      }
      if (control.phase === "failed") {
        if (control.auto_fault && control.owned_closed) applyAutoFault(control);
        else applyStop(control);
        renderMain();
        return;
      }
    } catch (error) {
      if (controlBusy || (!awaitingRecovery && (dpiRunning !== true || stopUnconfirmed))) { scheduleDpiWatch(); return; }
      const text = `Не удалось получить состояние DPI: ${String(error)}`;
      if (text !== watchError) window.umbraJournal?.add("error", text);
      watchError = text;
      showNotice(text, true);
    }
    scheduleDpiWatch();
  }

  function renderMain() {
    const stopping = currentMode === "dpi" && (dpiRunning === true || faultNeedsStop);
    const unknown = currentMode === "dpi" && !faultNeedsStop && (dpiRunning === null || stopUnconfirmed);
    mainButton.dataset.state = stopping ? "stop" : "start";
    mainButton.firstChild.textContent = stopping ? "■ " : "▶ ";
    // Кнопка всегда «Старт»/«Стоп». Неподтверждённое состояние не переименовывает
    // её: она просто остаётся заблокированной до ответа движка.
    mainText.textContent = stopping ? "Стоп" : "Старт";
    mainButton.disabled = controlBusy || (currentMode === "dpi" && stopUnconfirmed);
    for (const button of modes) button.disabled = controlBusy || ((dpiRunning === true || stopUnconfirmed || faultNeedsStop) && button.dataset.mode !== "dpi");
  }
  function parseDpiView(raw) {
    const view = typeof raw === "string" ? JSON.parse(raw) : raw;
    if (!view || typeof view.running !== "boolean") throw new Error("Неизвестное состояние DPI");
    return view;
  }
  async function readDpiState() {
    if (typeof invoke !== "function") throw new Error("Управление DPI доступно только в приложении Windows");
    const view = parseDpiView(await invoke("dpi_strategy_list"));
    dpiRunning = view.running;
    scheduleDpiWatch();
    return view;
  }
  function parseStop(value) {
    const view = typeof value === "string" ? JSON.parse(value) : value;
    if (!view || !["idle", "stopping", "recovering", "complete", "failed"].includes(view.phase) || typeof view.owned_closed !== "boolean") {
      throw new Error("Неизвестное состояние общей остановки");
    }
    return view;
  }
  async function waitStop(view) {
    view = parseStop(view);
    while (view.phase === "stopping") {
      showNotice("Остановка DPI выполняется. Если она затянулась, состояние ресурсов ещё не подтверждено.", true);
      await new Promise(resolve => setTimeout(resolve, 600));
      view = parseStop(await invoke("dpi_control_status"));
    }
    return view;
  }
  function applyAutoFault(view) {
    dpiRunning = false;
    stopUnconfirmed = false;
    faultNeedsStop = true;
    awaitingRecovery = false;
    const text = `DPI завершился с ошибкой: ${view.message || "неизвестная ошибка"}. Нажмите «Стоп», чтобы попытаться остановить общую службу WinDivert.`;
    window.umbraJournal?.addRequired("error", text);
    showNotice(text, true);
  }
  function applyStop(view) {
    faultNeedsStop = false;
    awaitingRecovery = false;
    if (view.phase === "complete" && view.owned_closed && ["stopped", "absent"].includes(view.service_status)) {
      dpiRunning = false;
      stopUnconfirmed = false;
      // Технические подробности SCM остаются в журнале, но не вылезают
      // подсказкой поверх интерфейса: состояние видно по кнопке «Старт».
      window.umbraJournal?.addRequired(
        "system",
        `DPI остановлен. Служба WinDivert в SCM: ${view.service_status === "stopped" ? "остановлена" : "отсутствует"}.`
      );
      window.umbraJournal?.stopAfterDpi();
      return;
    }
    stopUnconfirmed = true;
    dpiRunning = null;
    const text = `Остановка DPI не подтверждена: ${view.message || "неизвестное состояние"}`;
    window.umbraJournal?.addRequired("error", text);
    if (view.owned_closed) window.umbraJournal?.stopAfterDpi();
    else {
      awaitingRecovery = true;
      scheduleDpiWatch();
      if (statsTimer === null) statsTimer = setInterval(pollEngineStats, STATS_INTERVAL_MS);
    }
    showNotice(text, true);
  }
  mainButton.addEventListener("click", async () => {
    if (controlBusy) return;
    if (currentMode !== "dpi") return;
    if (stopUnconfirmed) return;
    controlBusy = true;
    renderMain();
    try {
      // ── Шаг 1. Спрашиваем факт, а не верим надписи на кнопке ──────────────
      // Раньше решение принималось по локальной переменной dpiRunning, которая
      // могла разойтись с движком. Отсюда и «работает на угад».
      let running;
      try {
        running = parseDpiView(await invoke("dpi_strategy_list")).running;
      } catch (error) {
        // Состояние узнать нельзя — ничего не отправляем, чтобы не нажать вслепую.
        throw new Error(`Не удалось узнать состояние DPI: ${String(error)}`);
      }

      // ── Шаг 2. Действие строго по факту ──────────────────────────────────
      if (running) {
        window.umbraJournal?.addRequired("system", "Пользователь нажал «Стоп» DPI.");
        const final = await waitStop(await invoke("dpi_engine_stop"));
        stopStatsPolling();
        await pollEngineStats();
        applyStop(final);
        return;
      }

      // Движок не запущен. Если предыдущая остановка не подтверждена — сначала
      // добиваем её, иначе новый старт упрётся в занятый драйвер.
      const control = parseStop(await invoke("dpi_control_status"));
      if (control.phase === "stopping") {
        applyStop(await waitStop(control));
        return;
      }
      if (control.phase === "failed" && !control.owned_closed) {
        applyStop(control);
        return;
      }

      window.umbraJournal?.add("system", "Пользователь нажал «Старт» DPI.");
      const after = parseDpiView(await invoke("dpi_engine_start"));
      if (!after.running) {
        throw new Error(after.last_error || "Движок не запустился.");
      }
      dpiRunning = true;
      stopUnconfirmed = false;
      faultNeedsStop = false;
      awaitingRecovery = false;
      recoveryNotified = false;
      window.umbraJournal?.startForDpi();
      window.umbraJournal?.add("system", "DPI запущен.");
      startStatsPolling();
      scheduleDpiWatch();
    } catch (error) {
      const text = `DPI: ${String(error)}`;
      window.umbraJournal?.add("error", text);
      showNotice(text, true);
      // После ошибки перечитываем настоящее состояние, чтобы кнопка показывала
      // факт. Если прочитать не удалось — считаем состояние неизвестным.
      try {
        const view = parseDpiView(await invoke("dpi_strategy_list"));
        dpiRunning = view.running;
        stopUnconfirmed = false;
      } catch (_) {
        dpiRunning = null;
      }
    } finally {
      controlBusy = false;
      renderMain();
    }
  });


  async function pollEngineStats() {
    if (!invoke) return;
    try {
      const raw = await invoke("dpi_engine_stats");
      const stats = typeof raw === "string" ? JSON.parse(raw) : raw;
      window.umbraJournal?.updateStats?.(stats);
    } catch (error) {
      // Счётчики не должны ломать управление движком.
      window.umbraJournal?.add?.("error", `Счётчики движка: ${String(error)}`);
    }
  }
  function startStatsPolling() {
    stopStatsPolling();
    window.umbraJournal?.resetStats?.();
    pollEngineStats();
    statsTimer = setInterval(pollEngineStats, STATS_INTERVAL_MS);
  }
  function stopStatsPolling() {
    if (statsTimer !== null) { clearInterval(statsTimer); statsTimer = null; }
  }

  function renderRoutePicker() {
    const shown = currentMode === "combo" ? comboView : currentMode;
    comboGroup.hidden = currentMode !== "combo";
    for (const [id, panel] of Object.entries(panels)) panel.hidden = id !== shown;
    for (const tab of comboTabs) {
      const selected = tab.dataset.routeTab === comboView;
      tab.classList.toggle("active", selected);
      tab.setAttribute("aria-pressed", String(selected));
    }
    for (const button of modes) button.setAttribute("aria-pressed", String(button.dataset.mode === currentMode));
  }

  // Стартовое состояние: режим DPI выбран сразу, а статус движка подтянет
  // обычный обработчик переключения режима — один путь вместо двух.
  if (typeof renderRoutePicker === "function") renderRoutePicker();
  if (typeof renderMain === "function") renderMain();

  for (const button of modes) button.addEventListener("click", async () => {
    if (controlBusy || ((dpiRunning === true || stopUnconfirmed || faultNeedsStop) && button.dataset.mode !== "dpi")) return;
    currentMode = button.dataset.mode;
    renderRoutePicker();
    renderMain();
    if (currentMode === "dpi") {
      if (dpiRunning === null && !stopUnconfirmed) {
        controlBusy = true; renderMain();
        try {
          const control = parseStop(await invoke("dpi_control_status"));
          if (control.phase === "stopping") applyStop(await waitStop(control));
          else if (control.phase === "failed" && control.auto_fault && control.owned_closed) applyAutoFault(control);
          else if (control.phase === "failed") applyStop(control);
          else await readDpiState();
        }
        catch (error) { dpiRunning = null; showNotice(`DPI: ${String(error)}`, true); }
        finally { controlBusy = false; renderMain(); }
      }
    }
  });
  for (const tab of comboTabs) tab.addEventListener("click", () => {
    comboView = tab.dataset.routeTab;
    renderRoutePicker();
  });
  for (const button of document.querySelectorAll("[data-preview-picker]")) {
    button.addEventListener("click", () => {
      const selected = button.getAttribute("aria-pressed") !== "true";
      button.setAttribute("aria-pressed", String(selected));
    });
  }
  renderRoutePicker();
  renderMain();

  for (const button of document.querySelectorAll(".catalog-row .favorite")) {
    button.addEventListener("click", () => {
      const selected = button.getAttribute("aria-pressed") !== "true";
      button.setAttribute("aria-pressed", String(selected));
      button.classList.toggle("active", selected);
      if (button.classList.contains("favorite")) button.textContent = selected ? "★" : "☆";
    });
  }

  const subtabs = [...document.querySelectorAll("[data-group][data-panel]")];
  for (const tab of subtabs) {
    tab.addEventListener("click", () => {
      for (const other of subtabs.filter(item => item.dataset.group === tab.dataset.group)) {
        const selected = other === tab;
        other.classList.toggle("active", selected);
        other.setAttribute("aria-pressed", String(selected));
        document.getElementById(other.dataset.panel).hidden = !selected;
      }
    });
  }
})();
