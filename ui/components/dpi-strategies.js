"use strict";

(() => {
  const list = document.querySelector("#strategy-list");
  const count = document.querySelector("#strategy-count");
  const message = document.querySelector("#strategy-message");
  const stateLabel = document.querySelector("#engine-state");
  const autoList = document.querySelector("#auto-list");
  const autoCount = document.querySelector("#auto-count");
  const autoClear = document.querySelector("#auto-clear");
  const invoke = window.__TAURI_INTERNALS__?.invoke;
  // Тот же список стратегий, но в боковом меню главной вкладки: пользователь
  // должен видеть всю библиотеку, не уходя со страницы маршрутизации.
  const mainList = document.querySelector("#main-strategy-list");
  // Плитки на вкладке «AI-стратегии»: раньше показывали прочерк всегда,
  // потому что их никто не заполнял.
  const statTotal = document.querySelector("#stat-total");
  const statFilled = document.querySelector("#stat-filled");
  const statActive = document.querySelector("#stat-active");
  const mainStatus = document.querySelector("#main-strategy-status");

  if (!list || typeof invoke !== "function") return;

  let view = null;
  let busy = false;

  // Команды моста возвращают JSON-строку (без serde-derive в src-tauri).
  function parse(payload) {
    if (typeof payload !== "string") return payload || null;
    try {
      return JSON.parse(payload);
    } catch {
      return null;
    }
  }

  function status(text, isError = false) {
    message.textContent = text;
    message.classList.toggle("is-error", isError);
    message.hidden = !text;
  }

  // Строки списка НЕ пересоздаются: держим их по id стратегии и только обновляем
  // состояние. Только так браузеру есть что плавно анимировать — если строку
  // удалить и создать заново, фон появляется мгновенно и переход «прыгает».
  // Плавный переход возможен только если элемент НЕ покидал документ:
  // replaceChildren() отсоединяет все строки, и любой transition сбрасывается —
  // именно поэтому смена стратегии выглядела резкой. Здесь сверка по ключу:
  // существующие строки остаются на месте, двигаются только те, что реально
  // поменяли позицию.
  function reconcile(container, ordered) {
    let cursor = container.firstChild;
    for (const node of ordered) {
      if (node === cursor) {
        cursor = cursor.nextSibling;
      } else if (node.parentNode === container) {
        container.insertBefore(node, cursor); // перестановка — без отсоединения
      } else {
        container.insertBefore(node, cursor);
      }
    }
    while (cursor) {
      const next = cursor.nextSibling;
      container.removeChild(cursor);
      cursor = next;
    }
  }

  // Имя файла стратегии в strtegs_Uz — единая подпись в обоих списках.
  // `id` всегда совпадает с именем файла без .json, но берём именно file,
  // чтобы в подписи стояло ровно то, что лежит в папке.
  function strategyFile(item) {
    return item.file || `${item.id}.json`;
  }

  const rowCache = new Map(); // id -> { row, name, idEl, pending, active }

  function buildRow(item) {
    const row = document.createElement("button");
    row.type = "button";
    row.className = "strategy-row";
    row.dataset.strategy = item.id;
    row.setAttribute("role", "option");
    row.title = item.file;
    const name = document.createElement("strong");
    const idEl = document.createElement("span");
    idEl.className = "strategy-id";
    row.append(name, idEl);
    const pending = document.createElement("span");
    pending.className = "strategy-badge";
    pending.textContent = "подключение не завершено";
    const active = document.createElement("span");
    active.className = "strategy-badge";
    active.textContent = "активна";
    row.addEventListener("click", () => select(item.id));
    return { row, name, idEl, pending, active };
  }

  function syncRow(entry, item, selectedId, runningId) {
    const { row, name, idEl, pending, active } = entry;
    // Подпись — имя файла из strtegs_Uz (как в главном меню), ниже — название
    // из самого JSON, чтобы было видно, что это за стратегия.
    const file = strategyFile(item);
    if (name.textContent !== file) name.textContent = file;
    if (idEl.textContent !== item.name) idEl.textContent = item.name;
    if (idEl.title !== item.name) idEl.title = item.name;
    if (row.title !== file) {
      row.title = item.name ? `${file} — ${item.name}` : file;
    }
    const selected = String(item.id === selectedId);
    if (row.getAttribute("aria-selected") !== selected) row.setAttribute("aria-selected", selected);
    // Бейджи добавляем/убираем только при реальном изменении — иначе DOM дёргается.
    const needPending = Boolean(item.implementation_pending);
    if (needPending && !pending.isConnected) row.append(pending);
    else if (!needPending && pending.isConnected) pending.remove();
    const needActive = item.id === runningId;
    if (needActive && !active.isConnected) row.append(active);
    else if (!needActive && active.isConnected) active.remove();
  }

  function render() {
    const items = view?.strategies || [];
    if (!items.length) {
      const empty = document.createElement("div");
      empty.className = "empty-box tall";
      empty.textContent = view?.last_error || "В папке strtegs_Uz нет стратегий";
      list.replaceChildren(empty);
    }
    const ordered = [];
    for (const item of items) {
      let entry = rowCache.get(item.id);
      if (!entry) {
        entry = buildRow(item);
        rowCache.set(item.id, entry);
      }
      syncRow(entry, item, view.selected, view.running_id);
      ordered.push(entry.row);
    }
    reconcile(list, ordered);

    count.textContent = view?.selected ? `Выбрано: ${view.selected}` : "Выбрано: —";

    // Плитки: всего / заполнено / активная. Один и тот же `view`, что и у
    // списков, поэтому расхождению взяться неоткуда.
    if (statTotal) statTotal.textContent = String(items.length);
    if (statFilled) statFilled.textContent = String(items.filter((i) => i.filled).length);
    if (statActive) {
      const active = view?.running_id || (view?.running ? view?.selected : null);
      statActive.textContent = active || "—";
      statActive.title = active ? `Работает: ${active}` : "Движок выключен";
    }

    // Блока autohostlist на странице больше нет: список не расширяет выбранные
    // цели DPI, и показывать его пользователю незачем.
    const auto = autoList ? view?.auto_domains || [] : [];
    if (autoCount) autoCount.textContent = `${auto.length} доменов`;
    if (autoClear) autoClear.disabled = busy || auto.length === 0;
    if (autoList) {
      autoList.replaceChildren();
      if (!auto.length) {
        const empty = document.createElement("div");
        empty.className = "empty-box";
        empty.textContent = "Пока пусто";
        autoList.append(empty);
      }
      for (const domain of auto) {
        const row = document.createElement("div");
        row.className = "strategy-row auto-row";
        const name = document.createElement("strong");
        name.textContent = domain;
        row.append(name);
        autoList.append(row);
      }
    }
    renderMainList();

    const running = Boolean(view?.running);
    const state = running
      ? `Обход включён: ${view.running_id || view.selected || "—"}`
      : "Движок выключен";
    stateLabel.textContent = state;
    // То же состояние в главном меню, чтобы «выбрано» и «работает» не читались
    // как разные стратегии.
    if (mainStatus && !mainStatus.dataset.error) {
      mainStatus.hidden = false;
      mainStatus.textContent = view?.selected
        ? `${state} · выбрана: ${view.selected}`
        : state;
    }
  }

  // Пока движок включён, раз в 2 секунды забираем статус: так ошибки
  // (например, падение драйвера) доходят до интерфейса.
  let timer = null;
  function schedulePoll() {
    if (timer || !view?.running) return;
    timer = setInterval(async () => {
      try {
        view = parse(await invoke("dpi_strategy_list"));
        if (view?.last_error) status(view.last_error, true);
        render();
      } finally {
        if (!view?.running) {
          clearInterval(timer);
          timer = null;
        }
      }
    }, 2000);
  }

  async function refresh() {
    try {
      view = parse(await invoke("dpi_strategy_list"));
      render();
      schedulePoll();
    } catch (error) {
      status(String(error), true);
    }
  }

  // Список в главном меню: все стратегии библиотеки, выбор — сразу отсюда.
  const mainRowCache = new Map(); // id -> { row, name, note }

  function buildMainRow(item) {
    const row = document.createElement("button");
    row.type = "button";
    row.className = "picker-row";
    row.dataset.strategy = item.id;
    row.setAttribute("role", "option");
    const name = document.createElement("strong");
    const note = document.createElement("small");
    row.append(name, note);
    row.addEventListener("click", () => select(item.id));
    return { row, name, note };
  }

  function syncMainRow(entry, item, selectedId, runningId) {
    const { row, name, note } = entry;
    // Ровно та же подпись, что во вкладке «AI-стратегии»: имя файла из
    // strtegs_Uz, а ниже — состояние и название из JSON.
    const file = strategyFile(item);
    if (name.textContent !== file) name.textContent = file;
    if (row.title !== file) row.title = item.name ? `${file} — ${item.name}` : file;
    const selected = String(item.id === selectedId);
    if (row.getAttribute("aria-selected") !== selected) row.setAttribute("aria-selected", selected);
    if (row.getAttribute("aria-pressed") !== selected) row.setAttribute("aria-pressed", selected);
    const state = !item.filled ? "не заполнена"
      : item.id === runningId ? "работает"
      : item.id === selectedId ? "выбрана"
      : "готова";
    const text = item.name ? `${state} · ${item.name}` : state;
    if (note.textContent !== text) note.textContent = text;
  }

  // Список в главном меню: все стратегии библиотеки, выбор — сразу отсюда.
  function renderMainList() {
    if (!mainList) return;
    const items = view?.strategies || [];
    if (!items.length) {
      const empty = document.createElement("p");
      empty.className = "hint";
      empty.textContent = view?.last_error || "В папке strtegs_Uz нет стратегий";
      mainList.replaceChildren(empty);
      return;
    }
    const ordered = [];
    for (const item of items) {
      let entry = mainRowCache.get(item.id);
      if (!entry) {
        entry = buildMainRow(item);
        mainRowCache.set(item.id, entry);
      }
      syncMainRow(entry, item, view?.selected, view?.running_id);
      ordered.push(entry.row);
    }
    reconcile(mainList, ordered);
  }

  async function select(id) {
    if (busy || id === view?.selected) return;
    busy = true;
    try {
      view = parse(await invoke("dpi_strategy_select", { id }));
      status("");
      if (mainStatus) {
        delete mainStatus.dataset.error;
        mainStatus.hidden = true;
        mainStatus.textContent = "";
      }
    } catch (error) {
      status(String(error), true);
      if (mainStatus) {
        mainStatus.hidden = false;
        mainStatus.dataset.error = "1";
        mainStatus.textContent = String(error);
      }
    } finally {
      busy = false;
      // Оба списка рисуются из одного `view`, но явный вызов renderMainList
      // гарантирует, что главное меню обновится сразу после выбора в любом
      // направлении, а не только при следующем опросе.
      render();
      renderMainList();
    }
  }

  autoClear?.addEventListener("click", async () => {
    if (busy) return;
    busy = true;
    render();
    try {
      view = parse(await invoke("dpi_autohostlist_clear"));
      status("");
    } catch (error) {
      status(String(error), true);
    } finally {
      busy = false;
      render();
    }
  });

  refresh();
})();
