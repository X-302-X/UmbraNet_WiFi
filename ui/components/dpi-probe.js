"use strict";

// «Проверить» на странице «Маршрутизация» (панель стратегии DPI):
// реальные HTTPS-запросы мимо системного прокси (curl --noproxy '*') через
// уже запущенный движок. Меряет выбранную сейчас стратегию на 3 целях.
(() => {
  // Оформление как у остальных компонентов: querySelector, а не getElementById —
  // так их проще покрывать фикстурными тестами core/dpi/tests/ui-*.cjs.
  const button = document.querySelector("#strategy-probe");
  const results = document.querySelector("#strategy-probe-results");
  const invoke = window.__TAURI_INTERNALS__?.invoke;
  if (!button || !results || typeof invoke !== "function") return;

  const TARGET_NAMES = {
    "https://www.youtube.com/": "www.youtube.com",
    "https://i.ytimg.com/": "i.ytimg.com",
    "https://googlevideo.com/": "googlevideo.com",
  };

  const CURL_ERRORS = {
    6: "имя не разрешилось",
    7: "соединение отклонено",
    28: "таймаут (10 с)",
    35: "ошибка TLS",
    52: "пустой ответ",
    56: "обрыв при приёме",
  };

  function describe(row) {
    if (row.ok) return `${row.http_code} · ${((row.millis ?? 0) / 1000).toFixed(2)} с`;
    const known = CURL_ERRORS[row.curl_code];
    if (known) return known;
    if (row.error) return `curl ${row.curl_code} · ${row.error}`;
    return `ошибка (${row.curl_code})`;
  }

  function render(payload) {
    let data = payload;
    if (typeof data === "string") {
      try { data = JSON.parse(data); } catch { data = null; }
    }
    const rows = Array.isArray(data?.targets) ? data.targets : [];
    results.hidden = false;
    if (rows.length === 0) {
      results.textContent = "Проверка не вернула результат.";
      return;
    }
    results.replaceChildren(
      ...rows.map((row) => {
        const div = document.createElement("div");
        div.className = `probe-row ${row.ok ? "probe-ok" : "probe-fail"}`;
        const host = document.createElement("span");
        host.textContent = TARGET_NAMES[row.url] || row.url;
        const meta = document.createElement("span");
        meta.className = "probe-meta";
        meta.textContent = describe(row);
        div.append(host, meta);
        return div;
      })
    );
  }

  button.addEventListener("click", async () => {
    button.disabled = true;
    const label = button.textContent;
    button.textContent = "Проверка…";
    results.hidden = false;
    results.textContent = "Запрашиваю 3 цели мимо системного прокси…";
    try {
      const out = await invoke("dpi_strategy_probe");
      render(out);
      window.umbraJournal?.add("system", "Пользователь запустил проверку стратегии.");
    } catch (error) {
      results.textContent = String(error);
    } finally {
      button.disabled = false;
      button.textContent = label;
    }
  });
})();
