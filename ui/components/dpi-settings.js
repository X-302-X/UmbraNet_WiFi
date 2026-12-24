"use strict";

// Переключатель «Медленный режим YouTube» в настройках (раздел DPI).
// Состояние хранится в %APPDATA%/UmbraNet_WiFi/dpi-settings.json и читается
// мостом при dpi_engine_start — настройка применяется при следующем запуске
// движка без правок выбранной стратегии.
(() => {
  const toggle = document.getElementById("slow-youtube-toggle");
  const status = document.getElementById("slow-youtube-status");
  const invoke = window.__TAURI_INTERNALS__?.invoke;
  if (!toggle || typeof invoke !== "function") return;

  const HINT_OFF = "";
  const HINT_ON = "Режим включён. Применится при следующем запуске движка.";

  function render(on, message) {
    toggle.classList.toggle("active", on);
    toggle.setAttribute("aria-pressed", on ? "true" : "false");
    if (status) status.textContent = message ?? (on ? HINT_ON : HINT_OFF);
  }

  invoke("dpi_slow_youtube_get")
    .then((on) => render(Boolean(on), on ? HINT_ON : HINT_OFF))
    .catch((error) => {
      toggle.disabled = true;
      render(false, `Настройка недоступна: ${String(error)}`);
    });

  toggle.addEventListener("click", async () => {
    const next = toggle.getAttribute("aria-pressed") !== "true";
    toggle.disabled = true;
    try {
      await invoke("dpi_slow_youtube_set", { enabled: next });
      render(next);
      window.umbraJournal?.add(
        "system",
        next
          ? "Медленный режим YouTube включён (wssize для googlevideo.com)."
          : "Медленный режим YouTube выключен."
      );
    } catch (error) {
      render(!next, `Не удалось сохранить: ${String(error)}`);
    } finally {
      toggle.disabled = false;
    }
  });
})();
