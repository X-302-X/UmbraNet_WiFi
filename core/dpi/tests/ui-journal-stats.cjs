// Журнал: отчёт о счётчиках движка — одна обновляемая строка, не поток строк.
// node core/dpi/tests/ui-journal-stats.cjs
const fs = require('fs'), vm = require('vm'), assert = require('assert');

class Element {
  constructor(fragment = false) { this.fragment = fragment; this.children = []; this.listeners = {}; this.value = ''; this.textContent = ''; this.hidden = false; this.style = {}; this.scrollTop = 0; this.open = false; this.className = ''; this.title = ''; }
  get scrollHeight() { return this.children.length * 40; }
  addEventListener(k, cb) { this.listeners[k] = cb; }
  append(...nodes) { for (const n of nodes) this.children.push(...(n.fragment ? n.children : [n])); }
  replaceChildren(...nodes) { this.children = []; this.append(...nodes); }
  contains(n) { return n === this || this.children.includes(n); }
  setAttribute() {} focus() {} select() {}
  getBoundingClientRect() { return {left: 0, top: 100, width: 210, height: 80}; }
  showModal() { this.open = true; } close() { this.open = false; }
}
const ids = {};
for (const id of ['journal-list', 'journal-search', 'journal-filter', 'journal-menu', 'journal-export-button', 'journal-action-status', 'journal-save-status', 'journal-export-dialog', 'journal-export-title', 'journal-report', 'journal-copy', 'journal-copy-status', 'journal-export-redacted', 'journal-export-full', 'journal-export-close']) ids[id] = new Element();
ids['journal-filter'].value = 'all';

const document = {
  querySelector: (s) => ids[s.slice(1)],
  createElement: () => new Element(),
  createDocumentFragment: () => new Element(true),
  addEventListener() {}
};
const written = [];
const window = {
  innerWidth: 1000, innerHeight: 700, addEventListener() {},
  __TAURI_INTERNALS__: { invoke: async (name, args) => { if (name === 'journal_write') { written.push(args); return; } if (name === 'journal_ready') return 7; } }
};
vm.runInNewContext(fs.readFileSync('ui/components/logs.js', 'utf8'), {
  document, window, requestAnimationFrame: (f) => setTimeout(f, 0),
  setTimeout, clearTimeout, setInterval, clearInterval, Date, JSON, Number, String, Array, Math, console, TextEncoder
});
const J = window.umbraJournal;
assert.ok(J && typeof J.updateStats === 'function', 'umbraJournal.updateStats должен быть доступен странице');

// --- до старта DPI строки счётчиков нет: в приложении таймер ещё не запущен
setTimeout(() => {
  const before = collectText(ids['journal-list']);
  assert.strictEqual(countOf(before, 'Счётчики движка'), 0, 'до запуска DPI строки счётчиков быть не должно');
  assert.ok(before.includes('Приложение открыто'), 'служебные строки журнала на месте');

  // --- после старта: шесть отчётов подряд = одна строка, обновляющаяся
  J.startForDpi();
  for (let i = 1; i <= 6; i++) {
    J.updateStats({seen: i * 100, packets_changed: i * 7, tcp_desynced: i, udp_desynced: 2, hosts_matched: i, udp_bindings: i, uptime_secs: i * 10, hosts: ['www.youtube.com']});
  }
  setTimeout(() => {
    const text = collectText(ids['journal-list']);
    const counterRows = countOf(text, 'Счётчики движка');
    assert.strictEqual(counterRows, 1, `строка со счётчиками должна быть одна, найдено ${counterRows}`);
    assert.ok(text.includes('пакетов 600'), `строка должна показывать свежие данные, а не первое значение: ${text}`);
    assert.ok(text.includes('изменено 42'), 'должно обновляться и «изменено»');
    assert.ok(text.includes('время 00:60') || text.includes('время 01:00'), 'должно показывать время работы');
    assert.ok(text.includes('www.youtube.com'), 'в полном журнале домены видны');

    // --- в файл не льётся поток: две служебные строки сессии + один отчёт.
    // Периодические обновления меняют ту же запись, новых строк не добавляют.
    const totalRecords = written.reduce((n, call) => n + ((call && call.records) || []).length, 0);
    assert.strictEqual(totalRecords, 3, `в файл должно уйти 3 записи, ушло ${totalRecords}`);
    const statsRecords = written.flatMap(call => (call && call.records) || []).filter(r => String(r).includes('Счётчики движка'));
    assert.strictEqual(statsRecords.length, 1, 'отчёт в файле один');

    // --- стоп: строка остаётся, новые отчёты её не дублируют
    J.stopAfterDpi();
    J.updateStats({seen: 9999});
    setTimeout(() => {
      const after = collectText(ids['journal-list']);
      assert.strictEqual(countOf(after, 'Счётчики движка'), 1, 'после остановки новых строк нет');
      assert.ok(!after.includes('пакетов 9999'), 'после остановки отчёты не пишутся');

      // --- новый запуск начинает счётчики заново, но строку не дублирует
      J.startForDpi();
      J.updateStats({seen: 12, uptime_secs: 10, hosts: []});
      setTimeout(() => {
        const restarted = collectText(ids['journal-list']);
        // Новый запуск = новый сеанс, поэтому в журнале остаётся строка прошлого
        // сеанса и появляется строка текущего. Больше двух быть не должно.
        assert.strictEqual(countOf(restarted, 'Счётчики движка'), 2, 'по строке на сеанс, не больше');
        assert.ok(restarted.includes('пакетов 12'), 'после перезапуска показываются новые числа');
        // Фильтры: «Счётчики движка» показывает только отчёт, «Программа» — тоже его.
        const filterCtl = ids['journal-filter'];
        filterCtl.value = 'stats';
        filterCtl.listeners.change();
        const onlyStats = collectText(ids['journal-list']);
        assert.ok(onlyStats.includes('Счётчики движка'), 'фильтр «Счётчики движка» показывает отчёт');
        assert.ok(!onlyStats.includes('Приложение открыто'), 'фильтр «Счётчики движка» скрывает прочее');
        filterCtl.value = 'system';
        filterCtl.listeners.change();
        const sys = collectText(ids['journal-list']);
        assert.ok(sys.includes('Счётчики движка'), '«Программа» включает отчёт о счётчиках');
        assert.ok(sys.includes('Приложение открыто'), '«Программа» показывает и остальные системные строки');
        filterCtl.value = 'all';
        filterCtl.listeners.change();

        // В файле отчёт присутствует в читаемом виде — его видно после закрытия.
        const fileStats = written.flatMap(call => (call && call.records) || []).filter(r => String(r).includes('Счётчики движка'));
        assert.ok(fileStats.length >= 1 && fileStats.every(r => String(r).includes('пакетов')), 'отчёт пишется в файл с числами');
        console.log('OK  ui-journal-stats');
        process.exit(0);
      }, 30);
    }, 30);
  }, 30);
}, 30);

function collectText(node) {
  const out = [];
  (function walk(n) {
    if (!n) return;
    if (typeof n.textContent === 'string' && n.textContent.length && !(n.children || []).length) out.push(n.textContent);
    (n.children || []).forEach(walk);
  })(node);
  return out.join(' · ');
}
function countOf(text, needle) { return text.split(needle).length - 1; }
