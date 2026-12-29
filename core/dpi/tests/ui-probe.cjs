// Кнопка «Проверить» в панели стратегии DPI: настоящие HTTPS-запросы мимо
// системного прокси через запущенный движок. Мок-DOM: проверяем отрисовку
// строк, сообщения об ошибке и журналирование — без сети и Tauri.
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

class Element {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.listeners = {};
    this.hidden = false;
    this.disabled = false;
    this.textContent = '';
    this.className = '';
  }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = []; this.append(...nodes); }
  addEventListener(name, cb) { this.listeners[name] = cb; }
  fire(name) { return this.listeners[name]?.(); }
  querySelectorAll() { return []; }
}

const ids = {};
for (const id of ['strategy-probe', 'strategy-probe-results']) ids[id] = new Element('div');
// В разметке results изначально hidden — как в index.html.
ids['strategy-probe-results'].hidden = true;

const document = {
  querySelector: (s) => ids[s.replace('#', '')] || null,
  createElement: (t) => new Element(t),
};

const payload = JSON.stringify({
  proxy: 'bypassed',
  engine_running: true,
  targets: [
    { url: 'https://www.youtube.com/', ok: true, http_code: '200', millis: 820, curl_code: 0, error: '' },
    { url: 'https://i.ytimg.com/', ok: false, http_code: '000', millis: 10000, curl_code: 28, error: 'curl: Timeout' },
    { url: 'https://googlevideo.com/', ok: true, http_code: '403', millis: 310, curl_code: 0, error: '' },
  ],
});

let mode = 'mixed';
const calls = [];
const entries = [];
const invoke = async (name) => {
  calls.push(name);
  if (name !== 'dpi_strategy_probe') throw new Error('неизвестная команда: ' + name);
  if (mode === 'off') throw new Error('Сначала запустите DPI: проверка измеряет стратегию, а не интернет');
  return payload;
};
const window = { __TAURI_INTERNALS__: { invoke }, umbraJournal: { add: (...v) => entries.push(v) } };
const ctx = { window, document, console, JSON, String, Number, Array, Math, Boolean, Map, Set, Date,
  setTimeout, clearTimeout, setInterval: () => 0, clearInterval: () => {} };

vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../../../ui/components/dpi-probe.js'), 'utf8'), ctx);
const tick = () => new Promise((r) => setImmediate(r));

(async () => {
  const button = ids['strategy-probe'];
  const results = ids['strategy-probe-results'];
  button.textContent = 'Проверить';
  assert.equal(button.disabled, false);
  assert.equal(results.hidden, true);

  button.fire('click');
  assert.equal(button.disabled, true, 'кнопка блокируется на время проверки');
  await tick(); await tick();

  assert(calls.includes('dpi_strategy_probe'));
  assert.equal(button.disabled, false, 'кнопка разблокируется после проверки');
  assert.equal(button.textContent, 'Проверить', 'подпись кнопки восстанавливается');
  assert.equal(results.hidden, false);
  assert.equal(results.children.length, 3, 'три целевых строки');
  assert.equal(results.children[0].className, 'probe-row probe-ok');
  assert.equal(results.children[1].className, 'probe-row probe-fail');
  assert.equal(results.children[0].children[0].textContent, 'www.youtube.com');
  assert.equal(results.children[0].children[1].textContent, '200 · 0.82 с');
  assert.equal(results.children[1].children[1].textContent, 'таймаут (10 с)');
  assert.equal(results.children[2].children[1].textContent, '403 · 0.31 с');
  assert(entries.some((e) => e[0] === 'system' && e[1].includes('проверку стратегии')), 'проверка журналируется');

  mode = 'off';
  button.fire('click');
  await tick(); await tick();
  assert(results.textContent.includes('Сначала запустите DPI'), 'отказ без движка показывается пользователю');
  assert.equal(button.disabled, false);

  console.log('Strategy probe button: rows, errors, journal and proxy note passed (mock DOM)');
})().catch((e) => { console.error(e); process.exit(1); });
