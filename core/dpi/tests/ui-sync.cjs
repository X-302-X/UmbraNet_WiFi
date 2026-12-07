// Единственный источник стратегий — dpi_strategy_list. Оба списка (главное меню
// и вкладка «AI-стратегии») обязаны показывать одно и то же, включая выбор.
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

class El {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.attrs = {}; this.textContent = ''; this.dataset = {}; this.listeners = {}; this.hidden = false; this.className = '';
    const classes = new Set();
    this.classList = {
      add: (c) => classes.add(c), remove: (c) => classes.delete(c),
      contains: (c) => classes.has(c),
      toggle: (c, on) => { if (on === undefined) { classes.has(c) ? classes.delete(c) : classes.add(c); } else if (on) classes.add(c); else classes.delete(c); },
    };
  }
  get firstChild() { return this.children[0] || null; }
  get nextSibling() {
    if (!this.parent) return null;
    const sib = this.parent.children;
    const i = sib.indexOf(this);
    return i >= 0 ? (sib[i + 1] || null) : null;
  }
  insertBefore(node, ref) {
    if (node.parent) node.parent.removeChild(node);
    const at = ref ? this.children.indexOf(ref) : -1;
    if (at < 0) this.children.push(node); else this.children.splice(at, 0, node);
    node.parent = this;
    return node;
  }
  set innerHTML(v) { this._html = v; }
  get innerHTML() { return this._html || ''; }
  append(...c) { this.children.push(...c); c.forEach(x => x.parent = this); }
  appendChild(c) { this.append(c); return c; }
  replaceChildren(...c) { this.children = []; this.append(...c); }
  removeChild(c) { this.children = this.children.filter(x => x !== c); }
  remove() { if (this.parent) this.parent.removeChild(this); }
  get isConnected() { return Boolean(this.parent); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(t, fn) { (this.listeners[t] = this.listeners[t] || []).push(fn); }
  querySelectorAll() { return []; }
  get innerText() { return this.textContent; }
}

const ids = {};
function make(id) { const e = new El('div'); e.id = id; ids[id] = e; return e; }

const FILES = ['discord-voice','pass-through','quic-bypass','uz1','youtube-discord-ultra','youtube-fakedsplit','youtube-seqovl','youtube-ts'];
let selected = 'youtube-seqovl';

['strategy-list','strategy-count','strategy-message','engine-state','main-strategy-list','main-strategy-status',
 'stat-total','stat-filled','stat-active'].forEach(make);

const document = {
  querySelector: (s) => ids[s.replace('#','')] || null,
  querySelectorAll: () => [],
  createElement: (t) => new El(t),
  createDocumentFragment: () => new El('fragment'),
  addEventListener: () => {},
};
const window = {
  __TAURI_INTERNALS__: { invoke: async (n, a) => {
    if (n === 'dpi_strategy_select') selected = a.id;
    if (n === 'dpi_strategy_list' || n === 'dpi_strategy_select') {
      return JSON.stringify({ strategies: FILES.map(id => ({id, name: 'Имя '+id, file: id+'.json', filled: true})),
        selected, running: null, auto_domains: [] });
    }
    return '{}';
  }},
  addEventListener: () => {},
};
const ctx = { document, window, console, JSON, String, Number, Array, Math, Boolean, Map, Set, Date,
  setTimeout, clearTimeout, setInterval: () => 0, clearInterval: () => {}, requestAnimationFrame: (f) => 0 };

const code = fs.readFileSync(path.join(__dirname, '../../../ui/components/dpi-strategies.js'), 'utf8');
vm.runInNewContext(code, ctx);

function rowsOf(list) {
  return list.children.filter(c => c.className && c.className.includes('row'));
}
// Подпись строки — имя файла из strtegs_Uz. Оно должно совпадать в обоих списках.
function labelsOf(list) {
  return rowsOf(list).map(r => (r.children.find(c => c.tagName === 'STRONG') || {}).textContent);
}

function selOf(list) {
  // В главном меню <strong> содержит id, во вкладке AI — название; поэтому
  // сравниваем по dataset.strategy, который у обеих строк ставится из view.
  return rowsOf(list).filter(r => r.getAttribute('aria-selected') === 'true')
    .map(r => r.dataset.strategy || (r.children.find(c => c.tagName === 'STRONG') || {}).textContent);
}

(async () => {
  await new Promise(r => setTimeout(r, 80));
  const main = ids['main-strategy-list'];
  const ai = ids['strategy-list'];

  const expected = FILES.map(id => id + '.json').sort();
  assert.deepStrictEqual(labelsOf(main).slice().sort(), expected, 'главное меню: подписи = имена файлов');
  assert.deepStrictEqual(labelsOf(ai).slice().sort(), expected, 'вкладка AI: подписи = имена файлов');
  assert.deepStrictEqual(labelsOf(main), labelsOf(ai), 'подписи в двух списках совпадают 1-в-1 (и порядок тоже)');
  assert.strictEqual(rowsOf(ai).length, FILES.length, 'вкладка AI показывает все стратегии');
  assert.strictEqual(rowsOf(main).length, FILES.length, 'главное меню показывает все стратегии');
  assert.deepStrictEqual(selOf(ai), ['youtube-seqovl'], 'AI: отмечена выбранная');
  assert.deepStrictEqual(selOf(main), ['youtube-seqovl'], 'главное меню: отмечена та же');

  // плитки на вкладке AI заполнены, а не прочерк
  assert.strictEqual(ids['stat-total'].textContent, String(FILES.length), 'плитка «Всего»');
  assert.strictEqual(ids['stat-filled'].textContent, String(FILES.length), 'плитка «Заполнено»');

  // выбираем uz1 через главное меню
  const uz1Row = rowsOf(main).find(r => r.dataset.strategy === 'uz1');
  assert.ok(uz1Row, 'строка uz1 в главном меню есть');
  assert.ok(uz1Row, 'строка uz1 в главном меню есть');
  uz1Row.listeners.click[0]();
  await new Promise(r => setTimeout(r, 120));

  assert.deepStrictEqual(selOf(ai), ['uz1'], 'после выбора в главном меню вкладка AI показывает uz1');
  assert.deepStrictEqual(selOf(main), ['uz1'], 'главное меню тоже показывает uz1');
  assert.deepStrictEqual(labelsOf(main), labelsOf(ai), 'после выбора подписи всё ещё совпадают 1-в-1');

  console.log('OK  ui-sync');
})().catch(e => { console.error('FAIL ui-sync:', e.message); process.exit(1); });
