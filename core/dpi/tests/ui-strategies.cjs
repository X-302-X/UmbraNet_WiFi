// Список стратегии: старый профиль явно помечен как не подключённый.
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');
class Element {
  constructor() { this.children = []; this.dataset = {}; this.listeners = {}; this.classes = new Set(); this.parentNode = null;
    this.classList = { toggle: (n, on) => on ? this.classes.add(n) : this.classes.delete(n), add: (n) => this.classes.add(n), remove: (n) => this.classes.delete(n), contains: (n) => this.classes.has(n) }; }
  get firstChild() { return this.children[0] || null; }
  get nextSibling() { if (!this.parentNode) return null; const i = this.parentNode.children.indexOf(this); return this.parentNode.children[i + 1] || null; }
  get isConnected() { return this.parentNode !== null; }
  get textContent() { return this._text !== undefined ? this._text : this.children.map(c => c.textContent).join(''); }
  set textContent(v) { this._text = v; this.children = []; }
  append(...nodes) { for (const n of nodes) { n.parentNode = this; this.children.push(n); } }
  replaceChildren(...nodes) { for (const c of this.children) c.parentNode = null; this.children = []; this._text = undefined; this.append(...nodes); }
  insertBefore(node, ref) {
    if (node.parentNode) node.parentNode.children.splice(node.parentNode.children.indexOf(node), 1);
    const i = ref ? this.children.indexOf(ref) : this.children.length;
    this.children.splice(i < 0 ? this.children.length : i, 0, node);
    node.parentNode = this; return node;
  }
  removeChild(node) { const i = this.children.indexOf(node); if (i >= 0) this.children.splice(i, 1); node.parentNode = null; return node; }
  remove() { this.parentNode?.removeChild(this); }
  setAttribute(name, value) { this[name] = value; }
  getAttribute(name) { return this[name] !== undefined ? this[name] : null; }
  addEventListener(event, fn) { this.listeners[event] = fn; }
}
const selectors = ['#strategy-list','#strategy-count','#strategy-message','#engine-state','#auto-list','#auto-count','#auto-clear'];
const elements = Object.fromEntries(selectors.map(s => [s, new Element()]));
const calls = [];
const document = {querySelector: s => elements[s], querySelectorAll: () => [], createElement: () => new Element()};
const view = {strategies:[{id:'uz1',name:'Uz1',file:'uz1.json',implementation_pending:true}, {id:'pass-through',name:'Pass',file:'pass-through.json',implementation_pending:false}], selected:'pass-through', running:false, auto_domains:[]};
const window = {__TAURI_INTERNALS__:{invoke: async (name, args) => {calls.push([name,args]); if(name==='dpi_strategy_select') view.selected=args.id; return JSON.stringify(view);}}};
vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../../../ui/components/dpi-strategies.js'),'utf8'), {document, window, setInterval, clearInterval, setTimeout, clearTimeout});
setImmediate(async () => {
  const rows = elements['#strategy-list'].children;
  assert.equal(rows.length, 2);
  // Подпись строки — имя файла из strtegs_Uz (одинаково в обоих списках),
  // название из JSON идёт второй строкой.
  assert.equal(rows[0].children[0].textContent, 'uz1.json');
  assert.equal(rows[0].children[1].textContent, 'Uz1');
  assert.equal(rows[0].children[2].textContent, 'подключение не завершено');
  assert.equal(rows[1].children.length, 2);
  await rows[0].listeners.click();
  await new Promise(resolve => setImmediate(resolve));
  assert(calls.some(([name,args]) => name === 'dpi_strategy_select' && args.id === 'uz1'));
  assert.equal(elements['#strategy-count'].textContent, 'Выбрано: uz1');
  console.log('UI strategies: OK');
});
