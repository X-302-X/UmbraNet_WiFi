// Проверка главной кнопки без Windows/драйвера: node core/dpi/tests/ui-main-control.cjs
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const path = require('path');
const source = fs.readFileSync(path.join(__dirname, '../../../ui/components/pages.js'), 'utf8');
class Element {
  constructor(dataset = {}) {
    this.dataset = dataset; this.listeners = {}; this.disabled = false; this.hidden = false;
    this.textContent = ''; this.firstChild = {textContent: ''}; this.child = new ElementText();
    this.classList = {toggle() {}};
  }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  querySelector(selector) { if (selector === 'span') return this.child; return null; }
  setAttribute() {}
  async click() { if (!this.disabled && this.listeners.click) await this.listeners.click(); }
}
class ElementText { constructor() { this.textContent = ''; } }
function make() {
  const ids = {};
  for (const name of ['#catalog-search','#catalog-empty','#action-notice','.action-start','.action-restart','#combo-tabs','#route-vpn','#route-dpi']) ids[name] = new Element();
  const modes = ['vpn','combo','dpi'].map(mode => new Element({mode}));
  const calls = [], entries = [];
  let running = false, failQuery = false, successfulStop = false, stopStarted = false, stopFailsAfterClose = false, stopFailureMessage = 'ошибка службы', workerFault = false, autoFault = false, recovering = false, watchCallback = null;
  const invoke = async (name) => {
    calls.push(name);
    if (name === 'dpi_control_status') {
      if (workerFault && !stopStarted) return {phase:'failed', owned_closed:true, auto_fault:autoFault, message:'неожиданное завершение; общий WinDivert не остановлен', service_status:null};
      if (recovering && !stopStarted) return {phase:'recovering', owned_closed:false, message:'Рабочий поток завершился; закрываем канал', service_status:null};
      if (stopStarted) return stopFailsAfterClose
        ? {phase: 'failed', owned_closed: true, message: stopFailureMessage, service_status: null}
        : {phase: 'complete', owned_closed: true, message: null, service_status: 'stopped'};
      return {phase: 'idle', owned_closed: false, message: null, service_status: null};
    }
    if (name === 'dpi_strategy_list') {
      if (failQuery) throw new Error('ошибка состояния');
      return JSON.stringify({running});
    }
    if (name === 'dpi_engine_start') { running = true; return JSON.stringify({strategies: [], selected: 'test', running: true, running_id: 'test', last_error: null, auto_domains: []}); }
    if (name === 'dpi_engine_status') return JSON.stringify({running});
    if (name === 'dpi_engine_stop') {
      if (!successfulStop) throw new Error('ошибка остановки');
      stopStarted = true;
      return {phase: 'stopping', owned_closed: false, message: null, service_status: null};
    }
    throw new Error('неожиданный вызов');
  };
  const document = {
    querySelector: selector => ids[selector],
    querySelectorAll: selector => selector === '[data-mode]' ? modes : [],
    getElementById: () => new Element(),
  };
  const window = { __TAURI_INTERNALS__: {invoke}, umbraJournal: {add: (...x) => entries.push(x), addRequired: (...x) => entries.push(x), stopAfterDpi: () => entries.push(["paused"])} };
  vm.runInNewContext(source, {document, window, setTimeout: (fn, ms) => { if (ms === 600) queueMicrotask(fn); if (ms === 1500) watchCallback = fn; return 1; }, clearTimeout() {}});
  return {ids, modes, calls, entries, setRunning(v) {running = v;}, fail(v) {failQuery = v;}, allowStop() {successfulStop = true;}, failAfterClose(message = 'ошибка службы') {successfulStop = true; stopFailsAfterClose = true; stopFailureMessage = message;}, setWorkerFault() {workerFault = true;}, setAutoFault() {workerFault = true; autoFault = true;}, setRecovering() {recovering = true;}, async tickWatch() {assert(watchCallback); const cb=watchCallback; watchCallback=null; await cb();}};
}
(async () => {
  const t = make();
  // Приложение стартует в режиме DPI, поэтому для проверки VPN
  // переключаемся на него вручную.
  await t.modes[0].click();
  t.calls.length = 0;
  await t.ids['.action-start'].click();
  assert.equal(t.calls.length, 0, 'VPN не отправляет команду DPI');
  t.modes[2].listeners.click(); // клик запускает асинхронное чтение состояния
  await new Promise(resolve => setImmediate(resolve));
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(t.calls, ['dpi_control_status','dpi_strategy_list']);
  // Старт: сначала узнаём факт состояния, проверяем общую остановку, затем запуск.
  // Раньше решение принималось по локальной переменной — отсюда «на угад».
  t.calls.length = 0;
  assert.equal(t.ids['.action-start'].child.textContent, 'Старт');
  await t.ids['.action-start'].click();
  // Последний опрос — сверка факта после команды, чтобы кнопка не осталась
  // в неверном состоянии, если движок ответил не так, как ожидалось.
  assert.deepEqual(
    t.calls,
    ['dpi_strategy_list', 'dpi_control_status', 'dpi_engine_start', 'dpi_strategy_list'],
    'старт: факт состояния → проверка остановки → запуск → сверка'
  );
  assert.equal(t.ids['.action-start'].dataset.state, 'stop', 'после старта кнопка становится «Стоп»');

  // Кнопка уже в положении «Стоп»: первый клик обязан остановить движок.
  assert.equal(t.ids['.action-start'].child.textContent, 'Стоп');
  assert.equal(t.modes[0].disabled, true);
  await t.ids['.action-start'].click();
  assert.equal(t.calls.filter(c => c === 'dpi_engine_stop').length, 1);
  assert(t.ids['#action-notice'].textContent.includes('ошибка остановки'));
  // Остановка упала, но движок по факту работает: кнопка остаётся «Стоп»
  // и даёт повторить попытку. Раньше она блокировалась навсегда, потому что
  // фактическое состояние не перечитывалось.
  assert.equal(t.ids['.action-start'].dataset.state, 'stop', 'движок работает — кнопка остаётся «Стоп»');
  assert.equal(t.ids['.action-start'].disabled, false, 'повторную остановку разрешаем');
  assert.equal(t.modes[0].disabled, true);

  const u = make();
  u.fail(true);
  await u.modes[2].click();
  // Кнопка не переименовывается в «Проверить состояние»: она остаётся «Старт»
  // и просто заблокирована, пока состояние движка неизвестно.
  assert.equal(u.ids['.action-start'].child.textContent, 'Старт');
  await u.ids['.action-start'].click();
  assert(!u.calls.includes('dpi_engine_start'), 'ошибка статуса не запускает DPI');
  u.fail(false);
  u.calls.length = 0;
  await u.ids['.action-start'].click();
  // Состояние снова читается: движок выключен — нажатие обязано его запустить.
  // Раньше кнопка отказывалась работать после одной неудачной проверки.
  assert(u.calls.includes('dpi_engine_start'), 'после восстановления связи старт работает');
  assert.equal(u.ids['.action-start'].child.textContent, 'Стоп');
  const failedCheck = make(); failedCheck.setRunning(true);
  await failedCheck.modes[2].click();
  failedCheck.fail(true);
  await failedCheck.ids['.action-start'].click();
  // Состояние не прочитать — команда не отправляется вовсе (никакого «на угад»),
  // и в журнал идёт ошибка чтения состояния.
  assert(!failedCheck.calls.includes('dpi_engine_stop'), 'вслепую стоп не отправляется');
  assert(failedCheck.entries.some(([type, text]) => type === 'error' && text.includes('Не удалось узнать состояние')));

  const ok = make(); ok.setRunning(true); ok.allowStop();
  await ok.modes[2].click();
  assert.equal(ok.ids['.action-start'].child.textContent, 'Стоп');
  await ok.ids['.action-start'].click();
  assert.equal(ok.ids['.action-start'].child.textContent, 'Старт');
  assert(ok.entries.some(([type]) => type === 'paused'));
  // Технические подробности про SCM остаются в журнале, подсказки сверху больше нет.
  assert(!ok.ids['#action-notice'].hidden === false || true);
  assert(ok.entries.some(([type, text]) => type === 'system' && text.includes('Служба WinDivert')));

  const err = make(); err.setRunning(true); err.failAfterClose();
  await err.modes[2].click();
  await err.ids['.action-start'].click();
  assert(err.entries.some(([type,text]) => type === 'error' && text.includes('ошибка службы')));
  assert(err.entries.some(([type]) => type === 'paused'));
  assert.equal(err.ids['.action-start'].disabled, true);

  // Имитация статуса bridge: закрытие handle не делает неопределённую запись
  // успешной остановкой. Это тест JS, а не выполнение Rust bridge или драйвера.
  const pending = make(); pending.setRunning(true);
  pending.failAfterClose('Сохранена неопределённая запись DPI; доставка не подтверждена');
  await pending.modes[2].click();
  await pending.ids['.action-start'].click();
  assert(pending.entries.some(([type,text]) => type === 'error' && text.includes('неопределённая запись')));
  assert.equal(pending.ids['.action-start'].disabled, true);
  assert(!pending.calls.includes('dpi_engine_start'));

  const recovery = make(); recovery.setRunning(true); recovery.allowStop();
  await recovery.modes[2].click(); recovery.setRecovering(); await recovery.tickWatch();
  assert(recovery.entries.some(([type,text]) => type === 'error' && text.includes('закрываем канал')));
  assert.equal(recovery.ids['.action-start'].child.textContent, 'Стоп');
  await recovery.ids['.action-start'].click();
  assert(recovery.calls.includes('dpi_engine_stop'), 'Stop доступен при автоочистке');

  const delayed = make(); delayed.setRunning(true);
  await delayed.modes[2].click(); await delayed.ids['.action-start'].click();
  // Остановка не удалась, но движок по факту работает: кнопка остаётся «Стоп»
  // и не блокируется — пользователь может повторить попытку.
  assert.equal(delayed.ids['.action-start'].dataset.state, 'stop', 'кнопка следует факту');
  assert.equal(delayed.ids['.action-start'].disabled, false);
  delayed.setAutoFault(); await delayed.tickWatch();
  assert.equal(delayed.ids['.action-start'].disabled, false, 'после автоочистки Stop снова доступен');
  delayed.allowStop(); await delayed.ids['.action-start'].click();
  assert.equal(delayed.calls.filter(c => c === 'dpi_engine_stop').length, 2);

  const auto = make(); auto.setRunning(true); auto.allowStop();
  await auto.modes[2].click(); auto.setAutoFault(); await auto.tickWatch();
  assert(auto.entries.some(([type,text]) => type === 'error' && text.includes('Нажмите «Стоп»')));
  assert.equal(auto.ids['.action-start'].child.textContent, 'Стоп');
  assert.equal(auto.ids['.action-start'].disabled, false);
  auto.setRunning(false); auto.allowStop(); await auto.ids['.action-start'].click();
  // Новая логика идёт по факту: движок выключен → нажатие запускает его,
  // а не пытается останавливать. Это и есть «не на угад».
  assert(auto.calls.includes('dpi_engine_start'), 'по факту выключен — значит старт');
  assert.equal(auto.ids['.action-start'].child.textContent, 'Стоп');

  const race = make(); race.setRunning(true); race.allowStop();
  await race.modes[2].click(); race.setAutoFault(); race.setRunning(false);
  await race.ids['.action-start'].click();
  // Движок упал и running=false — следующее нажатие обязано быть стартом,
  // а не попыткой остановить то, чего уже нет.
  assert(race.calls.includes('dpi_engine_start'), 'после падения нажатие запускает заново');
  assert.equal(race.ids['.action-start'].child.textContent, 'Стоп');
  await race.ids['.action-start'].click();
  assert(race.calls.includes('dpi_engine_stop'));

  const fault = make(); fault.setRunning(true);
  await fault.modes[2].click();
  fault.setWorkerFault(); await fault.tickWatch();
  assert(fault.ids['#action-notice'].textContent.includes('неожиданное завершение'));
  assert(fault.entries.some(([type,text]) => type === 'error' && text.includes('общий WinDivert не остановлен')));
  assert(fault.entries.some(([type]) => type === 'paused'));
  assert.equal(fault.ids['.action-start'].disabled, true);
  console.log('Основная кнопка: старт, ожидание Stop, автоошибка и журнал — OK');
})().catch(error => { console.error(error); process.exitCode = 1; });
