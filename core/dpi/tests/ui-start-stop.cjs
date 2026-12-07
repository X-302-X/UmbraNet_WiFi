// Проверка кнопки «Старт/Стоп»: действие выбирается по факту состояния движка,
// а не по надписи на кнопке. Именно здесь раньше было «на угад».
const fs = require('fs');
const path = require('path');
let ok = [], bad = [];
const t = (cond, msg) => (cond ? ok : bad).push(msg);

const src = fs.readFileSync(path.join(__dirname, '../../../ui/components/pages.js'), 'utf8');

// 1. Решение принимается по свежему опросу движка
t(/await invoke\("dpi_strategy_list"\)\)\.running/.test(src),
  'перед действием запрашивается настоящее состояние движка');

// 2. Нет отправки вслепую: при ошибке чтения ничего не нажимаем
t(/Не удалось узнать состояние DPI/.test(src),
  'если состояние не прочитать — команда не отправляется');

// 3. Старт и стоп разведены по факту, а не по локальной переменной
t(/if \(running\) \{[\s\S]{0,200}dpi_engine_stop/.test(src),
  'при running=true отправляется именно стоп');
t(/const after = parseDpiView\(await invoke\("dpi_engine_start"\)\)/.test(src),
  'при running=false отправляется именно старт');

// 4. После ошибки состояние перечитывается, кнопка показывает факт
t(/catch \(error\) \{[\s\S]{0,400}dpi_strategy_list[\s\S]{0,120}dpiRunning = view\.running/.test(src),
  'после ошибки кнопка приводится к реальному состоянию');

// 5. Прежнего «угадывания» не осталось
t(!/intendedStop/.test(src) && !/const expected = dpiRunning/.test(src),
  'прежняя логика по локальной переменной удалена');
t(!/Проверьте кнопку и нажмите её ещё раз/.test(src),
  'подсказки «нажмите ещё раз» больше нет');

// 6. Раздражающие подсказки убраны
['DPI запущен.\n', 'Изменённые цели применяются', 'пока не подключён'].forEach(text => {
  const re = new RegExp(`showNotice\\("[^"]*${text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`);
  t(!re.test(src), `подсказка «${text.trim()}» не показывается`);
});

// 7. Ошибки по-прежнему видны
t(/showNotice\(text, true\)/.test(src), 'ошибки всё ещё показываются');

if (bad.length) {
  console.log('НЕ ПРОЙДЕНО:');
  bad.forEach(m => console.log('  ❌', m));
  process.exit(1);
}
console.log('ПРОЙДЕНО:');
ok.forEach(m => console.log('  ✅', m));
console.log('\nВСЁ ОК');
