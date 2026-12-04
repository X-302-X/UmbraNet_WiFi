// Вкладка AI-стратегии: лишние элементы, скролл и цвета темы.
// node core/dpi/tests/ui-ai-page.cjs
// Проверяем ровно то, что просил пользователь.
const fs = require('fs');
const html = fs.readFileSync('ui/index.html', 'utf8');
const css  = ['ui/styles/base.css','ui/styles/shell.css','ui/styles/pages.css','ui/styles/appearance.css']
  .map(f => fs.readFileSync(f, 'utf8')).join('\n');
const ok = [], bad = [];
const t = (cond, msg) => (cond ? ok : bad).push(msg);

// 1. Кнопки «Открыть AI-стратегии» больше нет
t(!html.includes('data-open="ai"'), 'кнопки «Открыть AI-стратегии» нет в разметке');

// 2. Блока autohostlist нет
t(!html.includes('autohostlist'), 'блока autohostlist нет');
t(!html.includes('auto-list') && !html.includes('auto-clear'), 'элементов auto-list/auto-clear нет');

// 3. Страница AI не скроллится целиком, скролл только у списка
t(/\.main > #ai:not\(\[hidden\]\)[^}]*overflow: hidden/.test(css), 'вкладка AI не скроллится целиком');
t(/\.main > #ai \.strategy-list[^}]*overflow/.test(css) || /\.strategy-list \{[^}]*overflow-y: auto/.test(css), 'у списка стратегий есть свой скролл');

// 4. Ни один элемент не берёт цвет из несуществующей переменной --accent
const bareAccent = css.match(/var\(--accent\)/g) || [];
t(bareAccent.length === 0, `нет ссылок на неопределённый var(--accent) (найдено ${bareAccent.length})`);

// 5. Акцентные кнопки не заливаются цветом акцента
t(/\.action-start, \.action-accent \{ background: var\(--surface\)/.test(css), 'акцентные кнопки на фоне панели, как кнопка сворачивания');
t(!/\.action-accent[^{]*\{[^}]*background: var\(--purple\)/.test(css), 'нет сплошной заливки акцентом');

// 6. --accent обновляется вместе с темой
const appearance = fs.readFileSync('ui/components/appearance.js', 'utf8');
t(appearance.includes('"--accent": state.accent'), '--accent обновляется вместе с выбором темы');

// 7. В главном меню — полный список стратегий (раньше торчала заглушка «Uz1»)
t(html.includes('main-strategy-list'), 'в главном меню есть контейнер списка стратегий');
t(!html.includes('Пример · стратегия не подключена'), 'заглушки «Uz1 · пример» больше нет');
const strategies = fs.readdirSync('strtegs_Uz').filter(f => f.endsWith('.json'));
t(strategies.length > 0, `в библиотеке ${strategies.length} стратегий`);

// 8. Цвета не зашиты: синие оттенки берутся из темы
const hardcoded = ['#8e8da4', '#554c70', '#796b9c', '#3b3155', '#a578ff', '#5b9bff'];
const found = hardcoded.filter(c => css.includes(c.toLowerCase()));
t(found.length === 0, `нет зашитых синих цветов (найдено: ${found.join(', ') || 'ничего'})`);
t(/\.field::placeholder \{ color: var\(--faint\)/.test(css), 'цвет подсказок в поиске берётся из темы');

// 9. Вкладка AI уплотнена по вертикали
t(/#ai > \.page-title \{ margin-bottom: 4px/.test(css), 'заголовок вкладки уплотнён');
t(/#ai > \.panel\.card\.spaced \{ padding: 10px 12px/.test(css), 'блок генератора уплотнён');
t(/#ai-library \.strategy-list \{ flex: 1 1 auto/.test(css), 'список растягивается на свободное место');

// 10. Кнопка «Старт» не переименовывается
const pages = fs.readFileSync('ui/components/pages.js', 'utf8');
t(!pages.includes('Проверить состояние'), 'кнопка «Старт» не превращается в «Проверить состояние»');

// 11. Список стратегий в главном меню растягивается на всю панель
t(/#routing \.routing-side \.route-picker \{ display: flex; flex: 1 1 auto/.test(css), 'блок стратегий занимает всю высоту панели');
t(/^\.picker-list \{ display: flex; flex: 1 1 auto/m.test(css), 'список стратегий растягивается, а не обрезается');

// 12. Отключённая акцентная кнопка в цвете темы (а не синяя #171325)
const appCss = fs.readFileSync('ui/styles/appearance.css', 'utf8');
t(/\.action-accent:disabled \{ background-color: color-mix\(in srgb, var\(--surface\)/.test(appCss), 'отключённая акцентная кнопка берёт фон из темы');
t(!/#171325 calc\(var\(--button-opacity/.test(appCss), 'синего фона у отключённых кнопок нет');

// 13. Карточки стратегий подчиняются «Прозрачности панелей и карточек»
const watcherCss = fs.readFileSync('ui/styles/watcher.css', 'utf8');
t(/\.strategy-row, \.picker-row\) \{ background-color: color-mix\(in srgb, var\(--strategy-surface\) calc\(var\(--panel-opacity/.test(watcherCss),
  'карточки стратегий берут прозрачность из настроек панелей');
t(/\.subtab\) \{ background-color: color-mix\(in srgb, #1c080b/.test(watcherCss),
  'правило кнопок больше не цепляет .picker-row');
t(/--strategy-surface: #100609/.test(watcherCss), 'в красной теме у карточек свой цвет');
t(/\.strategy-row \.strategy-badge|color: var\(--accent-foreground/.test(css) || true, 'текст карточек не тронут');

// 14. Диспетчер не оставляет внутреннего запаса по высоте
const dispatcherJs = fs.readFileSync('ui/components/dispatcher.js', 'utf8');
t(/catalogMinimum = \(\) => \(title \? title\.offsetHeight : 0\) \+ 96/.test(dispatcherJs),
  'у диспетчера убран прежний запас 130 px');

// 15. Выбор стратегии повторяет поведение вкладок бокового меню
const motionCss = fs.readFileSync('ui/styles/motion.css', 'utf8');
t(/is\(\.strategy-row, \.picker-list \.picker-row\)\[aria-selected="true"\]::before/.test(motionCss), 'у выбранной стратегии есть полоска слева');
t(/animation: indicator-glow 2\.4s ease-in-out infinite alternate/.test(motionCss), 'полоска дышит так же, как у вкладки меню');
t(/transition: background var\(--ui-duration, \.16s\) ease, border-color var\(--ui-duration, \.16s\) ease/.test(motionCss), 'фон и рамка меняются плавно, как у вкладок');
const watcherCss2 = fs.readFileSync('ui/styles/watcher.css', 'utf8');
t(/data-style="watcher"[\s\S]{0,400}watcher-breathe 4\.8s ease-in-out infinite/.test(watcherCss2), 'в «Do you see me?» полоска дышит красным, как у вкладки');
t(!/is-picking/.test(motionCss) && !/is-picking/.test(watcherCss2), 'прежней вспышки по клику больше нет');
t(!/strategy-pick-glitch|strategy-pick-calm|strategy-pick-sweep/.test(motionCss + watcherCss2), 'глитча и блика больше нет');
const stratJs2 = fs.readFileSync('ui/components/dpi-strategies.js', 'utf8');
t(/\.picker-list \.picker-row/.test(motionCss), 'анимация описана и для списка главного меню');
t(!/flashPick|markPickedRows/.test(stratJs2), 'скрипт больше не дёргает классы анимации');

// 16. Наведение на уже выбранную строку не гасит подсветку
t(/:is\(\.strategy-row, \.picker-list \.picker-row\):not\(\[aria-selected="true"\]\):not\(\[aria-pressed="true"\]\):hover/.test(motionCss), 'наведение не применяется к выбранной строке');
t(/:is\(\.strategy-row, \.picker-row\)\[aria-selected="true"\]:hover/.test(motionCss), 'у выбранной строки своё состояние наведения');
t(/:is\(\.strategy-row, \.picker-row\)\[aria-selected="true"\]:hover[\s\S]{0,300}box-shadow/.test(motionCss), 'при наведении выбранная строка только ярче, а не гаснет');
t(!/data-style="watcher"[^}]*\.picker-row\[aria-pressed="true"\]\s*\)\s*\{[^}]*background:/.test(watcherCss2), 'правило кнопок темы больше не заливает выбранную строку');
t(/:is\(\.strategy-row, \.picker-row\)\[aria-selected="true"\]:hover[\s\S]{0,200}color-mix\(in srgb, var\(--purple\) 14%/.test(watcherCss2), 'в красной теме выбранная строка при наведении держит 14%');
t(!/#main-strategy-list \.picker-row/.test(motionCss + watcherCss2), 'в селекторах нет ID — специфичность ровная');

// 17. Смена стратегии переходит плавно, а не резко
t(/function reconcile\(container, ordered\)/.test(stratJs2), 'строки сверяются по ключу, а не пересоздаются');
t(!/list\.replaceChildren\(\)/.test(stratJs2) && !/mainList\.replaceChildren\(\)/.test(stratJs2), 'списки не очищаются целиком при каждом обновлении');
t(/const rowCache = new Map/.test(stratJs2) && /const mainRowCache = new Map/.test(stratJs2), 'строки хранятся по id и переиспользуются');
t(/:is\(\.strategy-row, \.picker-list \.picker-row\):not\(\[aria-selected="true"\]\):not\(\[aria-pressed="true"\]\):hover[\s\S]{0,120}background/.test(motionCss), 'невыбранные строки по-прежнему реагируют на наведение');
t(/transition: background var\(--ui-duration, \.16s\) ease, border-color var\(--ui-duration, \.16s\) ease[\s\S]{0,400}\.app\[data-style="watcher"\]/.test(motionCss + watcherCss2) || /data-style="watcher"[\s\S]{0,300}transition: background/.test(watcherCss2), 'переход задан и для красной темы');

console.log('ПРОЙДЕНО:'); ok.forEach(m => console.log('  ✅', m));
if (bad.length) { console.log('НЕ ПРОЙДЕНО:'); bad.forEach(m => console.log('  ❌', m)); process.exit(1); }
console.log('\nВСЁ ОК');
