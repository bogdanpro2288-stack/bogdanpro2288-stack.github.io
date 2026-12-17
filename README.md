# Сайт-портфолио Богдана Ходыкина

Опубликованный сайт: **https://bogdanpro2288-stack.github.io/**  
Репозиторий: https://github.com/bogdanpro2288-stack/bogdanpro2288-stack.github.io

Многостраничный статический сайт на HTML, CSS и JavaScript без сборки и бэкенда. Шрифты Inter и JetBrains Mono лежат локально в `assets/fonts/`.

## Страницы

| Файл | Страница | Что внутри |
|---|---|---|
| `index.html` | Главная | Оффер, услуги кратко, промо бесплатного «Код-аудита», избранные работы, процесс, контакты |
| `services.html` | Услуги | Подробные услуги, цены, калькулятор стоимости, FAQ |
| `works.html` | Работы | Портфолио с фильтром по направлениям |
| `code-audit.html` | Код-аудит | Бесплатный анализатор кода: 12 языков, AST-парсер tree-sitter, JSON-база правил |
| `about.html` | Обо мне | Подход к работе, принципы, ссылка на FL.ru |
| `contacts.html` | Контакты | Telegram, почта, что написать в заявке, оплата и безопасность, профиль FL.ru |
| `privacy.html` | Политика конфиденциальности | Какие данные обрабатываются, а какие нет |
| `404.html` | Страница не найдена | Показывается GitHub Pages для несуществующих адресов |

## Структура

```
portfolio/
├── index.html, services.html, works.html, code-audit.html, about.html, contacts.html, privacy.html, 404.html
├── styles.css                  # стили сайта
├── script.js                   # меню, фильтр работ, анимации
├── config.js                   # контакты, цены калькулятора, список работ
├── js-init.js                  # добавляет класс .js до отрисовки
├── code-audit.html / .css      # страница и стили инструмента
├── code-audit.js               # ядро: определение языка, tree-sitter, правила, интерфейс (ES-модуль)
├── code-audit-detectors.js     # нестандартные детекторы (C++ структуры, Python taint-подобные проверки)
├── rules/                      # JSON-база правил по языкам (12 файлов)
│   ├── js.json, ts.json, python.json, cpp.json, csharp.json, c.json
│   └── java.json, php.json, go.json, rust.json, html.json, sql.json
├── vendor/                     # локальные WASM: web-tree-sitter + 12 грамматик
├── assets/                     # favicon, og-cover.png, шрифты
├── robots.txt, sitemap.xml, .nojekyll
└── README.md
```

## 1. Контакты и настройки

В `config.js` блок `SITE`: имя, `flUrl`, `telegramUrl`, `telegramHandle`, `email`.  
Цены калькулятора — `PRICING`, список работ — `PROJECTS`.

## 2. Как устроен «Код-аудит»

- **Всё в браузере.** Код никуда не отправляется. `code-audit.js` — ES-модуль, который лениво загружает `web-tree-sitter` и WASM-грамматику только для выбранного языка.
- **Сначала язык.** Эвристики определяют язык и уверенность в процентах; язык всегда можно выбрать вручную в списке. 12 языков: JavaScript, TypeScript, Python, C++, C#, C, Java, PHP, Go, Rust, HTML, SQL.
- **AST-парсер.** tree-sitter разбирает код и находит синтаксические ошибки (категория «Синтаксис»). Комментарии маскируются по AST, чтобы правила не срабатывали на закомментированный код.
- **JSON-правила.** `rules/<язык>.json` — самодостаточная база правил для языка: `{id, category, severity, cwe?, title, message, advice, pattern+flags | detector, scope?, allowInComments?}`. Сейчас **140 уникальных правил** (249 записей по языкам): 156 security-вхождений, 49 багов, 32 качества, 12 синтаксиса.
- **Категории:** `security` (Безопасность), `bug` (Баг), `syntax` (Синтаксис), `quality` (Качество). Важность: `critical`, `warning`, `info`. Для многих правил указан CWE со ссылкой на MITRE.
- **Детекторы.** В `code-audit-detectors.js` — правила, которым мало регулярки: правило трёх, возврат указателя на элемент контейнера, nullable-указатели, утечки `new`/`malloc`, неинициализированные переменные, присваивание в условии, а для Python — мини-анализ потока данных от `request.*` к редиректам, файлам, HTTP-запросам и HTML-ответам.
- **Сообщения** дружелюбные, на «ты»: что случилось, почему это плохо и как исправить.
- **Лимит:** один фрагмент — до **100 строк**. Если строк больше, анализ не запускается: инструмент показывает дружелюбное сообщение и просит разбить код на части (так браузер не подвисает на огромных файлах).
- **Отчёт:** уровень важности, категория, строка, фрагмент кода, объяснение, совет, CWE-ссылка; кнопка «Скопировать отчёт».

### Правила по языкам

- **JavaScript / TypeScript:** eval/Function, innerHTML, секреты, localStorage, postMessage, отладочный вывод, циклы `<= length`, `var`, сравнение с NaN, Math.random, `any`, `@ts-ignore`.
- **HTML:** inline-обработчики, `target="_blank"` без noopener, `javascript:`, iframe без sandbox, inline script, отсутствие CSP, форма без method, img без alt.
- **Python:** eval/exec, compile(exec), shell=True/os.system, SQL-форматирование, pickle/yaml, verify=False, debug=True, слабые хеши и шифры (MD5/SHA1/DES/RC4), быстрый хеш пароля, `ssl` без проверки, OpenSSL без verify, `mktemp`, случайный `random`, статический IV, короткий RSA, XXE (lxml/XMLParser/sax/stdlib), FTP, cookie без Secure, SSRF, open redirect, path traversal, XSS в ответе, отсутствие autoescape в Jinja, hardcoded-секреты и пароли, `assert` в проверках, `except: pass`, бесконечный `continue` в except, `is` со строками, изменяемые аргументы по умолчанию, запросы без timeout.
- **C++:** циклы `<= size()`, целочисленное деление, erase в цикле, пропущенная `;`, `strcpy`/`sprintf`, `printf` с не-константной форматной строкой, деление на ноль, `using namespace`, неинициализированные переменные, `if (x = ...)`, утечки `new`, возможный `nullptr`, правило трёх/пяти (double free), возврат указателя на элемент контейнера.
- **C:** небезопасные строки, `sizeof` в цикле, `%s` в scanf, целочисленное деление, неинициализированные переменные, присваивание в условии, утечки `malloc`, `printf` format string, деление на ноль, missing `;`.
- **C#:** SQL-конкатенация/интерполяция, `Html.Raw`, BinaryFormatter, `Random` для безопасности, `async void`, пустой catch, `HttpClient` в new, `.Result/.Wait()`, пароль в строке подключения.
- **Java:** SQL-конкатенация, ObjectInputStream, Runtime.exec/ProcessBuilder, MD5/SHA-1, XXE, пустой catch, `Random`, `assert`, необработанные потоки.
- **PHP:** eval, shell-функции, unserialize, SQL-конкатенация, echo переменных и `$_GET`, include из запроса, `extract()`, md5/sha1, отключённый SSL в cURL, rand/mt_rand, display_errors.
- **Go:** SQL через fmt.Sprintf, InsecureSkipVerify, template.HTML, md5/sha1, shell, http.Get без таймаута, игнорирование ошибок, math/rand, panic.
- **Rust:** unsafe, unwrap/expect, todo!/panic!, SQL через format!, shell, Md5/Sha1, transmute, unsafe impl Send/Sync.
- **SQL:** DELETE/UPDATE без WHERE, NULL через `=`, SELECT *, DROP без IF EXISTS, OR 1=1, INSERT без столбцов, LIKE с ведущим `%`.

## 3. Метрики и тесты

В корне проекта (вне публичной папки `portfolio`) лежит `tests/`:

- `corpus.json` — 73 размеченных кейса по всем 12 языкам;
- `run_metrics.py` — precision/recall/F1 по корпусу (`tests/metrics.json`);
- `run_securityeval.py` — recall Python-правил на открытом датасете SecurityEval (121 пример, 66 из них относятся к покрытым CWE; `tests/securityeval_metrics.json`).

Текущие результаты: собственный корпус — **precision 100%, recall 100%, F1 100% (73 кейса)**; SecurityEval на покрытых CWE — **66/66 (100%)**. Это метрики на размеченных наборах, а не гарантия «99% на любом коде»: инструмент остаётся эвристическим анализатором и не заменяет компилятор/тесты/ручной аудит.

## 4. Авто-деплой (локально на этом ПК)

- `deploy.bat` в корне проекта или ярлык **«Обновить сайт»** на рабочем столе запускают `tools/deploy.py`.
- Токен GitHub хранится зашифрованным через Windows DPAPI в `%LOCALAPPDATA%\PortfolioDeploy\gh_token.dpapi` (доступен только этому пользователю Windows).
- Первый запуск просит один раз подтвердить код на `github.com/login/device`; дальше скрипт сам проверяет изменения, коммитит в `main`, ждёт сборку GitHub Pages и пишет «Изменений нет», если всё актуально.
- Если токен отозван — скрипт сам запустит подтверждение заново. Удалить доступ: `python tools\deploy.py --logout`.

## 5. Публикация на GitHub Pages (если понадобится заново)

1. Репозиторий `bogdanpro2288-stack/bogdanpro2288-stack.github.io`, ветка `main`, папка `/ (root)`.
2. Settings → Pages → Deploy from a branch → `main` / `/ (root)`.
3. Файл `.nojekyll` уже в корне. Через 1–2 минуты сайт доступен по адресу https://bogdanpro2288-stack.github.io/.

## 6. Безопасность

- Нет сервера, БД, форм и трекеров; код посетителей не отправляется на сервер.
- CSP на странице инструмента разрешает скрипты только с этого сайта, `wasm-unsafe-eval` (нужен для WebAssembly tree-sitter), inline-стили и локальные WASM/JSON; формы и фреймы запрещены.
- Внешние ссылки — с `rel="noopener noreferrer"`, referrer-политика `strict-origin-when-cross-origin`.
- Не публикуйте в коде токены и пароли; если секрет попал в репозиторий — смените его.
- Ограничение GitHub Pages: собственные HTTP-заголовки (`X-Frame-Options` и т.п.) не задать; при необходимости строгих заголовков можно перенести сайт на Cloudflare Pages/Netlify и добавить `_headers`.
