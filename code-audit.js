/* ============================================================
   КОД-АУДИТ — бесплатный статический анализатор
   Проверяет вставленный фрагмент кода прямо в браузере.
   Код никуда не отправляется: сетевых запросов нет.
   ============================================================ */

(function () {
  "use strict";

  const codeEl = document.getElementById("auditCode");
  const langEl = document.getElementById("auditLang");
  const runBtn = document.getElementById("auditRun");
  const clearBtn = document.getElementById("auditClear");
  const sampleBtn = document.getElementById("auditSample");
  const metaEl = document.getElementById("auditMeta");
  const summaryEl = document.getElementById("auditSummary");
  const findingsEl = document.getElementById("auditFindings");
  if (!codeEl || !summaryEl || !findingsEl) return;

  const SEVERITY = {
    critical: { label: "Критично", order: 0 },
    warning: { label: "Важно", order: 1 },
    info: { label: "Замечание", order: 2 },
  };

  /* ---------- Пример кода для демонстрации ---------- */
  const SAMPLE_CODE = [
    "// Пример кода с типичными ошибками",
    'const apiKey = "demo_secret_key_12345";',
    'const userInput = document.getElementById("search").value;',
    "",
    'fetch("http://api.example.com/login", {',
    '  method: "POST",',
    "  body: JSON.stringify({ query: userInput })",
    "});",
    "",
    'document.getElementById("result").innerHTML = userInput;',
    "eval(userInput);",
    'localStorage.setItem("auth_token", apiKey);',
    'console.log("debug:", userInput);',
  ].join("\n");

  /* ---------- Правила проверки ----------
     langs: для каких языков применяется правило.
     re — регулярное выражение с флагом g, либо find(code) -> массив индексов.
     ------------------------------------------------------------ */
  const RULES = [
    /* ----- Общие правила ----- */
    {
      id: "private-key",
      langs: ["js", "python"],
      severity: "critical",
      title: "В коде обнаружен приватный ключ",
      re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
      message: "Приватный ключ в исходном коде даёт злоумышленнику доступ к вашим сервисам и данным.",
      advice: "Отзовите и перевыпустите ключ. Храните приватные ключи только в защищённом хранилище секретов, а не в репозитории.",
    },
    {
      id: "api-token",
      langs: ["js", "python"],
      severity: "critical",
      title: "Похоже на токен доступа или API-ключ",
      re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9_]{10,})\b/g,
      message: "Такие строки часто являются реальными токенами. Если они попали в код или репозиторий, ими может воспользоваться кто угодно.",
      advice: "Немедленно отзовите токен в настройках сервиса и выдайте новый. Храните его в переменных окружения или секретах хостинга.",
    },
    {
      id: "secret-assignment",
      langs: ["js", "python"],
      severity: "critical",
      title: "Пароль или секрет записан прямо в коде",
      re: /(?:^|[^\w])(?:api[_-]?key|apikey|api[_-]?secret|secret(?:[_-]?key)?|client[_-]?secret|password|passwd|pwd|token|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key)\s*[:=]\s*["'`][^"'`\s]{4,}["'`]/gi,
      message: "Секреты в исходниках легко найти: они попадают в репозиторий, сборку и кэш браузера.",
      advice: "Уберите значение из кода и передавайте его через переменные окружения на сервере. Если секрет уже опубликован — смените его.",
    },
    {
      id: "url-credentials",
      langs: ["js", "html", "python"],
      severity: "critical",
      title: "Логин и пароль переданы в адресе URL",
      re: /https?:\/\/[^\s"'`<>]+:[^\s"'`<>@]+@[^\s"'`<>]+/g,
      message: "Учётные данные в URL попадают в логи серверов, историю браузера и заголовок Referer.",
      advice: "Передавайте данные для входа только в теле запроса по HTTPS и никогда не храните их в ссылках.",
    },
    {
      id: "http-url",
      langs: ["js", "html", "python"],
      severity: "warning",
      title: "Незащищённый адрес http://",
      re: /\bhttp:\/\/(?!localhost\b|127\.0\.0\.1\b|\[::1\])[^\s"'`<>)]+/g,
      message: "Данные по HTTP передаются открытым текстом: их можно перехватить или подменить.",
      advice: "Используйте HTTPS. Если это тестовый адрес, убедитесь, что он не попадёт в продакшн.",
    },

    /* ----- JavaScript ----- */
    {
      id: "js-eval",
      langs: ["js"],
      severity: "critical",
      title: "Динамическое выполнение кода: eval / Function",
      re: /\b(?:eval|new\s+Function)\s*\(|\bset(?:Timeout|Interval)\s*\(\s*["'`]/g,
      message: "eval, new Function и строки в setTimeout выполняют переданный текст как код. Если туда может попасть пользовательский ввод, злоумышленник выполнит свой сценарий (XSS).",
      advice: "Откажитесь от eval и new Function. В setTimeout/setInterval передавайте функцию, а не строку, а данные обрабатывайте как обычные значения.",
    },
    {
      id: "js-html-sink",
      langs: ["js"],
      severity: "warning",
      title: "Вставка HTML через innerHTML / insertAdjacentHTML",
      re: /(?:\.innerHTML|\.outerHTML)\s*(?:\+=|=(?!=))|\binsertAdjacentHTML\s*\(|\bdocument\.write(?:ln)?\s*\(/g,
      message: "innerHTML, outerHTML, insertAdjacentHTML и document.write разбирают строку как HTML. Небезопасная строка на этом месте приводит к XSS.",
      advice: "Для текста используйте textContent. Если HTML действительно нужен — очищайте его через DOMPurify или собирайте элементы через createElement.",
    },
    {
      id: "js-storage-secret",
      langs: ["js"],
      severity: "warning",
      title: "Пароль или токен сохраняется в localStorage",
      re: /localStorage\.setItem\s*\(\s*["'`](?:password|passwd|token|auth|secret|api[_-]?key)/gi,
      message: "Данные из localStorage доступны любому JavaScript на странице. При XSS токен можно мгновенно украсть.",
      advice: "Для чувствительных данных используйте httpOnly-cookie, выдаваемые сервером, а в localStorage храните только несекретные настройки.",
    },
    {
      id: "js-postmessage",
      langs: ["js"],
      severity: "warning",
      title: "postMessage отправляет данные любому получателю",
      re: /\.postMessage\s*\([^;]*?,\s*["'`]\*["'`]\s*\)/g,
      message: "Указание \"*\" в качестве targetOrigin означает, что сообщение получит любой iframe или окно, открывшее страницу.",
      advice: "Указывайте точный origin получателя, например \"https://example.com\", и проверяйте event.origin на принимающей стороне.",
    },
    {
      id: "js-debug",
      langs: ["js"],
      severity: "info",
      title: "Отладочный вывод в коде",
      re: /\bdebugger\b|\bconsole\.(?:log|debug|info|warn)\s*\(/g,
      message: "console.log и debugger помогают при разработке, но в продакшне могут раскрывать лишние данные и замедлять код.",
      advice: "Уберите отладочные вызовы перед публикацией или отключайте их в production-сборке.",
    },

    /* ----- HTML ----- */
    {
      id: "html-inline-handler",
      langs: ["html"],
      severity: "warning",
      title: "Inline-обработчик события (onclick и подобные)",
      find: function (code) {
        const out = [];
        const re = /\son[a-z]{3,}\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi;
        let m;
        while ((m = re.exec(code))) out.push(m.index);
        return out;
      },
      message: "Атрибуты вроде onclick мешают строгой политике CSP и усложняют защиту от XSS.",
      advice: "Вынесите обработчики в отдельный JS-файл и подключайте их через addEventListener.",
    },
    {
      id: "html-blank-rel",
      langs: ["html"],
      severity: "warning",
      title: "Ссылка target=\"_blank\" без noopener",
      find: function (code) {
        const out = [];
        const re = /<[a-z][a-z0-9-]*\b[^>]*\btarget\s*=\s*["']_blank["'][^>]*>/gi;
        let m;
        while ((m = re.exec(code))) {
          const tag = m[0];
          const relMatch = tag.match(/\brel\s*=\s*["']([^"']*)["']/i);
          const rel = relMatch ? relMatch[1] : "";
          if (!/noopener|noreferrer/i.test(rel)) out.push(m.index);
        }
        return out;
      },
      message: "Открытая в новой вкладке страница может получить доступ к window.opener и перенаправить исходную вкладку.",
      advice: "Добавьте к ссылке rel=\"noopener noreferrer\".",
    },
    {
      id: "html-javascript-url",
      langs: ["html"],
      severity: "critical",
      title: "Ссылка или ресурс с протоколом javascript:",
      re: /\b(?:href|src|action)\s*=\s*["']\s*javascript:/gi,
      message: "Конструкции javascript: в атрибутах — классический вектор XSS, особенно если в них попадает пользовательский ввод.",
      advice: "Замените на обычный URL или обработчик события через addEventListener.",
    },
    {
      id: "html-iframe-sandbox",
      langs: ["html"],
      severity: "warning",
      title: "iframe без атрибута sandbox",
      re: /<iframe\b(?![^>]*\bsandbox\b)[^>]*>/gi,
      message: "Встроенная страница без sandbox получает широкие возможности: формы, скрипты, переходы и доступ к родителю.",
      advice: "Добавьте минимально необходимый sandbox, например sandbox=\"allow-scripts\", и не давайте лишних разрешений.",
    },
    {
      id: "html-inline-script",
      langs: ["html"],
      severity: "info",
      title: "Встроенный скрипт без внешнего файла",
      find: function (code) {
        const out = [];
        const re = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
        let m;
        while ((m = re.exec(code))) {
          const attrs = m[1] || "";
          const body = (m[2] || "").trim();
          const hasSrc = /\bsrc\s*=/i.test(attrs);
          const typeMatch = attrs.match(/\btype\s*=\s*["']([^"']+)["']/i);
          const type = typeMatch ? typeMatch[1].toLowerCase() : "";
          const isCode = !type || type.includes("javascript") || type.includes("module");
          if (body && !hasSrc && isCode) out.push(m.index);
        }
        return out;
      },
      message: "Чтобы разрешить такой скрипт в строгой CSP, придётся добавлять unsafe-inline или хэши.",
      advice: "Вынесите код в отдельный .js-файл и подключайте через <script src=\"...\">.",
    },
    {
      id: "html-no-csp",
      langs: ["html"],
      severity: "info",
      title: "В документе не найден Content-Security-Policy",
      find: function (code) {
        if (!/<html\b|<head\b/i.test(code)) return [];
        if (/Content-Security-Policy/i.test(code)) return [];
        const i = code.search(/<head\b/i);
        return [i >= 0 ? i : 0];
      },
      message: "Без CSP браузер не ограничивает источники скриптов и стилей, поэтому последствия XSS усиливаются.",
      advice: "Добавьте заголовок Content-Security-Policy на сервере или <meta http-equiv=\"Content-Security-Policy\"> в <head>.",
    },

    /* ----- Python ----- */
    {
      id: "py-eval",
      langs: ["python"],
      severity: "critical",
      title: "Выполнение строки как кода: eval / exec",
      re: /\b(?:eval|exec)\s*\(/g,
      message: "eval и exec выполняют произвольный код. Если строка зависит от пользователя или внешних данных, это прямая уязвимость.",
      advice: "Используйте безопасные альтернативы: ast.literal_eval для данных, явный разбор и словари вместо вычисления выражений.",
    },
    {
      id: "py-shell",
      langs: ["python"],
      severity: "critical",
      title: "Запуск команд оболочки с shell=True / os.system",
      re: /\bos\.system\s*\(|\bsubprocess\.(?:run|call|Popen|check_call|check_output)\s*\([^)]*?\bshell\s*=\s*True/gs,
      message: "Если в команду попадут пользовательские данные, злоумышленник сможет выполнить произвольные команды на сервере (command injection).",
      advice: "Передавайте команду списком аргументов и не используйте shell=True. Проверяйте и экранируйте все внешние данные.",
    },
    {
      id: "py-sql-format",
      langs: ["python"],
      severity: "critical",
      title: "SQL-запрос собирается через f-строку или конкатенацию",
      re: /\b(?:execute|executemany)\s*\(\s*(?:f["']|["'][^"']*["']\s*(?:%|\+|\.format\s*\())/g,
      message: "Подстановка значений прямо в текст запроса открывает путь к SQL-инъекции.",
      advice: "Используйте параметризованные запросы: cursor.execute(\"SELECT ... WHERE id = ?\", (user_id,)) или ORM.",
    },
    {
      id: "py-deserialize",
      langs: ["python"],
      severity: "critical",
      title: "Небезопасная десериализация (pickle / yaml.load)",
      re: /\b(?:pickle|cPickle)\.loads?\s*\(|\byaml\.load\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?SafeLoader)/g,
      message: "pickle и yaml.load без SafeLoader могут выполнить код при разборе специально подготовленных данных.",
      advice: "Не загружайте pickle из недоверенных источников. Для YAML используйте yaml.safe_load().",
    },
    {
      id: "py-verify-false",
      langs: ["python"],
      severity: "critical",
      title: "Отключена проверка TLS-сертификата (verify=False)",
      re: /\bverify\s*=\s*False\b/g,
      message: "Без проверки сертификата злоумышленник в сети может подменить ответ сервера (MITM), даже если запрос идёт по HTTPS.",
      advice: "Уберите verify=False. Если проблема в самоподписанном сертификате, укажите путь к доверенному CA через verify=\"/path/to/ca.pem\".",
    },
    {
      id: "py-debug",
      langs: ["python"],
      severity: "warning",
      title: "Включён режим отладки (debug=True)",
      re: /\bdebug\s*=\s*True\b/g,
      message: "Отладочный режим веб-фреймворка показывает подробные ошибки и может открыть интерактивную консоль злоумышленнику.",
      advice: "В продакшне debug должен быть выключен; задавайте значение через переменную окружения.",
    },
    {
      id: "py-weak-hash",
      langs: ["python"],
      severity: "warning",
      title: "Слабый алгоритм хеширования (MD5 / SHA-1)",
      re: /\bhashlib\.(?:md5|sha1)\s*\(/g,
      message: "MD5 и SHA-1 быстрые и давно не считаются стойкими — особенно для паролей и подписей.",
      advice: "Для паролей используйте bcrypt, scrypt или argon2. Для контрольных сумм — SHA-256 и длиннее.",
    },
    {
      id: "py-no-timeout",
      langs: ["python"],
      severity: "warning",
      title: "HTTP-запрос без таймаута",
      re: /\brequests\.(?:get|post|put|patch|delete|head|request)\s*\((?![^)]*timeout\s*=\s*(?!None\b))[^)]*\)/g,
      message: "Без timeout запрос может висеть бесконечно, если внешний сервер не отвечает, и заблокировать обработку запросов.",
      advice: "Добавьте timeout, например requests.get(url, timeout=10).",
    },
    {
      id: "py-bare-except",
      langs: ["python"],
      severity: "info",
      title: "Перехват всех исключений через except:",
      re: /^[ \t]*except\s*:/gm,
      message: "Голый except ловит всё, включая Ctrl+C и системные ошибки, и скрывает настоящие причины сбоев.",
      advice: "Указывайте конкретные исключения, например except ValueError:, и логируйте ошибку.",
    },
    {
      id: "py-mutable-default",
      langs: ["python"],
      severity: "warning",
      title: "Изменяемый аргумент по умолчанию (список или словарь)",
      re: /(?:^|\n)[ \t]*(?:async\s+)?def\s+\w+\s*\([^)\n]*=\s*(?:\[\]|\{\})\s*[,)]/g,
      message: "Список или словарь в значении по умолчанию создаётся один раз и разделяется между всеми вызовами функции. Изменения в одном вызове неожиданно проявятся в другом.",
      advice: "Используйте значение по умолчанию None и создавайте список или словарь внутри функции: def f(items=None): items = items or [].",
    },
    {
      id: "py-is-literal",
      langs: ["python"],
      severity: "info",
      title: "Сравнение строки или числа через is",
      re: /\bis\s+(?:["'][^"'\n]*["']|\d+)\b/g,
      message: "Оператор is сравнивает идентичность объектов, а не значение. Для строк и чисел результат может зависеть от реализации Python.",
      advice: "Для сравнения значений используйте ==, а is оставьте для None, True и False.",
    },
  ];

  /* ---------- Вспомогательные функции ---------- */
  function detectLanguage(code) {
    // Сильные признаки HTML-документа
    if (/<!doctype\s+html|<html\b|<head\b|<body\b|<script\b|<style\b|<iframe\b|<form\b|<meta\b/i.test(code)) return "html";

    const count = (re) => (code.match(re) || []).length;

    const pyHints = count(/(^|\n)\s*(?:from\s+[\w.]+\s+import\s|import\s+[\w.]+\b|async\s+def\s|def\s+\w+\s*\(|class\s+\w+[^:\n]*:)/g)
      + count(/(^|\n)\s*(?:if|elif|for|while|with|try|except|else)\b[^\n]*:\s*$/gm) * 2
      + count(/\b(?:elif|None|self\.|True|False)\b/g)
      + count(/\bprint\s*\(/g) * 2
      + count(/\b(?:requests\.(?:get|post|put|patch|delete)|pickle\.\w+|yaml\.\w+|hashlib\.\w+|subprocess\.\w+|os\.system)\b/g) * 2
      + count(/(?:^|\n)\s*(?:password|api_key|token)\s*=\s*["']/gi)
      + count(/\.(?:execute|executemany)\s*\(\s*(?:f["']|["'])/g) * 2
      + count(/\b(?:verify\s*=\s*False|debug\s*=\s*True)\b/g) * 2
      + count(/(?:^|\n)[ \t]*(?:async\s+)?(?:def\s+\w+\s*\([^\n]*\)|class\s+\w+[^\n]*)\s*:\s*$/gm) * 3;

    const jsHints = count(/\b(?:const|let|var|function|return|=>|document\.|window\.|console\.|addEventListener|querySelector|querySelectorAll|JSON\.|async|await|new\s+[A-Z]\w*)\b/g)
      + count(/=>/g) * 2
      + count(/;\s*$/gm)
      + count(/\b(?:eval|new\s+Function|setTimeout|setInterval|fetch|localStorage|innerHTML|postMessage)\b/g) * 2;

    const htmlTags = count(/<[a-z][a-z0-9-]*(?:\s[^>]*)?>/gi);

    // JS-код может содержать HTML-шаблоны, поэтому сравниваем счётчики признаков
    if (htmlTags >= 1 && htmlTags > jsHints && pyHints <= jsHints) return "html";
    if (pyHints > jsHints && pyHints >= 2) return "python";
    return "js";
  }

  // Возвращает диапазоны содержимого исполняемых <script> в HTML
  function getScriptRanges(code) {
    const ranges = [];
    const re = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
    let m;
    while ((m = re.exec(code))) {
      const attrs = m[1] || "";
      const body = m[2] || "";
      if (!body.trim()) continue;
      if (/\bsrc\s*=/i.test(attrs)) continue;
      const typeMatch = attrs.match(/\btype\s*=\s*["']([^"']+)["']/i);
      const type = typeMatch ? typeMatch[1].toLowerCase() : "";
      if (type && !type.includes("javascript") && !type.includes("module")) continue;
      const openEnd = code.indexOf(">", m.index) + 1;
      ranges.push({ start: openEnd, code: body });
    }
    return ranges;
  }

  function buildLineStarts(code) {
    const starts = [0];
    for (let i = 0; i < code.length; i++) {
      if (code.charCodeAt(i) === 10) starts.push(i + 1);
    }
    return starts;
  }

  // Возвращает номер строки (с 1), используя двоичный поиск по началам строк
  function lineNumberAt(starts, index) {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= index) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  }

  function lineTextAt(code, starts, line) {
    const start = starts[line - 1];
    const end = line < starts.length ? Math.max(start, starts[line] - 1) : code.length;
    return code.slice(start, end).trim().slice(0, 180);
  }

  function analyze(code, langChoice) {
    const lang = langChoice === "auto" ? detectLanguage(code) : langChoice;
    const activeRules = RULES.filter((rule) => {
      if (rule.langs.indexOf(lang) !== -1) return true;
      if (lang === "html" && rule.langs.indexOf("js") !== -1) return true;
      return false;
    });

    const starts = buildLineStarts(code);
    const lines = starts.length;
    const findings = [];
    const seen = new Set();
    const scriptRanges = lang === "html" ? getScriptRanges(code) : [];

    function collectIndices(rule, text) {
      let indices = [];
      if (typeof rule.find === "function") {
        indices = rule.find(text) || [];
      } else if (rule.re) {
        rule.re.lastIndex = 0;
        let match;
        while ((match = rule.re.exec(text)) !== null) {
          indices.push(match.index);
          if (match[0].length === 0) rule.re.lastIndex++;
        }
      }
      return indices;
    }

    function pushFinding(rule, index) {
      const line = lineNumberAt(starts, index);
      const key = rule.id + ":" + line;
      if (seen.has(key)) return;
      seen.add(key);
      findings.push({
        rule: rule,
        line: line,
        excerpt: lineTextAt(code, starts, line),
      });
    }

    activeRules.forEach((rule) => {
      const isJsOnly = rule.langs.indexOf("js") !== -1 && rule.langs.indexOf("html") === -1;
      if (lang === "html" && isJsOnly) {
        // В HTML JS-правила применяем только к содержимому <script>, а не к тексту страницы
        scriptRanges.forEach((range) => {
          collectIndices(rule, range.code).forEach((index) => pushFinding(rule, range.start + index));
        });
        return;
      }
      collectIndices(rule, code).forEach((index) => pushFinding(rule, index));
    });

    findings.sort((a, b) => {
      const bySeverity = SEVERITY[a.rule.severity].order - SEVERITY[b.rule.severity].order;
      return bySeverity !== 0 ? bySeverity : a.line - b.line;
    });

    return {
      lang: lang,
      lines: lines,
      rulesChecked: activeRules.length,
      findings: findings,
    };
  }

  /* ---------- Отрисовка результатов (только безопасные DOM-API) ---------- */
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  const LANG_LABELS = { js: "JavaScript", html: "HTML", python: "Python" };

  function renderSummary(state, data) {
    summaryEl.replaceChildren();
    summaryEl.className = "audit-summary audit-summary--" + state;

    const badge = el("span", "audit-summary-badge");
    const title = el("h2");
    const text = el("p");

    if (state === "empty") {
      badge.textContent = "Готов к работе";
      title.textContent = "Проверьте код на типичные уязвимости";
      text.textContent = "Вставьте фрагмент кода в поле слева и нажмите «Проверить код». Или нажмите «Пример с ошибками», чтобы посмотреть, как работает анализ.";
      summaryEl.append(badge, title, text);
      return;
    }

    const counts = { critical: 0, warning: 0, info: 0 };
    data.findings.forEach((f) => { counts[f.rule.severity]++; });
    const total = data.findings.length;

    if (total === 0) {
      summaryEl.className = "audit-summary audit-summary--ok";
      badge.textContent = "Уязвимостей не найдено";
      title.textContent = "Явных проблем не найдено";
      text.textContent = "Проверка по типовым правилам не выявила ошибок в этом фрагменте. Это не гарантия полной безопасности: логику приложения и настройки сервера стоит проверять отдельно.";
      const stats = el("div", "audit-summary-stats");
      stats.append(
        el("span", "audit-stat", "Строк: " + data.lines),
        el("span", "audit-stat", "Правил: " + data.rulesChecked),
        el("span", "audit-stat", "Язык: " + (LANG_LABELS[data.lang] || data.lang))
      );
      summaryEl.append(badge, title, text, stats);
      return;
    }

    const hasCritical = counts.critical > 0;
    summaryEl.className = "audit-summary audit-summary--" + (hasCritical ? "critical" : "warning");
    badge.textContent = "Найдено проблем: " + total;
    title.textContent = hasCritical ? "Есть критичные проблемы" : "Есть замечания по безопасности и качеству";
    text.textContent = hasCritical
      ? "Сначала исправьте критические находки: они чаще всего приводят к утечке данных или выполнению чужого кода."
      : "Критичных находок нет, но на найденные пункты стоит обратить внимание до публикации проекта.";

    const stats = el("div", "audit-summary-stats");
    stats.append(
      el("span", "audit-stat audit-stat--critical", "Критично: " + counts.critical),
      el("span", "audit-stat audit-stat--warning", "Важно: " + counts.warning),
      el("span", "audit-stat audit-stat--info", "Замечаний: " + counts.info),
      el("span", "audit-stat", "Строк: " + data.lines),
      el("span", "audit-stat", "Язык: " + (LANG_LABELS[data.lang] || data.lang))
    );

    const copyBtn = el("button", "btn btn-ghost btn-sm audit-copy", "Скопировать отчёт");
    copyBtn.type = "button";
    copyBtn.addEventListener("click", () => copyReport(data, copyBtn));

    summaryEl.append(badge, title, text, stats, copyBtn);
  }

  function renderFindings(findings) {
    findingsEl.replaceChildren();
    findings.forEach((item) => {
      const card = el("article", "finding finding--" + item.rule.severity);
      const head = el("div", "finding-head");
      head.append(
        el("span", "finding-sev finding-sev--" + item.rule.severity, SEVERITY[item.rule.severity].label),
        el("span", "finding-line", "строка " + item.line)
      );
      card.append(head, el("h3", null, item.rule.title));

      if (item.excerpt) {
        card.append(el("code", "finding-excerpt", item.excerpt));
      }

      card.append(el("p", null, item.rule.message));

      const advice = el("p", "finding-advice");
      advice.append(el("strong", null, "Как исправить: "), document.createTextNode(item.rule.advice));
      card.append(advice);
      findingsEl.append(card);
    });
  }

  function reportText(data) {
    const lines = ["Код-аудит: найдено проблем — " + data.findings.length, ""];
    data.findings.forEach((item, i) => {
      lines.push(
        (i + 1) + ". [" + SEVERITY[item.rule.severity].label + "] строка " + item.line + ": " + item.rule.title,
        item.excerpt ? "   " + item.excerpt : "",
        "   Почему: " + item.rule.message,
        "   Как исправить: " + item.rule.advice,
        ""
      );
    });
    lines.push("Проверено строк: " + data.lines + ", правил: " + data.rulesChecked + ". Инструмент: https://bogdanpro2288-stack.github.io/code-audit.html");
    return lines.filter((x) => x !== undefined).join("\n");
  }

  async function copyReport(data, btn) {
    const text = reportText(data);
    let ok = false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        ok = true;
      }
    } catch (err) {
      ok = false;
    }
    if (!ok) {
      try {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.top = "-1000px";
        document.body.appendChild(ta);
        ta.select();
        ok = document.execCommand("copy");
        document.body.removeChild(ta);
      } catch (err) {
        ok = false;
      }
    }
    const original = "Скопировать отчёт";
    btn.textContent = ok ? "Отчёт скопирован" : "Не удалось скопировать";
    setTimeout(() => { btn.textContent = original; }, 2200);
  }

  /* ---------- Запуск проверки ---------- */
  let lastData = null;

  function updateMeta() {
    const value = codeEl.value;
    const lines = value ? value.split(/\r?\n/).length : 0;
    metaEl.textContent = "Строк: " + lines + " · Символов: " + value.length;
  }

  function runAudit() {
    const code = codeEl.value;
    const lang = langEl ? langEl.value : "auto";
    updateMeta();
    if (!code.trim()) {
      lastData = null;
      renderSummary("empty");
      findingsEl.replaceChildren();
      return;
    }
    const data = analyze(code, lang);
    lastData = data;
    renderSummary(data.findings.length === 0 ? "ok" : (data.findings.some((f) => f.rule.severity === "critical") ? "critical" : "warning"), data);
    renderFindings(data.findings);
  }

  if (runBtn) runBtn.addEventListener("click", runAudit);
  codeEl.addEventListener("input", updateMeta);
  codeEl.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
      event.preventDefault();
      runAudit();
    }
    if (event.key === "Tab" && !event.shiftKey) {
      event.preventDefault();
      const start = codeEl.selectionStart;
      const end = codeEl.selectionEnd;
      codeEl.value = codeEl.value.slice(0, start) + "  " + codeEl.value.slice(end);
      codeEl.selectionStart = codeEl.selectionEnd = start + 2;
      updateMeta();
    }
  });

  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      codeEl.value = "";
      updateMeta();
      lastData = null;
      renderSummary("empty");
      findingsEl.replaceChildren();
      codeEl.focus();
    });
  }

  if (sampleBtn) {
    sampleBtn.addEventListener("click", () => {
      if (langEl) langEl.value = "js";
      codeEl.value = SAMPLE_CODE;
      runAudit();
    });
  }

  // Стартовое состояние: показываем пример и результаты, чтобы инструмент был понятен сразу
  if (langEl) langEl.value = "js";
  codeEl.value = SAMPLE_CODE;
  updateMeta();
  runAudit();
})();
