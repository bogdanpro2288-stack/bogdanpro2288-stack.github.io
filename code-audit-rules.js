/* ============================================================
   КОД-АУДИТ — ПРАВИЛА ПРОВЕРКИ (12 языков)
   Тон сообщений — дружелюбный, на «ты».
   langs: js, ts, python, cpp, c, csharp, java, php, go, rust, html, sql
   ============================================================ */

(function () {
  "use strict";

  const JS_TS = ["js", "ts"];
  const CPP_C = ["cpp", "c"];
  const ALL_WITH_HTML = ["js", "ts", "python", "cpp", "c", "csharp", "java", "php", "go", "rust", "html", "sql"];
  const CODE_LANGS = ["js", "ts", "python", "cpp", "c", "csharp", "java", "php", "go", "rust"];

  /* ---------- Вспомогательные функции для сложных C++-правил ---------- */
  function escapeRx(value) {
    return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  // Ищет закрывающую скобку блока, пропуская строки, символы и комментарии
  function findBlockEnd(code, openIndex) {
    let depth = 0;
    for (let i = openIndex; i < code.length; i++) {
      const ch = code[i];
      if (ch === '"' || ch === "'") {
        const quote = ch;
        i++;
        while (i < code.length) {
          if (code[i] === "\\") { i += 2; continue; }
          if (code[i] === quote) break;
          i++;
        }
        continue;
      }
      if (ch === "/" && code[i + 1] === "/") {
        const nl = code.indexOf("\n", i);
        if (nl === -1) return code.length - 1;
        i = nl;
        continue;
      }
      if (ch === "/" && code[i + 1] === "*") {
        const end = code.indexOf("*/", i + 2);
        if (end === -1) return code.length - 1;
        i = end + 1;
        continue;
      }
      if (ch === "{") depth++;
      else if (ch === "}") {
        depth--;
        if (depth === 0) return i;
      }
    }
    return code.length - 1;
  }

  window.CODE_AUDIT_RULES = [
    /* ================= ОБЩИЕ ПРАВИЛА ================= */
    {
      id: "private-key",
      langs: ALL_WITH_HTML,
      severity: "critical",
      title: "Ой, кажись, в коде спрятан приватный ключ",
      re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
      message: "Привет! Кажись, в коде лежит приватный ключ. Если он попадёт в репозиторий или сборку, кто угодно сможет получить доступ к твоим сервисам и данным.",
      advice: "Срочно отзови и перевыпусти ключ, а храни его только в секретах хостинга или переменных окружения — не в исходниках.",
    },
    {
      id: "api-token",
      langs: ALL_WITH_HTML,
      severity: "critical",
      title: "Кажись, это настоящий токен доступа в коде",
      re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9_]{10,})\b/g,
      message: "Привет! Строчка очень похожа на реальный токен или API-ключ. Если она уже попала в репозиторий, ей может воспользоваться любой.",
      advice: "Отзови этот токен в настройках сервиса и выпусти новый. Храни его в переменных окружения или секретах хостинга.",
    },
    {
      id: "secret-assignment",
      langs: CODE_LANGS,
      severity: "critical",
      title: "Кажись, пароль или секрет записан прямо в коде",
      re: /(?:^|[^\w])(?:api[_-]?key|apikey|api[_-]?secret|secret(?:[_-]?key)?|client[_-]?secret|password|passwd|pwd|token|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key)\s*[:=]\s*["'`][^"'`\s]{4,}["'`]/gi,
      message: "Привет! Секреты в исходниках легко найти: они попадают в репозиторий, сборку и кэш браузера. Лучше не оставлять их в коде.",
      advice: "Убери значение из кода и передавай его через переменные окружения на сервере. Если секрет уже где-то опубликован — просто смени его.",
    },
    {
      id: "url-credentials",
      langs: ALL_WITH_HTML,
      severity: "critical",
      title: "Кажись, логин и пароль переданы прямо в адресе URL",
      re: /https?:\/\/[^\s"'`<>]+:[^\s"'`<>@]+@[^\s"'`<>]+/g,
      message: "Смотри: логин и пароль в URL попадают в логи серверов, историю браузера и заголовок Referer. Так делать не стоит.",
      advice: "Передавай данные для входа только в теле запроса по HTTPS и не храни их в ссылках.",
    },
    {
      id: "http-url",
      langs: ALL_WITH_HTML,
      severity: "warning",
      title: "Кажись, здесь используется незащищённый адрес http://",
      re: /\bhttp:\/\/(?!localhost\b|127\.0\.0\.1\b|\[::1\])[^\s"'`<>)]+/g,
      message: "Ой, по HTTP данные идут открытым текстом: их можно перехватить или подменить по дороге.",
      advice: "Переходи на HTTPS. Если это локальный или тестовый адрес — просто убедись, что он не попадёт в продакшн.",
    },

    /* ================= JAVASCRIPT / TYPESCRIPT ================= */
    {
      id: "js-eval",
      langs: JS_TS,
      severity: "critical",
      title: "Ой, тут выполняется код из строки: eval / new Function",
      re: /\b(?:eval|new\s+Function)\s*\(|\bset(?:Timeout|Interval)\s*\(\s*["'`]/g,
      message: "Кажись, eval, new Function и строки в setTimeout выполняют переданный текст как код. Если туда может попасть пользовательский ввод, злоумышленник выполнит свой сценарий (XSS).",
      advice: "Убери eval и new Function. В setTimeout/setInterval передавай функцию, а не строку, и обрабатывай данные как обычные значения.",
    },
    {
      id: "js-html-sink",
      langs: JS_TS,
      severity: "warning",
      title: "Кажись, HTML вставляется через innerHTML / insertAdjacentHTML",
      re: /(?:\.innerHTML|\.outerHTML)\s*(?:\+=|=(?!=))|\binsertAdjacentHTML\s*\(|\bdocument\.write(?:ln)?\s*\(/g,
      message: "Привет! innerHTML, outerHTML, insertAdjacentHTML и document.write разбирают строку как HTML. Если в строке окажется пользовательский ввод — получится XSS.",
      advice: "Для простого текста используй textContent. Если HTML действительно нужен — очищай его через DOMPurify или собирай элементы через createElement.",
    },
    {
      id: "js-storage-secret",
      langs: JS_TS,
      severity: "warning",
      title: "Кажись, пароль или токен сохраняется в localStorage",
      re: /localStorage\.setItem\s*\(\s*["'`](?:password|passwd|token|auth|secret|api[_-]?key)/gi,
      message: "Смотри: данные из localStorage доступны любому JavaScript на странице. Если появится XSS, токен можно будет сразу украсть.",
      advice: "Для чувствительных данных лучше подойдут httpOnly-cookie, которые выдаёт сервер. В localStorage храни только несекретные настройки.",
    },
    {
      id: "js-postmessage",
      langs: JS_TS,
      severity: "warning",
      title: "Ой, postMessage отправляет данные кому угодно (targetOrigin = \"*\")",
      re: /\.postMessage\s*\([^;]*?,\s*["'`]\*["'`]\s*\)/g,
      message: "Ой, звёздочка в targetOrigin значит, что сообщение получит любой iframe или окно, которое открыло страницу.",
      advice: "Указывай точный origin получателя, например \"https://example.com\", и проверяй event.origin на принимающей стороне.",
    },
    {
      id: "js-debug",
      langs: JS_TS,
      severity: "info",
      title: "Кажись, тут остался отладочный вывод",
      re: /\bdebugger\b|\bconsole\.(?:log|debug|info|warn)\s*\(/g,
      message: "Кажись, console.log и debugger классно помогают при разработке, но в продакшне могут раскрывать лишние данные и чуть замедлять код.",
      advice: "Убери отладочные вызовы перед публикацией или отключай их в production-сборке.",
    },
    {
      id: "js-length-loop",
      langs: JS_TS,
      severity: "warning",
      title: "Ой, цикл может выйти за границы массива (<= length)",
      re: /\b\w+\s*<=\s*[\w.$]+\.length\b(?!\s*-\s*1\b)/g,
      message: "Привет! Условие i <= array.length пускает цикл на шаг дальше: при i === array.length элемент уже не существует. В лучшем случае получишь undefined, в худшем — ошибку логики.",
      advice: "Поставь строгое условие i < array.length. Если очень нужен последний индекс — сравнивай с array.length - 1.",
    },
    {
      id: "ts-any",
      langs: ["ts"],
      severity: "info",
      title: "Кажись, тут притаился тип any",
      re: /(?::\s*any\b|\bas\s+any\b|<any>)/g,
      message: "Смотри: any выключает проверку типов в этом месте — TypeScript перестаёт ловить ошибки, ради которых его и подключали.",
      advice: "Постарайся описать точный тип, использовать unknown с проверкой или дженерик вместо any.",
    },
    {
      id: "ts-ignore",
      langs: ["ts"],
      severity: "info",
      title: "Кажись, тут ошибку TypeScript попросили не замечать",
      re: /@ts-(?:ignore|nocheck)\b/g,
      message: "Ой, @ts-ignore и @ts-nocheck прячут ошибки типов. Иногда это осознанный костыль, но чаще — забытая проблема, которая вылезет в рантайме.",
      advice: "Попробуй исправить тип или сузить его через проверку. Если подавление правда нужно — оставь комментарий, почему без него никак.",
    },

    /* ================= HTML ================= */
    {
      id: "html-inline-handler",
      langs: ["html"],
      severity: "warning",
      title: "Кажись, тут inline-обработчик события (onclick и подобные)",
      find: function (code) {
        const out = [];
        const re = /\son[a-z]{3,}\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi;
        let m;
        while ((m = re.exec(code))) out.push(m.index);
        return out;
      },
      message: "Кажись, атрибуты вроде onclick мешают строгой политике CSP и усложняют защиту от XSS.",
      advice: "Вынеси обработчик в отдельный JS-файл и подключай через addEventListener.",
    },
    {
      id: "html-blank-rel",
      langs: ["html"],
      severity: "warning",
      title: "Ой, ссылка с target=\"_blank\" без noopener",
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
      message: "Привет! Открытая в новой вкладке страница может получить доступ к window.opener и перенаправить исходную вкладку.",
      advice: "Добавь к ссылке rel=\"noopener noreferrer\" — и всё будет спокойно.",
    },
    {
      id: "html-javascript-url",
      langs: ["html"],
      severity: "critical",
      title: "Ой, ссылка с протоколом javascript:",
      re: /\b(?:href|src|action)\s*=\s*["']\s*javascript:/gi,
      message: "Смотри: javascript: в атрибутах — классический способ подсунуть XSS, особенно если внутрь попадает пользовательский ввод.",
      advice: "Замени на обычный URL, а действие повесь через addEventListener.",
    },
    {
      id: "html-iframe-sandbox",
      langs: ["html"],
      severity: "warning",
      title: "Кажись, iframe без атрибута sandbox",
      re: /<iframe\b(?![^>]*\bsandbox\b)[^>]*>/gi,
      message: "Ой, встроенная страница без sandbox получает слишком много возможностей: формы, скрипты, переходы и доступ к родителю.",
      advice: "Добавь минимально нужный sandbox, например sandbox=\"allow-scripts\", и не давай лишних разрешений.",
    },
    {
      id: "html-inline-script",
      langs: ["html"],
      severity: "info",
      title: "Кажись, скрипт написан прямо внутри HTML",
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
      message: "Кажись, чтобы разрешить такой скрипт в строгой CSP, придётся добавлять unsafe-inline или хэши. Так безопасность становится слабее.",
      advice: "Вынеси код в отдельный .js-файл и подключай через <script src=\"...\">.",
    },
    {
      id: "html-no-csp",
      langs: ["html"],
      severity: "info",
      title: "Кажись, в документе нет Content-Security-Policy",
      find: function (code) {
        if (!/<html\b|<head\b/i.test(code)) return [];
        if (/Content-Security-Policy/i.test(code)) return [];
        const i = code.search(/<head\b/i);
        return [i >= 0 ? i : 0];
      },
      message: "Привет! Без CSP браузер не ограничивает источники скриптов и стилей. Если случится XSS, последствия будут заметно хуже.",
      advice: "Добавь заголовок Content-Security-Policy на сервере или <meta http-equiv=\"Content-Security-Policy\"> в <head>.",
    },

    /* ================= PYTHON ================= */
    {
      id: "py-eval",
      langs: ["python"],
      severity: "critical",
      title: "Ой, тут код выполняется из строки: eval / exec",
      re: /\b(?:eval|exec)\s*\(/g,
      message: "Смотри: eval и exec выполняют произвольный код. Если строка зависит от пользователя или внешних данных — это прямая уязвимость.",
      advice: "Используй безопасные альтернативы: ast.literal_eval для данных, явный разбор и словари вместо вычисления выражений.",
    },
    {
      id: "py-shell",
      langs: ["python"],
      severity: "critical",
      title: "Ой, команда запускается через shell=True / os.system",
      re: /\bos\.system\s*\(|\bsubprocess\.(?:run|call|Popen|check_call|check_output)\s*\([^)]*?\bshell\s*=\s*True/gs,
      message: "Ой, если в команду попадёт пользовательский ввод, злоумышленник сможет выполнить на сервере что угодно (command injection).",
      advice: "Передавай команду списком аргументов и не используй shell=True. Все внешние данные проверяй и экранируй.",
    },
    {
      id: "py-sql-format",
      langs: ["python"],
      severity: "critical",
      title: "Ой, SQL-запрос собирается через f-строку или конкатенацию",
      re: /\b(?:execute|executemany)\s*\(\s*(?:f["']|["'][^"']*["']\s*(?:%|\+|\.format\s*\())/g,
      message: "Кажись, подстановка значений прямо в текст запроса открывает дверь для SQL-инъекции.",
      advice: "Используй параметризованные запросы: cursor.execute(\"SELECT ... WHERE id = ?\", (user_id,)) или ORM.",
    },
    {
      id: "py-deserialize",
      langs: ["python"],
      severity: "critical",
      title: "Кажись, тут небезопасная десериализация (pickle / yaml.load)",
      re: /\b(?:pickle|cPickle)\.loads?\s*\(|\byaml\.load\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?SafeLoader)/g,
      message: "Привет! pickle и yaml.load без SafeLoader могут выполнить код при разборе специально подготовленных данных.",
      advice: "Не загружай pickle из недоверенных источников. Для YAML используй yaml.safe_load().",
    },
    {
      id: "py-verify-false",
      langs: ["python"],
      severity: "critical",
      title: "Ой, проверка TLS-сертификата отключена (verify=False)",
      re: /\bverify\s*=\s*False\b/g,
      message: "Смотри: без проверки сертификата злоумышленник в сети может подменить ответ сервера (MITM), даже если запрос идёт по HTTPS.",
      advice: "Убери verify=False. Если дело в самоподписанном сертификате — укажи путь к доверенному CA через verify=\"/path/to/ca.pem\".",
    },
    {
      id: "py-debug",
      langs: ["python"],
      severity: "warning",
      title: "Кажись, включён режим отладки (debug=True)",
      re: /\bdebug\s*=\s*True\b/g,
      message: "Ой, отладочный режим веб-фреймворка показывает подробные ошибки и может открыть интерактивную консоль злоумышленнику.",
      advice: "В продакшне debug должен быть выключен — задавай значение через переменную окружения.",
    },
    {
      id: "py-weak-hash",
      langs: ["python"],
      severity: "warning",
      title: "Кажись, используется слабый хеш (MD5 / SHA-1)",
      re: /\bhashlib\.(?:md5|sha1)\s*\(/g,
      message: "Кажись, MD5 и SHA-1 быстрые и давно не считаются стойкими — особенно для паролей и подписей.",
      advice: "Для паролей используй bcrypt, scrypt или argon2. Для контрольных сумм — SHA-256 и длиннее.",
    },
    {
      id: "py-no-timeout",
      langs: ["python"],
      severity: "warning",
      title: "Кажись, HTTP-запрос без таймаута",
      re: /\brequests\.(?:get|post|put|patch|delete|head|request)\s*\((?![^)]*timeout\s*=\s*(?!None\b))[^)]*\)/g,
      message: "Привет! Без timeout запрос может висеть бесконечно, если внешний сервер молчит, и заблокировать обработку остальных запросов.",
      advice: "Добавь timeout, например requests.get(url, timeout=10).",
    },
    {
      id: "py-bare-except",
      langs: ["python"],
      severity: "info",
      title: "Кажись, тут ловится вообще любое исключение через except:",
      re: /^[ \t]*except\s*:/gm,
      message: "Смотри: голый except ловит всё, включая Ctrl+C и системные ошибки, и скрывает настоящие причины сбоев.",
      advice: "Указывай конкретные исключения, например except ValueError:, и логируй ошибку.",
    },
    {
      id: "py-mutable-default",
      langs: ["python"],
      severity: "warning",
      title: "Ой, изменяемый аргумент по умолчанию (список или словарь)",
      re: /(?:^|\n)[ \t]*(?:async\s+)?def\s+\w+\s*\([^)\n]*=\s*(?:\[\]|\{\})\s*[,)]/g,
      message: "Ой, список или словарь в значении по умолчанию создаётся один раз и делится между всеми вызовами функции. Изменение в одном вызове неожиданно проявится в другом.",
      advice: "Используй значение по умолчанию None и создавай список/словарь внутри функции: def f(items=None): items = items or [].",
    },
    {
      id: "py-is-literal",
      langs: ["python"],
      severity: "info",
      title: "Кажись, строку или число сравниваешь через is",
      re: /\bis\s+(?:["'][^"'\n]*["']|\d+)\b/g,
      message: "Кажись, оператор is сравнивает идентичность объектов, а не значения. Для строк и чисел результат может зависеть от реализации Python.",
      advice: "Для сравнения значений используй ==, а is оставь для None, True и False.",
    },

    /* ================= C++ / C ================= */
    {
      id: "cpp-size-loop",
      langs: ["cpp"],
      severity: "critical",
      title: "Ой, цикл выходит за границы: условие <= size()",
      re: /\b\w+\s*<=\s*[\w.]+\.(?:size|length)\s*\(\s*\)(?!\s*-\s*1\b)/g,
      message: "Привет! Условие i <= container.size() пускает цикл до i == size(). Обращение container[i] читает или пишет за пределами контейнера — это неопределённое поведение и частый повод для падения программы.",
      advice: "Поставь строгое условие i < container.size(). Если нужен последний индекс — i + 1 < size() или size() - 1.",
    },
    {
      id: "cpp-integer-division",
      langs: CPP_C,
      severity: "warning",
      title: "Кажись, тут целочисленное деление для дробного значения",
      find: function (code) {
        const out = [];
        const re = /^[^\n]*(?:\b(?:double|float|long\s+double)\s+\w+\s*=[^;\n]*\/[^;\n]*;|\b\w*(?:average|avg|mean|ratio|percent|rate)\w*\s*=[^;\n]*\/[^;\n]*;)/gim;
        let m;
        while ((m = re.exec(code))) {
          const line = m[0];
          if (/static_cast\s*<\s*(?:double|float)|(?:double|float)\s*\(|\d+\.\d+|\/\s*(?:double|float)\b/i.test(line)) continue;
          const lead = line.length - line.replace(/^\s+/, "").length;
          out.push(m.index + lead);
        }
        return out;
      },
      message: "Смотри: если оба операнда деления целые (int, size_t), результат сначала округляется до целого и только потом присваивается double. Например, (5 + 4) / 2 даст 4, а не 4.5.",
      advice: "Приведи один из операндов к double: static_cast<double>(sum) / count или sum / static_cast<double>(count).",
    },
    {
      id: "cpp-erase-in-loop",
      langs: ["cpp"],
      severity: "critical",
      title: "Ой, удаление из контейнера прямо во время обхода цикла",
      find: function (code) {
        const out = [];
        const re = /\.erase\s*\(\s*(?:it|iter|i|pos|cur|current)\w*\s*\)/g;
        let m;
        while ((m = re.exec(code))) {
          const before = code.slice(Math.max(0, m.index - 700), m.index);
          if (!/(?:for|while)\s*\(/.test(before)) continue;
          const close = code.indexOf("}", m.index);
          const between = code.slice(m.index, close === -1 ? m.index + 300 : close);
          if (/\b(?:break|return)\b/.test(between)) continue;
          out.push(m.index);
        }
        return out;
      },
      message: "Ой, после erase(it) итератор it становится недействительным. Если цикл продолжает работать (нет break или return), следующая проверка it != end() и ++it — неопределённое поведение: можно пропустить элементы или упасть.",
      advice: "Выходи из цикла сразу после удаления (return/break) либо используй erase-remove: v.erase(std::remove_if(v.begin(), v.end(), pred), v.end()).",
    },
    {
      id: "cpp-missing-semicolon",
      langs: CPP_C,
      severity: "critical",
      title: "Кажись, ты забыл точку с запятой",
      find: function (code) {
        const out = [];
        const re = /(^|\n)([ \t]*(?:cout|cin|cerr|printf|scanf|return|break|continue)\b[^\n]*)/g;
        let m;
        while ((m = re.exec(code))) {
          const line = m[2].replace(/\/\/.*$/, "").trimEnd();
          if (!line || line.endsWith(";") || line.endsWith("{") || line.endsWith("}") || line.endsWith("\\")) continue;
          const quotes = (line.match(/(?<!\\)"/g) || []).length;
          const open = (line.match(/\(/g) || []).length;
          const close = (line.match(/\)/g) || []).length;
          if (quotes % 2 !== 0 || open !== close) continue;
          const rest = code.slice(m.index + m[0].length).split("\n").slice(1);
          const nextLine = (rest.find((l) => l.trim() !== "") || "").trim();
          if (/^(?:<<|>>|\.|->|\+|-|\*|\/|%|&&|\|\||\?|:|,|\))/.test(nextLine)) continue;
          out.push(m.index + m[1].length + (m[2].length - m[2].replace(/^\s+/, "").length));
        }
        return out;
      },
      message: "Кажется, в конце оператора не хватает ; — с ней код не скомпилируется.",
      advice: "Просто добавь ; в конец строки. И включи -Wall -Wextra — компилятор тоже подскажет такие места.",
    },
    {
      id: "cpp-unsafe-c-string",
      langs: CPP_C,
      severity: "critical",
      title: "Ой, небезопасная работа со строками C (можно переполнить буфер)",
      re: /\b(?:strcpy|strcat|sprintf|vsprintf|gets)\s*\(/g,
      message: "Кажись, strcpy, strcat, sprintf и gets не проверяют размер буфера получателя. Слишком длинная строка перезапишет соседнюю память — это классическое переполнение буфера.",
      advice: "Используй std::string, snprintf с размером или fgets. Для копирования в буфер — функции с явным ограничением длины.",
    },
    {
      id: "cpp-using-namespace",
      langs: ["cpp"],
      severity: "info",
      title: "Кажись, using namespace подключён в глобальной области",
      re: /\busing\s+namespace\s+\w+\s*;/g,
      message: "Привет! using namespace std; в глобальной области подключает сотни имён и может приводить к неоднозначностям и конфликтам в больших проектах.",
      advice: "Лучше пиши std:: явно или подключай конкретные имена: using std::cout; using std::string;.",
    },
    {
      id: "cpp-uninitialized-local",
      langs: CPP_C,
      severity: "critical",
      title: "Ой, кажись, переменная не инициализирована перед использованием",
      find: function (code) {
        const out = [];
        const re = /(?:^|[;{}\n])[ \t]*(?:const\s+)?(?:(?:unsigned|signed|long|short)\s+)*(?:int|double|float|char|bool|size_t|ssize_t|long|short)[ \t]+([A-Za-z_]\w*)[ \t]*;/g;
        let m;
        while ((m = re.exec(code))) {
          const name = m[1];
          const nameIdx = m.index + m[0].lastIndexOf(name);
          const nm = escapeRx(name);
          const rest = code.slice(nameIdx + name.length, nameIdx + name.length + 6000);
          const assign = new RegExp(
            "(?<![.>\\w])" + nm + "\\s*=(?!=)|\\bcin\\s*>>\\s*" + nm + "\\b|(?:scanf|fscanf|sscanf)\\s*\\([^;]*&\\s*" + nm + "\\b|\\b" + nm + "\\s*\\("
          );
          const readModify = new RegExp(
            "(?<![.>\\w])" + nm + "\\s*(?:\\+=|-=|\\*=|\\/=|%=|<<=|>>=|&=|\\|=|\\^=|\\+\\+|--)|(?:\\+\\+|--)\\s*" + nm + "\\b"
          );
          const a = rest.search(assign);
          const r = rest.search(readModify);
          if (r >= 0 && (a < 0 || r < a)) out.push(nameIdx);
        }
        return out;
      },
      message: "Смотри: локальная переменная объявлена без начального значения, а потом к ней сразу прибавляют или её меняют (например, total += ...). Внутри неё в этот момент лежит случайный мусор — результат непредсказуем, это неопределённое поведение.",
      advice: "Сразу задавай начальное значение: double total = 0.0; (или int count = 0;, bool flag = false;). Хорошая привычка — инициализировать все локальные переменные при объявлении.",
    },
    {
      id: "cpp-assignment-in-condition",
      langs: ["cpp", "c", "js", "ts", "java", "csharp", "php"],
      severity: "warning",
      title: "Ой, кажись, в условии присваивание = вместо сравнения ==",
      find: function (code) {
        const out = [];
        const re = /\b(?:if|while)\s*\(/g;
        let m;
        while ((m = re.exec(code))) {
          const open = code.indexOf("(", m.index);
          let depth = 0;
          let end = -1;
          for (let i = open; i < code.length; i++) {
            if (code[i] === "(") depth++;
            else if (code[i] === ")") {
              depth--;
              if (depth === 0) { end = i; break; }
            }
          }
          if (end < 0) continue;
          const cond = code.slice(open + 1, end).replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g, '""');
          if (/(^|[^=!<>+\-*/%&|^])=(?!=|>)/.test(cond)) out.push(m.index);
        }
        return out;
      },
      message: "Ой, в условии стоит одиночное = — это присваивание, а не сравнение. Оно изменит переменную и почти всегда даст не тот результат, который ты ждёшь. Например, if (status = 1) всегда истинно и заодно перезаписывает status.",
      advice: "Замени = на == (или === в JS/TS). Если присваивание в условии действительно нужно, вынеси его отдельной строкой перед if и оберни в дополнительные скобки.",
    },
    {
      id: "cpp-memory-leak-new",
      langs: CPP_C,
      severity: "warning",
      title: "Ой, кажись, тут утечка памяти: new без delete",
      find: function (code) {
        const out = [];
        const re = /\b(?:[A-Za-z_]\w*(?:::\w+)*(?:\s*<[^>\n]+>)?)\s*\*\s*(?:const\s+)?([A-Za-z_]\w*)\s*=\s*new\b|(?<![=!<>+\-*/%])\b([A-Za-z_]\w*)\s*=\s*new\b/g;
        let m;
        while ((m = re.exec(code))) {
          const name = m[1] || m[2];
          if (!name) continue;
          const nm = escapeRx(name);
          const after = code.slice(m.index);
          const del = new RegExp("\\bdelete(?:\\s*\\[\\s*\\])?\\s*" + nm + "\\b");
          const ret = new RegExp("\\breturn\\s+" + nm + "\\b");
          const smart = new RegExp("(?:unique_ptr|shared_ptr)\\s*<[^>]*>\\s*\\w*\\s*[\\(=]\\s*&?" + nm + "\\b");
          if (del.test(after) || ret.test(after) || smart.test(after)) continue;
          out.push(m.index + m[0].lastIndexOf(name));
        }
        return out;
      },
      message: "Привет! Кажись, объект создан через new, но нигде не видно delete для этого указателя. Память останется занятой до конца программы — это утечка. В цикле или на сервере такие утечки быстро съедают всю память.",
      advice: "Удаляй объект через delete (или delete[] для массивов) на всех путях выхода или используй умные указатели std::unique_ptr / std::shared_ptr и std::make_unique.",
    },
    {
      id: "cpp-possible-null-deref",
      langs: CPP_C,
      severity: "critical",
      title: "Ой, кажись, указатель может быть nullptr, а его уже разыменовывают",
      find: function (code) {
        const out = [];
        const re = /\b(?:const\s+)?[A-Za-z_]\w*(?:::\w+)*(?:\s*<[^>\n]+>)?\s*\*\s*(?:const\s+)?([A-Za-z_]\w*)\s*=\s*([^;\n]+);/g;
        let m;
        while ((m = re.exec(code))) {
          const name = m[1];
          const rhs = (m[2] || "").trim();
          if (!rhs || /\bnew\b|^\s*&|^\s*nullptr\b|^\s*this\b/.test(rhs)) continue;
          const eq = m[0].indexOf("=");
          const nameIdx = m.index + m[0].lastIndexOf(name, eq);
          const nm = escapeRx(name);
          const after = code.slice(m.index + m[0].length);
          const deref = new RegExp("\\b" + nm + "\\s*->|\\*\\s*" + nm + "\\b|\\(\\s*\\*\\s*" + nm + "\\s*\\)");
          const dm = deref.exec(after);
          if (!dm) continue;
          const beforeUse = after.slice(0, dm.index);
          const checked = new RegExp(
            "\\bif\\s*\\([^)]*\\b" + nm + "\\b[^)]*\\)|\\b" + nm + "\\s*(?:!=|==)\\s*nullptr\\b|\\bnullptr\\s*(?:!=|==)\\s*" + nm + "\\b|\\bif\\s*\\(\\s*!\\s*" + nm + "\\b|\\bassert\\s*\\(\\s*" + nm + "\\b"
          );
          if (checked.test(beforeUse)) continue;
          out.push(nameIdx);
        }
        return out;
      },
      message: "Ой, кажись, указатель получили из функции (например, getHall или поиска), а потом сразу вызывают у него метод через -> или разыменовывают без проверки. Такая функция вполне может вернуть nullptr — и тогда программа упадёт.",
      advice: "Проверь указатель перед использованием: if (hall == nullptr) { ... return; } — и только потом вызывай hall->....",
    },
    {
      id: "cpp-rule-of-three",
      langs: ["cpp"],
      severity: "critical",
      title: "Ой, кажись, нарушено правило трёх — память может освободиться дважды",
      find: function (code) {
        const out = [];
        const re = /(?:^|\n)[ \t]*(?:typedef\s+)?(?:struct|class)\s+(\w+)\s*(?::[^{\n]*)?\{/g;
        let m;
        while ((m = re.exec(code))) {
          const className = m[1];
          const open = m.index + m[0].lastIndexOf("{");
          const end = findBlockEnd(code, open);
          if (end <= open) continue;
          const body = code.slice(open + 1, end);
          const hasDestructor = /~\s*\w+\s*\(/.test(body);
          if (!hasDestructor) continue;
          const rawPtr = /(?:^|\n)[ \t]*(?:(?:const|volatile)\s+)*(?:[A-Za-z_]\w*::)*[A-Za-z_]\w*(?:\s*<[^>\n]*>)?\s*\*\s*(?:const\s+)?[A-Za-z_]\w*\s*(?:\[[^\]\n]*\])?\s*;/;
          if (!rawPtr.test(body)) continue;
          const esc = escapeRx(className);
          const copyCtor = new RegExp("(?<!~)\\b" + esc + "\\s*\\(\\s*(?:const\\s+)?" + esc + "\\s*&");
          const copyAssign = /\boperator\s*=\s*\(/;
          if (copyCtor.test(body) && copyAssign.test(body)) continue;
          const nameIdx = m.index + m[0].indexOf(className);
          out.push(nameIdx);
        }
        return out;
      },
      message: "Привет! Кажись, у этой структуры/класса есть сырой указатель и свой деструктор (delete/delete[]), но не определены конструктор копирования и оператор присваивания. При копировании (например, vector.push_back) указатель просто копируется: оба объекта указывают на одну память, а потом оба её освобождают — получается double free и обращение к уже удалённой памяти.",
      advice: "Правило трёх/пяти: либо напиши конструктор копирования и operator= с глубокой копией (или явно запрети копирование через = delete), либо используй std::string / std::unique_ptr и убери ручные new/delete — тогда правило трёх не нужно.",
    },
    {
      id: "cpp-return-pointer-to-container",
      langs: ["cpp"],
      severity: "critical",
      title: "Ой, кажись, функция возвращает указатель на элемент контейнера — он может стать висячим",
      find: function (code) {
        const out = [];
        const loopRe = /\bfor\s*\(\s*(?:const\s+)?(?:auto|[A-Za-z_][\w:<>]*)\s*&\s*([A-Za-z_]\w*)\s*:\s*[A-Za-z_][\w.>]*\s*\)\s*\{/g;
        let m;
        while ((m = loopRe.exec(code))) {
          const varName = m[1];
          const open = m.index + m[0].lastIndexOf("{");
          const end = findBlockEnd(code, open);
          const body = code.slice(open + 1, end);
          const retRe = new RegExp("\\breturn\\s*&\\s*" + escapeRx(varName) + "\\s*;", "g");
          let r;
          while ((r = retRe.exec(body))) out.push(open + 1 + r.index);
        }
        const direct = /\breturn\s*&\s*[A-Za-z_][\w.]*\s*(?:\[[^\]\n]+\]|\.(?:front|back|at)\s*\([^)\n]*\))\s*;/g;
        while ((m = direct.exec(code))) out.push(m.index + m[0].indexOf("return"));
        return out;
      },
      message: "Ой, кажись, функция возвращает указатель на элемент вектора/контейнера. Такой указатель живёт только пока элемент на месте: после erase, push_back с перевыделением памяти или уничтожения контейнера он становится висячим, и обращение к нему — неопределённое поведение.",
      advice: "Лучше возвращать значение (копию) или индекс/итератор с понятным временем жизни. Если без указателя никак — не удаляй элемент, пока указатель ещё может использоваться, и явно опиши это в комментарии.",
    },
    {
      id: "c-sizeof-loop",
      langs: ["c"],
      severity: "critical",
      title: "Ой, цикл сравнивается с sizeof — это байты, а не элементы",
      re: /\b\w+\s*<=\s*sizeof\s*\(/g,
      message: "Смотри: sizeof(arr) возвращает размер в байтах, а не количество элементов. Да ещё и условие <= добавляет лишний шаг за границу массива.",
      advice: "Считай количество элементов как sizeof(arr) / sizeof(arr[0]) и используй строгое условие i < count.",
    },
    {
      id: "c-scanf-unsafe",
      langs: CPP_C,
      severity: "warning",
      title: "Кажись, %s в scanf без ограничения длины — буфер может переполниться",
      re: /\b(?:scanf|fscanf|sscanf)\s*\([^;\n]*%s/gi,
      message: "Ой, %s в scanf читает строку без ограничения длины. Если пользователь введёт больше символов, чем помещается в буфер, произойдёт переполнение.",
      advice: "Указывай ширину поля, например scanf(\"%31s\", buf), или читай строку через fgets.",
    },

    /* ================= C# ================= */
    {
      id: "csharp-raw-sql-interp",
      langs: ["csharp"],
      severity: "critical",
      title: "Ой, SQL-запрос собирается через интерполяцию строки",
      re: /\b(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlCommand)\s*\(\s*\$/g,
      message: "Кажись, интерполяция в сыром SQL подставляет пользовательские данные прямо в запрос — это SQL-инъекция.",
      advice: "Передавай значения параметрами: FromSqlInterpolated($\"... WHERE Id = {id}\") или ExecuteSqlRaw(\"... WHERE Id = @id\", new SqlParameter(...)).",
    },
    {
      id: "csharp-sql-concat",
      langs: ["csharp"],
      severity: "critical",
      title: "Кажись, SQL-команда склеивается из строк через +",
      re: /(?:"[^"\n]*(?:SELECT|INSERT|UPDATE|DELETE)[^"\n]*"|'[^'\n]*(?:SELECT|INSERT|UPDATE|DELETE)[^'\n]*')\s*\+/gi,
      message: "Привет! Склейка SQL из строк и пользовательского ввода — классическая SQL-инъекция.",
      advice: "Используй параметры команды: cmd.Parameters.AddWithValue(\"@id\", id) и @id в тексте запроса.",
    },
    {
      id: "csharp-sql-interp",
      langs: ["csharp"],
      severity: "critical",
      title: "Ой, SQL-запрос собирается через интерполяцию строки",
      re: /\$"[^"\n]*(?:SELECT|INSERT|UPDATE|DELETE)[^"\n]*\{/gi,
      message: "Смотри: интерполяция подставляет значения прямо в SQL-запрос — это SQL-инъекция.",
      advice: "Передавай значения параметрами: cmd.Parameters.AddWithValue(\"@name\", name), а в SQL оставь @name.",
    },
    {
      id: "csharp-html-raw",
      langs: ["csharp"],
      severity: "warning",
      title: "Ой, Html.Raw выводит строку как HTML без экранирования",
      re: /\bHtml\.Raw\s*\(/g,
      message: "Ой, Html.Raw отключает экранирование. Если внутри пользовательские данные — получится XSS.",
      advice: "Выводи через @Model.Value (Razor сам экранирует) или очищай HTML через библиотеку-санитайзер.",
    },
    {
      id: "csharp-binary-formatter",
      langs: ["csharp"],
      severity: "critical",
      title: "Ой, небезопасная десериализация (BinaryFormatter / TypeNameHandling)",
      re: /\bBinaryFormatter\b|\bTypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)\b/g,
      message: "Кажись, BinaryFormatter и доверие типам из данных позволяют выполнить чужой код при разборе специально подготовленного объекта.",
      advice: "Используй System.Text.Json с явными моделями. BinaryFormatter в современном .NET уже признан небезопасным.",
    },
    {
      id: "csharp-async-void",
      langs: ["csharp"],
      severity: "warning",
      title: "Кажись, тут async void — исключения легко потерять",
      re: /\basync\s+void\b/g,
      message: "Привет! Исключение внутри async void нельзя нормально поймать через await: оно уйдёт в необработанные и может уронить процесс.",
      advice: "Возвращай Task (async Task) — кроме обработчиков событий, где async void действительно нужен.",
    },
    {
      id: "csharp-random",
      langs: ["csharp"],
      severity: "info",
      title: "Кажись, тут new Random() — он не подходит для паролей и токенов",
      re: /\bnew\s+Random\s*\(\s*\)/g,
      message: "Смотри: Random предсказуем и не предназначен для криптографии. Если им генерируются токены или пароли — их можно угадать.",
      advice: "Для безопасности используй RandomNumberGenerator.GetBytes / RandomNumberGenerator.GetInt32.",
    },

    /* ================= JAVA ================= */
    {
      id: "java-sql-concat",
      langs: ["java"],
      severity: "critical",
      title: "Ой, SQL-запрос склеивается из строк через +",
      re: /\b(?:executeQuery|executeUpdate|execute)\s*\(\s*(?:"[^"]*(?:SELECT|INSERT|UPDATE|DELETE)[^"]*"|'[^']*(?:SELECT|INSERT|UPDATE|DELETE)[^']*')\s*\+/gi,
      message: "Ой, если в такую склейку попадёт пользовательский ввод — получится SQL-инъекция.",
      advice: "Используй PreparedStatement с ? и setString/setInt — он сам экранирует значения.",
    },
    {
      id: "java-deserialization",
      langs: ["java"],
      severity: "critical",
      title: "Ой, небезопасная десериализация через ObjectInputStream",
      re: /\bObjectInputStream\b|\breadObject\s*\(\s*\)/g,
      message: "Кажись, readObject() может создать объекты любого класса из потока и выполнить код при десериализации недоверенных данных.",
      advice: "Не принимай Java-сериализацию извне. Используй JSON (Jackson/Gson) с явными классами или фильтр классов.",
    },
    {
      id: "java-runtime-exec",
      langs: ["java"],
      severity: "warning",
      title: "Кажись, тут запускается внешняя команда (Runtime.exec / ProcessBuilder)",
      re: /\bRuntime\.getRuntime\s*\(\s*\)\.exec\s*\(|\bnew\s+ProcessBuilder\s*\(/g,
      message: "Привет! Если в команду попадёт пользовательский ввод, злоумышленник сможет выполнить свою команду на сервере.",
      advice: "Не передавай ввод в shell. Передавай аргументы списком, проверяй их по белому списку и не используй sh -c.",
    },
    {
      id: "java-weak-hash",
      langs: ["java"],
      severity: "warning",
      title: "Кажись, используется слабый хеш MD5 / SHA-1",
      re: /\bMessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']/gi,
      message: "Смотри: MD5 и SHA-1 нестойкие, особенно для паролей и подписей.",
      advice: "Для паролей используй BCrypt/Argon2, для подписей — SHA-256 и длиннее.",
    },
    {
      id: "java-xxe",
      langs: ["java"],
      severity: "warning",
      title: "Кажись, XML-парсер создан без защиты от XXE",
      re: /\bDocumentBuilderFactory\.newInstance\s*\(\s*\)/g,
      message: "Ой, по умолчанию DocumentBuilderFactory может читать внешние сущности — это XXE (чтение файлов и SSRF). Убедись, что фичи ниже отключены.",
      advice: "Вызови setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true) и запрети внешние сущности до создания парсера.",
    },
    {
      id: "java-empty-catch",
      langs: ["java"],
      severity: "info",
      title: "Кажись, тут пустой catch — ошибка тихо теряется",
      re: /\bcatch\s*\([^)]*\)\s*\{\s*\}/g,
      message: "Кажись, пустой блок catch молча съедает исключение: программа продолжает работу, а причина сбоя нигде не видна.",
      advice: "Хотя бы залогируй исключение или прокинь его выше через throw new RuntimeException(e).",
    },

    /* ================= PHP ================= */
    {
      id: "php-eval",
      langs: ["php"],
      severity: "critical",
      title: "Ой, PHP выполняет код из строки через eval()",
      re: /\beval\s*\(/g,
      message: "Привет! eval() выполняет произвольный PHP-код. Если строка как-то связана с пользователем — это прямая дорога к выполнению чужого кода.",
      advice: "Откажись от eval: используй явные функции, массивы и include только для заранее известных файлов.",
    },
    {
      id: "php-shell",
      langs: ["php"],
      severity: "critical",
      title: "Ой, запуск команд оболочки (system / exec / shell_exec)",
      re: /\b(?:shell_exec|system|passthru|exec|popen|proc_open)\s*\(/g,
      message: "Смотри: эти функции запускают системные команды. Пользовательский ввод здесь превращается в command injection.",
      advice: "Не используй оболочку без крайней необходимости. Если нужно — передавай аргументы списком, проверяй по белому списку и экранируй через escapeshellarg.",
    },
    {
      id: "php-unserialize",
      langs: ["php"],
      severity: "critical",
      title: "Ой, небезопасная десериализация через unserialize()",
      re: /\bunserialize\s*\(/g,
      message: "Ой, unserialize() на пользовательских данных позволяет подставлять объекты с магическими методами и выполнять код.",
      advice: "Используй json_decode() для обмена данными. Если без unserialize() никак — разреши только безопасные классы через ['allowed_classes' => [...]].",
    },
    {
      id: "php-sql-concat",
      langs: ["php"],
      severity: "critical",
      title: "Ой, SQL-запрос склеивается из строк через точку",
      re: /(?:\b(?:mysqli_query|mysql_query)\s*\([^;\n]*?|->query\s*\(\s*)(?:"[^"]*(?:SELECT|INSERT|UPDATE|DELETE)[^"]*"|'[^']*(?:SELECT|INSERT|UPDATE|DELETE)[^']*')\s*\./gi,
      message: "Кажись, склейка SQL с данными через точку — классическая SQL-инъекция.",
      advice: "Переходи на PDO или mysqli с подготовленными выражениями (prepare/execute и плейсхолдеры ?/:name).",
    },
    {
      id: "php-echo-request",
      langs: ["php"],
      severity: "critical",
      title: "Ой, данные из запроса выводятся прямо на страницу без экранирования",
      re: /(?:\b(?:echo|print)\s+\$_(?:GET|POST|REQUEST|COOKIE)\b|<\?=\s*\$_(?:GET|POST|REQUEST|COOKIE)\b)/g,
      message: "Привет! Вывод $_GET/$_POST без htmlspecialchars — это XSS: пользователь может подсунуть свой HTML или скрипт.",
      advice: "Экранируй вывод через htmlspecialchars($value, ENT_QUOTES, 'UTF-8') или используй шаблонизатор с автоэкранированием.",
    },
    {
      id: "php-echo-var",
      langs: ["php"],
      severity: "warning",
      title: "Кажись, переменная выводится через echo без экранирования",
      re: /\b(?:echo|print)\s+\$[A-Za-z_]\w*\s*;/g,
      message: "Смотри: если в переменной окажутся пользовательские данные, echo выведет их как HTML — получится XSS.",
      advice: "Экранируй вывод: echo htmlspecialchars($name, ENT_QUOTES, 'UTF-8'); или используй шаблонизатор с автоэкранированием.",
    },
    {
      id: "php-include-request",
      langs: ["php"],
      severity: "critical",
      title: "Ой, include/require берёт путь прямо из запроса — LFI",
      re: /\b(?:include|require)(?:_once)?\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE)/g,
      message: "Ой, если имя файла приходит из запроса, злоумышленник может подключить чужой файл или выполнить локальное включение (LFI/RFI).",
      advice: "Храни соответствие белого списка и подставляй только известные файлы, а не сырой ввод.",
    },
    {
      id: "php-extract",
      langs: ["php"],
      severity: "critical",
      title: "Ой, extract() на массиве запроса — переменные можно подменить",
      re: /\bextract\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/g,
      message: "Кажись, extract($_GET) создаёт переменные из пользовательского ввода и может перезаписать твои переменные и флаги.",
      advice: "Не используй extract() на внешних данных — читай конкретные ключи массива с проверкой.",
    },
    {
      id: "php-weak-hash",
      langs: ["php"],
      severity: "warning",
      title: "Кажись, используется md5() или sha1() — для паролей они не подходят",
      re: /\b(?:md5|sha1)\s*\(/gi,
      message: "Привет! MD5 и SHA-1 слишком быстрые: их легко подобрать по словарю, а радужные таблицы уже готовы. Для паролей они не годятся.",
      advice: "Используй password_hash() и password_verify(). Если это просто контрольная сумма файла — тогда ладно, но пароли так не храни.",
    },

    /* ================= GO ================= */
    {
      id: "go-sql-sprintf",
      langs: ["go"],
      severity: "critical",
      title: "Ой, SQL-запрос собирается через fmt.Sprintf",
      re: /\bfmt\.Sprintf\s*\(\s*["'`][^"'`]*(?:SELECT|INSERT|UPDATE|DELETE)[^"'`]*["'`]/gi,
      message: "Смотри: fmt.Sprintf подставляет данные прямо в текст SQL-запроса — это SQL-инъекция.",
      advice: "Передавай плейсхолдеры ($1, ?) и аргументы отдельно: db.Query(\"SELECT ... WHERE id = $1\", id).",
    },
    {
      id: "go-insecure-tls",
      langs: ["go"],
      severity: "critical",
      title: "Ой, InsecureSkipVerify: true отключает проверку TLS",
      re: /\bInsecureSkipVerify\s*:\s*true\b/g,
      message: "Ой, без проверки сертификата злоумышленник в сети может подменить сервер (MITM).",
      advice: "Убери InsecureSkipVerify. Если нужен самоподписанный сертификат — добавь его в пул доверенных CA.",
    },
    {
      id: "go-template-html",
      langs: ["go"],
      severity: "warning",
      title: "Кажись, template.HTML выводит строку как HTML без экранирования",
      re: /\btemplate\.HTML\s*\(/g,
      message: "Кажись, template.HTML отключает экранирование: пользовательские данные здесь превращаются в XSS.",
      advice: "Не оборачивай пользовательский ввод в template.HTML. Если HTML нужен — очищай его санитайзером.",
    },
    {
      id: "go-weak-hash",
      langs: ["go"],
      severity: "warning",
      title: "Кажись, используется md5 или sha1 — для паролей не годится",
      re: /\b(?:md5|sha1)\.New\s*\(\s*\)/g,
      message: "Привет! MD5/SHA-1 слишком быстрые для паролей и подписей.",
      advice: "Для паролей используй bcrypt/argon2, для контрольных сумм — sha256.New().",
    },
    {
      id: "go-shell",
      langs: ["go"],
      severity: "warning",
      title: "Кажись, команда запускается через sh/bash/cmd — риск инъекции",
      re: /\bexec\.Command\s*\(\s*"(?:sh|bash|cmd|powershell)"\s*,/g,
      message: "Смотри: запуск оболочки с пользовательскими аргументами открывает command injection. То же с sh -c.",
      advice: "Запускай конкретную программу напрямую и передавай аргументы отдельными строками, без -c / /C.",
    },
    {
      id: "go-http-no-timeout",
      langs: ["go"],
      severity: "info",
      title: "Кажись, http.Get/Post вызывается без таймаута",
      re: /\bhttp\.(?:Get|Post|Head|PostForm)\s*\(/g,
      message: "Ой, у функций http.Get и http.Post нет таймаута по умолчанию — запрос может висеть очень долго и копить соединения.",
      advice: "Создай http.Client{Timeout: 10 * time.Second} и вызывай его методы.",
    },
    {
      id: "go-ignored-error",
      langs: ["go"],
      severity: "info",
      title: "Кажись, ошибка явно игнорируется через _",
      re: /\b\w+\s*,\s*_\s*:?=\s*[^\n]*\.(?:Close|Write|Flush|Read|Encode|Decode|Unmarshal|Marshal|Parse|Exec|Query)\s*\(/g,
      message: "Кажись, Go возвращает ошибку не просто так: если её отбросить, проблема с файлом, сетью или запросом останется незамеченной.",
      advice: "Проверь err и обработай его (хотя бы залогируй). Если ошибка правда не важна — оставь комментарий почему.",
    },

    /* ================= RUST ================= */
    {
      id: "rust-unsafe",
      langs: ["rust"],
      severity: "warning",
      title: "Кажись, тут блок unsafe — проверь инварианты",
      re: /\bunsafe\s*\{/g,
      message: "Привет! unsafe отключает часть гарантий Rust: за корректность указателей, границ и инвариантов теперь отвечаешь ты.",
      advice: "Старайся обходиться безопасным Rust. Если unsafe нужен — изолируй его в маленькую функцию и объясни комментарием, почему это безопасно.",
    },
    {
      id: "rust-unwrap",
      langs: ["rust"],
      severity: "warning",
      title: "Ой, unwrap()/expect() может запаниковать",
      re: /\.(?:unwrap|expect)\s*\(/g,
      message: "Смотри: если значение окажется None или Err, программа аварийно завершится. В библиотеке или сервере это особенно неприятно.",
      advice: "Обработай результат через match/? или используй unwrap_or, unwrap_or_else, unwrap_or_default.",
    },
    {
      id: "rust-todo",
      langs: ["rust"],
      severity: "info",
      title: "Кажись, тут заглушка todo!()/unimplemented!()/panic!()",
      re: /\b(?:todo!|unimplemented!|unreachable!|panic!)\s*\(/g,
      message: "Ой, макросы-заглушки и panic! роняют поток. В библиотечном коде panic! может уронить и всё приложение.",
      advice: "Замени заглушку реальной реализацией или верни Result с ошибкой — особенно если код попадёт в продакшн.",
    },
    {
      id: "rust-sql-format",
      langs: ["rust"],
      severity: "critical",
      title: "Ой, SQL-запрос собирается через format!",
      re: /\bformat!\s*\(\s*"[^"]*(?:SELECT|INSERT|UPDATE|DELETE)/gi,
      message: "Кажись, format! подставляет значения прямо в SQL — это SQL-инъекция.",
      advice: "Используй параметризованные запросы (sqlx::query! с bind, diesel или параметры $1/?).",
    },
    {
      id: "rust-shell",
      langs: ["rust"],
      severity: "warning",
      title: "Кажись, запускается shell (sh/bash/cmd) — риск инъекции",
      re: /\bCommand::new\s*\(\s*"(?:sh|bash|cmd|powershell)"\s*\)/g,
      message: "Привет! Запуск оболочки с пользовательскими аргументами открывает command injection.",
      advice: "Запускай программу напрямую через Command::new(\"program\") и передавай аргументы через .arg(...).",
    },
    {
      id: "rust-weak-hash",
      langs: ["rust"],
      severity: "warning",
      title: "Кажись, Md5/Sha1 используется для хеша — это нестойко",
      re: /\b(?:Md5|Sha1)::new\s*\(\s*\)/g,
      message: "Смотри: MD5 и SHA-1 давно не считаются криптостойкими, особенно для паролей и подписей.",
      advice: "Для паролей используй argon2/bcrypt, для подписей — Sha256.",
    },
    {
      id: "rust-transmute",
      langs: ["rust"],
      severity: "warning",
      title: "Ой, transmute отключает проверку типов",
      re: /\btransmute\s*(?:::<[^>]*>)?\s*\(/g,
      message: "Ой, transmute переинтерпретирует байты одного типа как другой. Ошибка в размерах или выравнивании — и получишь неопределённое поведение.",
      advice: "Попробуй обойтись безопасным преобразованием (From/TryFrom, as для чисел). Если transmute нужен — проверь размеры через static_assert и напиши Safety-комментарий.",
    },

    /* ================= SQL ================= */
    {
      id: "sql-delete-without-where",
      langs: ["sql"],
      severity: "critical",
      title: "Ой, DELETE без WHERE удалит вообще все строки!",
      re: /\bDELETE\s+FROM\s+[\w."`[\]]+(?![^;\n]*\bWHERE\b)[^;\n]*;?/gi,
      message: "Кажись, DELETE без условия WHERE сносит все записи таблицы. Если это не тестовая база и не осознанная очистка — данные уже не вернуть.",
      advice: "Добавь WHERE с условием или сначала проверь выборку через SELECT. На всякий случай выполняй удаление в транзакции.",
    },
    {
      id: "sql-update-without-where",
      langs: ["sql"],
      severity: "critical",
      title: "Ой, UPDATE без WHERE изменит все строки таблицы",
      re: /\bUPDATE\s+[\w."`[\]]+\s+SET\b(?![^;\n]*\bWHERE\b)[^;\n]*;?/gi,
      message: "Привет! UPDATE без WHERE перезапишет все записи в таблице. Это частая причина, когда «что-то пошло не так» на проде.",
      advice: "Добавь WHERE с конкретным условием, а перед запуском проверь его через SELECT с тем же условием.",
    },
    {
      id: "sql-null-comparison",
      langs: ["sql"],
      severity: "warning",
      title: "Кажись, NULL сравнивается через = или != — так не сработает",
      re: /(?:=|!=|<>)\s*NULL\b/gi,
      message: "Смотри: NULL — это «неизвестно», поэтому NULL = NULL не даёт истину. Условие просто не найдёт строки.",
      advice: "Используй IS NULL и IS NOT NULL.",
    },
    {
      id: "sql-select-star",
      langs: ["sql"],
      severity: "info",
      title: "Кажись, тут SELECT * — тянет все столбцы",
      re: /\bSELECT\s+\*\s+FROM\b/gi,
      message: "Ой, SELECT * тащит все поля, даже если нужны два-три. Это лишний трафик, а при изменении схемы запрос может неожиданно сломаться.",
      advice: "Перечисли нужные столбцы явно: SELECT id, name FROM ...",
    },
    {
      id: "sql-drop-no-if-exists",
      langs: ["sql"],
      severity: "warning",
      title: "Кажись, DROP без IF EXISTS — можно случайно уронить скрипт",
      re: /\bDROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX)\b(?!\s+IF\s+EXISTS\b)/gi,
      message: "Кажись, если объекта уже нет, DROP упадёт с ошибкой. А если он есть — DROP без проверки легко запустить не туда.",
      advice: "Используй DROP TABLE IF EXISTS ... и проверяй имя объекта перед запуском на реальной базе.",
    },
  ];
})();
