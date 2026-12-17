/* ============================================================
   КОД-АУДИТ — ядро: определение языка, AST-парсер tree-sitter,
   JSON-база правил, детекторы и интерфейс.
   Всё работает локально в браузере, без сетевых запросов наружу.
   ============================================================ */

import { Parser, Language } from "./vendor/web-tree-sitter.js";
import { DETECTORS } from "./code-audit-detectors.js";

const codeEl = document.getElementById("auditCode");
const langEl = document.getElementById("auditLang");
const runBtn = document.getElementById("auditRun");
const clearBtn = document.getElementById("auditClear");
const sampleBtn = document.getElementById("auditSample");
const metaEl = document.getElementById("auditMeta");
const summaryEl = document.getElementById("auditSummary");
const findingsEl = document.getElementById("auditFindings");
if (!codeEl || !summaryEl || !findingsEl) {
  // модуль может быть подключён только на странице инструмента
  throw new Error("Код-аудит: не найдены элементы интерфейса");
}

const SEVERITY = {
  critical: { label: "Критично", order: 0 },
  warning: { label: "Важно", order: 1 },
  info: { label: "Замечание", order: 2 },
};

const CATEGORY_LABELS = {
  security: "Безопасность",
  bug: "Баг",
  syntax: "Синтаксис",
  quality: "Качество",
};

const LANGUAGE_DEFS = [
  { id: "html", label: "HTML" },
  { id: "sql", label: "SQL" },
  { id: "cpp", label: "C++" },
  { id: "csharp", label: "C#" },
  { id: "java", label: "Java" },
  { id: "c", label: "C" },
  { id: "ts", label: "TypeScript" },
  { id: "js", label: "JavaScript" },
  { id: "python", label: "Python" },
  { id: "php", label: "PHP" },
  { id: "go", label: "Go" },
  { id: "rust", label: "Rust" },
];
const LANG_LABELS = {};
LANGUAGE_DEFS.forEach((l) => { LANG_LABELS[l.id] = l.label; });

const BASE_URL = new URL(".", import.meta.url);
function assetUrl(relPath) {
  return new URL(relPath, BASE_URL).href;
}

/* ---------- Примеры кода для демонстрации ---------- */
const SAMPLES = {
  js: [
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
    "for (let i = 0; i <= items.length; i++) console.log(items[i]);",
  ].join("\n"),
  ts: [
    "interface User { id: number; name: string; }",
    "function greet(user: any): string {",
    "  return `Привет, ${user.name}`;",
    "}",
    "const users: Array<any> = [];",
    "// @ts-ignore",
    'console.log(greet({ id: 1, name: "Богдан" }));',
  ].join("\n"),
  python: [
    "import requests",
    "",
    'API_KEY = "demo_secret_key_12345"',
    "",
    "def find_user(cursor, user_id):",
    '    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")',
    '    requests.get("http://example.com/api", verify=False)',
    "    eval(user_id)",
    "    return user_id",
  ].join("\n"),
  cpp: [
    "#include <iostream>",
    "#include <vector>",
    "#include <cstring>",
    "using namespace std;",
    "",
    "int main() {",
    "    vector<int> grades = {5, 4, 3};",
    "    int sum = 0;",
    "    double average = 0;",
    "    for (int g : grades) sum += g;",
    "    average = sum / grades.size();",
    "    for (size_t i = 0; i <= grades.size(); ++i) {",
    "        cout << grades[i] << endl;",
    "    }",
    "    char name[8];",
    '    strcpy(name, "very-long-name");',
    "    for (auto it = grades.begin(); it != grades.end(); ++it) {",
    "        if (*it == 3) grades.erase(it);",
    "    }",
    "    return 0",
    "}",
  ].join("\n"),
  csharp: [
    "using System;",
    "using System.Data.SqlClient;",
    "public class Repo {",
    "    public static void Main() {",
    '        var query = "SELECT * FROM Users WHERE Name = \'" + name + "\'";',
    "        using var cmd = new SqlCommand(query, conn);",
    "        Console.WriteLine(Html.Raw(bio));",
    "        var token = new Random().Next();",
    "    }",
    "}",
  ].join("\n"),
  c: [
    "#include <stdio.h>",
    "#include <string.h>",
    "int main() {",
    "    char buf[8];",
    "    char arr[10];",
    '    strcpy(buf, "too long string");',
    "    for (int i = 0; i <= sizeof(arr); ++i) {",
    '        printf("%d\\n", arr[i]);',
    "    }",
    "    return 0;",
    "}",
  ].join("\n"),
  java: [
    "import java.sql.*;",
    "import java.security.MessageDigest;",
    "public class Main {",
    "    public static void main(String[] args) throws Exception {",
    "        Statement st = conn.createStatement();",
    '        st.executeQuery("SELECT * FROM users WHERE name = \'" + name + "\'");',
    "        Runtime.getRuntime().exec(userInput);",
    "        try { work(); } catch (Exception e) {}",
    '        MessageDigest.getInstance("MD5");',
    "    }",
    "}",
  ].join("\n"),
  php: [
    "<?php",
    "$name = $_GET['name'];",
    "echo $name;",
    "include $_GET['page'];",
    '$res = mysqli_query($conn, "SELECT * FROM users WHERE name = \'" . $name . "\'");',
    "eval($_POST['code']);",
    "?>",
  ].join("\n"),
  go: [
    "package main",
    "import (",
    '    "fmt"',
    '    "net/http"',
    ")",
    "func main() {",
    '    query := fmt.Sprintf("SELECT * FROM users WHERE name = \'%s\'", userInput)',
    "    rows, _ := db.Query(query)",
    '    http.Get("https://example.com")',
    "}",
  ].join("\n"),
  rust: [
    "use std::process::Command;",
    "fn main() {",
    '    let name = "Bogdan";',
    '    let value: Option<i32> = None;',
    "    let number = value.unwrap();",
    '    let query = format!("SELECT * FROM users WHERE name = \'{}\'", name);',
    '    Command::new("sh").arg("-c").arg(name);',
    "    unsafe { let p = &number as *const i32; }",
    "}",
  ].join("\n"),
  html: [
    "<!DOCTYPE html>",
    '<html lang="ru">',
    "<head><title>Пример страницы</title></head>",
    "<body>",
    '  <a href="https://example.com" target="_blank">Открыть</a>',
    '  <button onclick="sendForm()">Отправить</button>',
    '  <iframe src="https://example.com/widget"></iframe>',
    "  <script>",
    "    eval(userInput);",
    "  </script>",
    "</body>",
    "</html>",
  ].join("\n"),
  sql: [
    "SELECT * FROM users;",
    "DELETE FROM users;",
    "UPDATE users SET role = 'admin';",
    "SELECT id, name FROM orders WHERE id = NULL;",
    "DROP TABLE logs;",
  ].join("\n"),
};

/* ---------- Определение языка и уверенности (эвристики до парсера) ---------- */
function detectLanguage(code) {
  const cnt = (re) => (code.match(re) || []).length;
  const scores = { html: 0, sql: 0, cpp: 0, csharp: 0, java: 0, c: 0, ts: 0, js: 0, python: 0, php: 0, go: 0, rust: 0 };

  scores.html =
    cnt(/<!doctype\s+html/gi) * 12 +
    cnt(/<\/?(?:html|head|body|div|span|section|main|header|footer|nav|form|input|button|meta|link|script|style|iframe|img|a|p|ul|ol|li|table|tr|td|th|h[1-6]|label|select|textarea|article|canvas|video|audio)\b/gi) * 2 +
    cnt(/<\/[a-z][a-z0-9-]*>/gi) * 2 +
    cnt(/<script\b/gi) * 3 +
    cnt(/<meta\b/gi) * 3 +
    cnt(/\bclass=["'][^"']+["']/gi) * 2;

  scores.sql =
    cnt(/\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|CREATE\s+(?:TABLE|DATABASE|INDEX|VIEW)|ALTER\s+TABLE|DROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX)|JOIN|WHERE|GROUP\s+BY|ORDER\s+BY|HAVING|VALUES)\b/gi) * 2 +
    cnt(/\bFROM\b/gi) +
    cnt(/;\s*$/gm);
  if (/\b(?:const|let|var|function|=>|def |class |#include|<\?php|func |fn |public\s+|private\s+|import\s+java|using\s+System)\b/.test(code)) {
    scores.sql *= 0.2;
  }

  scores.cpp =
    cnt(/^\s*#\s*include\s*<(?:iostream|vector|string|algorithm|map|set|unordered_map|unordered_set|memory|fstream|sstream|utility|iomanip|queue|stack|deque|array|thread|mutex|chrono|cmath|cstdio|cstring|cstdlib|optional|variant|tuple)>/gm) * 8 +
    cnt(/\busing\s+namespace\s+\w+\s*;/g) * 4 +
    cnt(/\bstd::\w+/g) * 2 +
    cnt(/\b(?:cout|cin|cerr)\s*<</g) * 4 +
    cnt(/\btemplate\s*</g) * 4 +
    cnt(/\b(?:public|private|protected)\s*:/g) * 2 +
    cnt(/\bnullptr\b/g) * 3 +
    cnt(/\b(?:vector|map|set|unique_ptr|shared_ptr|optional|string)\s*</g) * 2 +
    cnt(/\b(?:int|void)\s+main\s*\(/g) * 3 +
    cnt(/\bnew\s+[A-Za-z_]\w*/g) * 3 +
    cnt(/\bdelete(?:\s*\[\s*\])?\s+[A-Za-z_]\w*/g) * 2 +
    cnt(/\bstruct\s+\w+\s*\{/g) * 3 +
    cnt(/\b(?:void|int|double|float|char|bool|long)\s+\w+\s*\([^)]*\)\s*[{;]/g) * 2 +
    cnt(/\b[A-Za-z_]\w*\s*\*\s*\w+\s*\(/g) * 2 +
    cnt(/::/g);

  scores.c =
    cnt(/^\s*#\s*include\s*<(?:stdio|stdlib|string|stdint|stdbool|math|ctype|time|limits|assert|errno|conio)\.h>/gm) * 8 +
    cnt(/\b(?:printf|scanf|fprintf|sprintf|snprintf|fscanf|puts|gets)\s*\(/g) * 3 +
    cnt(/\b(?:malloc|calloc|realloc|free)\s*\(/g) * 3 +
    cnt(/\btypedef\s+struct\b/g) * 3 +
    cnt(/\bstruct\s+\w+\s*\{/g) * 2 +
    cnt(/\b(?:void|int|double|float|char|bool|long)\s+\w+\s*\([^)]*\)\s*\{/g) * 2 +
    cnt(/\bint\s+main\s*\(/g) * 2;
  if (scores.cpp >= 8 && scores.cpp > scores.c) scores.c *= 0.5;

  scores.csharp =
    cnt(/\busing\s+System(?:\.[\w.]+)?\s*;/g) * 6 +
    cnt(/\bConsole\.(?:WriteLine|Write|ReadLine|ReadKey)\b/g) * 5 +
    cnt(/\bpublic\s+static\s+void\s+Main\s*\(/g) * 6 +
    cnt(/\bstatic\s+(?:async\s+)?(?:Task|void)\s+Main\s*\(/g) * 5 +
    cnt(/\{\s*get\s*;\s*set\s*;\s*\}/g) * 5 +
    cnt(/\basync\s+Task\b/g) * 3 +
    cnt(/\b(?:List|Dictionary|IEnumerable|Task|StringBuilder|HashSet)<[^>]+>/g) * 2 +
    cnt(/\bnamespace\s+[\w.]+\s*(?:;|\{)/g) * 2 +
    cnt(/\bstring\[\]\s+args\b/g) * 3 +
    cnt(/\bvar\s+\w+\s*=\s*new\b/g) * 2 +
    cnt(/@"/g) + cnt(/\$"[^"]*"/g) * 2;

  scores.java =
    cnt(/^\s*import\s+java(?:x)?\.\w+/gm) * 7 +
    cnt(/\bSystem\.out\.print(?:ln|f)?\s*\(/g) * 5 +
    cnt(/\bpublic\s+static\s+void\s+main\s*\(\s*String\s*\[\]\s*\w+/g) * 6 +
    cnt(/@Override\b/g) * 4 +
    cnt(/\b(?:ArrayList|HashMap|HashSet|List|Map)<[^>]+>/g) * 2 +
    cnt(/\bnew\s+(?:Scanner|ArrayList|HashMap|HashSet)\b/g) * 2 +
    cnt(/\bString\[\]\s+args\b/g) * 3 +
    cnt(/\btry\s*\(/g) * 2 +
    cnt(/\b(?:public|private|protected)\s+(?:static\s+)?(?:final\s+)?(?:class|interface|enum)\b/g) * 2 +
    cnt(/\bpackage\s+[\w.]+\s*;/g) * 3;

  scores.python =
    cnt(/(?:^|\n)\s*(?:from\s+[\w.]+\s+import\s|import\s+[\w.]+\b|async\s+def\s|def\s+\w+\s*\(|class\s+\w+[^:\n]*:)/g) * 3 +
    cnt(/(?:^|\n)\s*(?:if|elif|for|while|with|try|except|else)\b[^\n]*:\s*$/gm) * 2 +
    cnt(/\b(?:elif|None|self\.|True|False)\b/g) +
    cnt(/\bprint\s*\(/g) * 2 +
    cnt(/\b(?:requests\.(?:get|post|put|patch|delete)|pickle\.\w+|yaml\.\w+|hashlib\.\w+|subprocess\.\w+|os\.system)\b/g) * 2 +
    cnt(/\b(?:verify\s*=\s*False|debug\s*=\s*True)\b/g) * 2 +
    cnt(/\.(?:execute|executemany)\s*\(\s*(?:f["']|["'])/g) * 2 +
    cnt(/(?:^|\n)[ \t]*(?:async\s+)?(?:def\s+\w+\s*\([^\n]*\)|class\s+\w+[^\n]*)\s*:\s*$/gm) * 3;

  scores.php =
    cnt(/<\?php\b/gi) * 12 +
    cnt(/\$[A-Za-z_]\w*/g) * 2 +
    cnt(/\bfunction\s+\w*\s*\([^)]*\$[^)]*\)/g) * 3 +
    cnt(/\becho\b/g) * 2 +
    cnt(/\b(?:mysqli_|PDO|preg_match|strlen|array_map|var_dump)\b/g) * 2 +
    cnt(/->\w+/g) * 2 +
    cnt(/=>/g) * 2 +
    cnt(/\b(?:include|require)(?:_once)?\b/g) * 2 +
    cnt(/\$_(?:GET|POST|REQUEST|COOKIE|SESSION|SERVER)\b/g) * 3 +
    cnt(/\$this->/g) * 3;

  scores.go =
    cnt(/^\s*package\s+\w+/gm) * 8 +
    cnt(/\bfunc\s+(?:\([^)]*\)\s*)?\w+\s*\(/g) * 4 +
    cnt(/:=/g) * 3 +
    cnt(/\bfmt\.\w+/g) * 3 +
    cnt(/\b(?:defer|chan)\b/g) * 2 +
    cnt(/\bgo\s+func\b/g) * 3 +
    cnt(/\berr\s*!=\s*nil\b/g) * 3 +
    cnt(/\bfunc\s+main\s*\(\)/g) * 3 +
    cnt(/\bfor\s+[^;\n]*:=\s*range\b/g) * 5 +
    cnt(/\bmake\s*\(\s*(?:map|chan|\[\])/g) * 2;

  scores.rust =
    cnt(/\bfn\s+\w+\s*\(/g) * 5 +
    cnt(/\blet\s+mut\b/g) * 4 +
    cnt(/\buse\s+std::/g) * 5 +
    cnt(/\bimpl\b[^;\n]*\{/g) * 3 +
    cnt(/\b(?:println!|format!|vec!|panic!|assert_eq!)\b/g) * 4 +
    cnt(/&mut\b/g) * 3 +
    cnt(/\b(?:Option|Result|Vec|Box)<[^>]*>/g) * 3 +
    cnt(/->\s*(?:Result|Option|[A-Z]\w*)/g) * 2 +
    cnt(/\.unwrap\s*\(\s*\)/g) * 2 +
    cnt(/\bmatch\s+[^{]+\{/g) * 2;

  scores.js =
    cnt(/\b(?:const|let|var|function|return|=>|class|async|await)\b/g) +
    cnt(/=>/g) * 2 +
    cnt(/\b(?:document|window|console|JSON|Math|Array|Object|Promise|localStorage)\./g) * 2 +
    cnt(/\b(?:require|module\.exports|export\s+default|import\s+.+\s+from)\b/g) * 2 +
    cnt(/;\s*$/gm) * 0.25 +
    cnt(/\b(?:eval|fetch|setTimeout|setInterval|innerHTML|postMessage)\b/g) * 2 +
    cnt(/\b(?:true|false|null|undefined)\b/g) * 0.5;

  scores.ts =
    cnt(/\b(?:interface|type)\s+\w+(?:<[^>]+>)?\s*(?:=|extends|\{)/g) * 4 +
    cnt(/\b(?:enum|implements|readonly|declare|abstract|keyof|infer|namespace)\b/g) * 2 +
    cnt(/:\s*(?:string|number|boolean|void|any|unknown|never|object|bigint|symbol|Date|Promise<[^>]+>|Array<[^>]+>|Record<[^>]+>)\b/g) * 3 +
    cnt(/\b(?:public|private|protected)\s+\w+\s*:\s*(?:string|number|boolean)/g) * 3 +
    cnt(/\bas\s+(?:const|string|number|boolean|unknown|any|[A-Z]\w*)/g) * 3 +
    cnt(/\b(?:import|export)\s+type\b/g) * 4 +
    cnt(/<[A-Z]\w*(?:\s+extends\s+\w+)?>\s*\(/g) * 2;

  if (/\b(?:className=|useState\s*\(|useEffect\s*\(|React\.|=>\s*\(?\s*<)/.test(code)) {
    scores.js += 4;
    scores.ts += 4;
  }
  if (scores.ts >= 2) scores.ts += 2;

  const order = ["ts", "cpp", "csharp", "java", "c", "php", "go", "rust", "sql", "html", "python", "js"];
  let best = "js";
  let bestScore = 0;
  let second = 0;
  order.forEach((lang) => {
    const s = scores[lang];
    if (s > bestScore) {
      second = bestScore;
      bestScore = s;
      best = lang;
    } else if (s > second) {
      second = s;
    }
  });

  if (bestScore <= 0) return { lang: "js", confidence: 0, scores: scores };
  let confidence = second > 0 ? Math.round((bestScore / (bestScore + second)) * 100) : 99;
  confidence = Math.max(35, Math.min(99, confidence));
  return { lang: best, confidence: confidence, scores: scores };
}

/* ---------- Загрузка парсера, грамматик и JSON-правил ---------- */
let parserInitPromise = null;
let parserInstance = null;
const rulesCache = new Map();
const grammarCache = new Map();

async function initParser() {
  if (!parserInitPromise) {
    parserInitPromise = Parser.init({
      locateFile: (name) => assetUrl("vendor/" + name),
    }).then(() => {
      parserInstance = new Parser();
      return parserInstance;
    }).catch((err) => {
      parserInitPromise = null;
      throw new Error("Не удалось запустить AST-парсер tree-sitter: " + (err && err.message ? err.message : err));
    });
  }
  return parserInitPromise;
}

function loadRules(lang) {
  if (!rulesCache.has(lang)) {
    const url = assetUrl("rules/" + lang + ".json");
    rulesCache.set(lang, fetch(url).then((response) => {
      if (!response.ok) throw new Error("HTTP " + response.status);
      return response.json();
    }).catch((err) => {
      rulesCache.delete(lang);
      throw new Error("Не удалось загрузить базу правил («" + url + "»): " + (err && err.message ? err.message : err) + ". Если ты открыл сайт как локальный файл, запусти его через локальный сервер или открой онлайн-версию.");
    }));
  }
  return rulesCache.get(lang);
}

function loadGrammar(lang, grammarPath) {
  if (!grammarCache.has(lang)) {
    grammarCache.set(lang, Language.load(assetUrl(grammarPath)).catch((err) => {
      grammarCache.delete(lang);
      throw new Error("Не удалось загрузить WASM-грамматику для " + (LANG_LABELS[lang] || lang) + ": " + (err && err.message ? err.message : err));
    }));
  }
  return grammarCache.get(lang);
}

/* ---------- Работа с AST ---------- */
function collectCommentRanges(node, ranges) {
  if (!node) return;
  const type = String(node.type || "").toLowerCase();
  if (type.includes("comment")) {
    ranges.push([node.startIndex, node.endIndex]);
    return;
  }
  if (node.children) {
    for (const child of node.children) collectCommentRanges(child, ranges);
  }
}

function maskComments(tree, code) {
  if (!tree || !tree.rootNode) return code;
  const ranges = [];
  collectCommentRanges(tree.rootNode, ranges);
  if (!ranges.length) return code;
  const chars = code.split("");
  for (const [start, end] of ranges) {
    const limit = Math.min(end, chars.length);
    for (let i = Math.max(0, start); i < limit; i++) {
      if (chars[i] !== "\n" && chars[i] !== "\r") chars[i] = " ";
    }
  }
  return chars.join("");
}

function collectSyntaxErrorNodes(tree) {
  const errors = [];
  if (!tree || !tree.rootNode || !tree.rootNode.hasError) return errors;
  function visit(node) {
    if (!node) return;
    if (node.type === "ERROR" || node.isMissing === true) {
      errors.push(node);
      return;
    }
    if (!node.hasError) return;
    for (const child of node.children) visit(child);
  }
  visit(tree.rootNode);
  return errors;
}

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

const MAX_CODE_LINES = 100;

/* ---------- Строки и индексы ---------- */
function countCodeLines(code) {
  if (!code) return 0;
  const withoutTrailingBreaks = code.replace(/(?:\r?\n)+$/, "");
  return withoutTrailingBreaks ? withoutTrailingBreaks.split(/\r?\n/).length : 0;
}

function buildLineStarts(code) {
  const starts = [0];
  for (let i = 0; i < code.length; i++) {
    if (code.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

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

/* ---------- Основной анализ ---------- */
const SYNTAX_FALLBACK_RULE = {
  id: "syntax-error",
  category: "syntax",
  severity: "critical",
  title: "Ой, кажись, тут синтаксическая ошибка",
  message: "Привет! Настоящий парсер споткнулся на этом месте: код написан с нарушением синтаксиса, компилятор или интерпретатор его не примет. Проверь скобки, кавычки, запятые и ключевые слова рядом.",
  advice: "Исправь участок возле этой строки и запусти проверку снова. Если не очевидно — посмотри строку выше: забытая ; или закрывающая скобка часто ломает следующую.",
};

async function analyzeAsync(code, langChoice) {
  const detection = langChoice === "auto" ? detectLanguage(code) : null;
  const lang = detection ? detection.lang : langChoice;
  const confidence = detection ? detection.confidence : null;
  if (!LANG_LABELS[lang]) throw new Error("Неизвестный язык: " + lang);

  const rulesData = await loadRules(lang);
  const parser = await initParser();
  let tree = null;
  let grammarError = null;
  try {
    const grammarPath = rulesData.grammar || ("vendor/grammars/" + lang + ".wasm");
    const language = await loadGrammar(lang, grammarPath);
    parser.setLanguage(language);
    tree = parser.parse(code);
  } catch (err) {
    grammarError = err;
  }

  const masked = tree ? maskComments(tree, code) : code;
  const rules = Array.isArray(rulesData.rules) ? rulesData.rules : [];
  const starts = buildLineStarts(code);
  const lines = starts.length;
  const findings = [];
  const seen = new Set();

  function pushFinding(rule, index) {
    const line = lineNumberAt(starts, index);
    const key = rule.id + ":" + line;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ rule: rule, line: line, excerpt: lineTextAt(code, starts, line) });
  }

  const syntaxRule = rules.find((r) => r.id === "syntax-error") || SYNTAX_FALLBACK_RULE;

  if (grammarError) {
    findings.push({
      rule: {
        id: "parser-unavailable",
        category: "bug",
        severity: "warning",
        title: "AST-парсер не запустился — проверил только текстовыми правилами",
        message: "Привет! Не получилось загрузить WASM-парсер языка, поэтому синтаксические ошибки и AST-проверки сейчас недоступны. Текстовые правила при этом отработали.",
        advice: "Обнови страницу. Если сайт открыт как локальный файл — запусти его через локальный сервер (python -m http.server) или открой онлайн-версию.",
      },
      line: 1,
      excerpt: "",
    });
  }

  if (tree && tree.rootNode && tree.rootNode.hasError) {
    const errorNodes = collectSyntaxErrorNodes(tree);
    let added = 0;
    for (const node of errorNodes) {
      if (added >= 8) break;
      const line = (node.startPosition ? node.startPosition.row : 0) + 1;
      const key = "syntax-error:" + line;
      if (seen.has(key)) continue;
      seen.add(key);
      added++;
      findings.push({
        rule: syntaxRule,
        line: line,
        excerpt: lineTextAt(code, starts, line),
      });
    }
  }

  const scriptRanges = lang === "html" ? getScriptRanges(masked) : null;

  function executeRule(rule, text, offset) {
    if (rule.detector) {
      if (rule.detector === "syntax-error") return;
      const fn = DETECTORS[rule.detector];
      if (typeof fn !== "function") return;
      const indices = fn(text) || [];
      indices.forEach((index) => pushFinding(rule, offset + index));
      return;
    }
    if (!rule.pattern) return;
    let regex = rule.__compiled;
    if (!regex || rule.__flags !== (rule.flags || "g")) {
      regex = new RegExp(rule.pattern, rule.flags || "g");
      rule.__compiled = regex;
      rule.__flags = rule.flags || "g";
    }
    if (!regex.global) {
      const m = regex.exec(text);
      if (m) pushFinding(rule, offset + m.index);
      return;
    }
    regex.lastIndex = 0;
    let m;
    while ((m = regex.exec(text)) !== null) {
      pushFinding(rule, offset + m.index);
      if (m[0].length === 0) regex.lastIndex++;
    }
  }

  for (const rule of rules) {
    if (rule.id === "syntax-error") continue;
    if (rule.scope === "scripts") {
      if (!scriptRanges) continue;
      for (const range of scriptRanges) executeRule(rule, range.code, range.start);
    } else {
      executeRule(rule, rule.allowInComments ? code : masked, 0);
    }
  }

  if (tree && typeof tree.delete === "function") tree.delete();

  findings.sort((a, b) => {
    const bySeverity = SEVERITY[a.rule.severity].order - SEVERITY[b.rule.severity].order;
    return bySeverity !== 0 ? bySeverity : a.line - b.line;
  });

  return {
    lang: lang,
    confidence: confidence,
    lines: lines,
    rulesChecked: rules.length,
    findings: findings,
    parserUsed: !grammarError,
  };
}

/* ---------- Отрисовка результатов (только безопасные DOM-API) ---------- */
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = text;
  return node;
}

function langStat(data) {
  const label = LANG_LABELS[data.lang] || data.lang;
  if (data.confidence === null || data.confidence === undefined) return "Язык: " + label + " · выбран вручную · AST tree-sitter";
  return "Язык: " + label + " · уверенность " + data.confidence + "% · AST tree-sitter";
}

function renderSummary(state, data, errorText) {
  summaryEl.replaceChildren();
  summaryEl.className = "audit-summary audit-summary--" + (state === "loading" || state === "error" || state === "limit" ? "warning" : state);

  const badge = el("span", "audit-summary-badge");
  const title = el("h2");
  const text = el("p");

  if (state === "limit") {
    badge.textContent = "Слишком большой фрагмент";
    title.textContent = "Ой, кажись, тут больше " + MAX_CODE_LINES + " строк";
    text.textContent = "«Код-аудит» проверяет фрагменты до " + MAX_CODE_LINES + " строк — так анализ остаётся быстрым и не грузит браузер. Разбей код на части до " + MAX_CODE_LINES + " строк и проверь по очереди.";
    summaryEl.append(badge, title, text);
    return;
  }

  if (state === "loading") {
    badge.textContent = "Проверяю…";
    title.textContent = "Загружаю AST-парсер и базу правил";
    text.textContent = "Секунду: сейчас разберу код настоящим парсером и прогоню по базе правил для выбранного языка.";
    summaryEl.append(badge, title, text);
    return;
  }

  if (state === "error") {
    badge.textContent = "Ошибка проверки";
    title.textContent = "Не получилось запустить анализ";
    text.textContent = errorText || "Что-то пошло не так. Попробуй обновить страницу и проверить код ещё раз.";
    summaryEl.append(badge, title, text);
    return;
  }

  if (state === "empty") {
    badge.textContent = "Готов к работе";
    title.textContent = "Привет! Давай проверим код на ошибки и уязвимости";
    text.textContent = "Вставь фрагмент кода в поле слева и нажми «Проверить код». Или нажми «Пример с ошибками» — покажу, как это работает. Язык определю сам, а если ошибусь — выбери вручную в списке.";
    summaryEl.append(badge, title, text);
    return;
  }

  const counts = { critical: 0, warning: 0, info: 0 };
  const catCounts = { security: 0, bug: 0, syntax: 0, quality: 0 };
  data.findings.forEach((f) => {
    counts[f.rule.severity]++;
    if (catCounts[f.rule.category] !== undefined) catCounts[f.rule.category]++;
  });
  const total = data.findings.length;

  if (total === 0) {
    summaryEl.className = "audit-summary audit-summary--ok";
    badge.textContent = "Уязвимостей и ошибок не нашёл";
    title.textContent = "Привет! По типовым правилам тут чисто";
    text.textContent = "Проверка не нашла типичных ошибок, уязвимостей и синтаксических проблем в этом фрагменте. Но это не гарантия полной безопасности: логику приложения и настройки сервера всё равно стоит проверить отдельно.";
    const stats = el("div", "audit-summary-stats");
    stats.append(
      el("span", "audit-stat", "Строк: " + data.lines),
      el("span", "audit-stat", "Правил: " + data.rulesChecked),
      el("span", "audit-stat", langStat(data))
    );
    summaryEl.append(badge, title, text, stats);
    return;
  }

  const hasCritical = counts.critical > 0;
  summaryEl.className = "audit-summary audit-summary--" + (hasCritical ? "critical" : "warning");
  badge.textContent = "Нашёл проблем: " + total;
  title.textContent = hasCritical ? "Ой, тут есть критичные проблемы" : "Есть над чем поработать";
  text.textContent = hasCritical
    ? "Сначала давай разберёмся с критичными находками: они чаще всего ведут к утечке данных, выполнению чужого кода, падению программы или ошибке компиляции."
    : "Критичных находок нет, но на эти пункты лучше взглянуть до публикации проекта.";

  const stats = el("div", "audit-summary-stats");
  stats.append(
    el("span", "audit-stat audit-stat--critical", "Критично: " + counts.critical),
    el("span", "audit-stat audit-stat--warning", "Важно: " + counts.warning),
    el("span", "audit-stat audit-stat--info", "Замечаний: " + counts.info),
    el("span", "audit-stat", "Строк: " + data.lines),
    el("span", "audit-stat", langStat(data))
  );
  Object.keys(CATEGORY_LABELS).forEach((cat) => {
    if (catCounts[cat]) stats.append(el("span", "audit-stat audit-stat--" + cat, CATEGORY_LABELS[cat] + ": " + catCounts[cat]));
  });

  const copyBtn = el("button", "btn btn-ghost btn-sm audit-copy", "Скопировать отчёт");
  copyBtn.type = "button";
  copyBtn.addEventListener("click", () => copyReport(data, copyBtn));

  summaryEl.append(badge, title, text, stats, copyBtn);
}

function renderFindings(findings) {
  findingsEl.replaceChildren();
  findings.forEach((item) => {
    const rule = item.rule;
    const card = el("article", "finding finding--" + rule.severity);
    card.dataset.ruleId = rule.id;
    card.dataset.category = rule.category || "bug";

    const head = el("div", "finding-head");
    const left = el("div", "finding-tags");
    left.append(el("span", "finding-sev finding-sev--" + rule.severity, SEVERITY[rule.severity].label));
    if (rule.category && CATEGORY_LABELS[rule.category]) {
      left.append(el("span", "finding-cat finding-cat--" + rule.category, CATEGORY_LABELS[rule.category]));
    }
    head.append(left, el("span", "finding-line", "строка " + item.line));
    card.append(head, el("h3", null, rule.title));

    if (item.excerpt) card.append(el("code", "finding-excerpt", item.excerpt));
    card.append(el("p", null, rule.message));

    const advice = el("p", "finding-advice");
    advice.append(el("strong", null, "Как исправить: "), document.createTextNode(rule.advice));
    card.append(advice);

    if (Array.isArray(rule.cwe) && rule.cwe.length) {
      const refs = el("div", "finding-refs");
      rule.cwe.forEach((cwe) => {
        const numMatch = String(cwe).match(/(\d+)/);
        if (!numMatch) return;
        const a = el("a", "finding-ref", cwe);
        a.href = "https://cwe.mitre.org/data/definitions/" + numMatch[1] + ".html";
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.title = "Описание " + cwe + " на сайте MITRE";
        refs.append(a);
      });
      if (refs.childNodes.length) card.append(refs);
    }

    findingsEl.append(card);
  });
}

function reportText(data) {
  const lines = ["Код-аудит (язык: " + (LANG_LABELS[data.lang] || data.lang) + "): найдено проблем — " + data.findings.length, ""];
  data.findings.forEach((item, i) => {
    const r = item.rule;
    lines.push(
      (i + 1) + ". [" + SEVERITY[r.severity].label + (r.category ? " / " + (CATEGORY_LABELS[r.category] || r.category) : "") + "] строка " + item.line + ": " + r.title,
      item.excerpt ? "   " + item.excerpt : "",
      "   Почему: " + r.message,
      "   Как исправить: " + r.advice,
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
  btn.textContent = ok ? "Отчёт скопирован" : "Не удалось скопировать";
  setTimeout(() => { btn.textContent = "Скопировать отчёт"; }, 2200);
}

/* ---------- Запуск проверки ---------- */
let requestCounter = 0;

function updateMeta() {
  const value = codeEl.value;
  const lines = countCodeLines(value);
  metaEl.textContent = "Строк: " + lines + " · Символов: " + value.length +
    (lines > MAX_CODE_LINES ? " · лимит " + MAX_CODE_LINES + " строк превышен" : "");
}

async function runAudit() {
  const code = codeEl.value;
  const langChoice = langEl ? langEl.value : "auto";
  updateMeta();
  if (!code.trim()) {
    requestCounter++;
    renderSummary("empty");
    findingsEl.replaceChildren();
    return;
  }
  if (countCodeLines(code) > MAX_CODE_LINES) {
    requestCounter++;
    renderSummary("limit");
    findingsEl.replaceChildren();
    return;
  }
  const requestId = ++requestCounter;
  renderSummary("loading");
  findingsEl.replaceChildren();
  try {
    const data = await analyzeAsync(code, langChoice);
    if (requestId !== requestCounter) return;
    const state = data.findings.length === 0
      ? "ok"
      : (data.findings.some((f) => f.rule.severity === "critical") ? "critical" : "warning");
    renderSummary(state, data);
    renderFindings(data.findings);
  } catch (err) {
    if (requestId !== requestCounter) return;
    renderSummary("error", null, err && err.message ? err.message : String(err));
  }
}

if (runBtn) runBtn.addEventListener("click", () => { runAudit(); });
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
    requestCounter++;
    codeEl.value = "";
    updateMeta();
    renderSummary("empty");
    findingsEl.replaceChildren();
    codeEl.focus();
  });
}

if (sampleBtn) {
  sampleBtn.addEventListener("click", () => {
    const selected = langEl ? langEl.value : "js";
    const sampleLang = selected === "auto" ? "js" : selected;
    codeEl.value = SAMPLES[sampleLang] || SAMPLES.js;
    runAudit();
  });
}

// Стартовое состояние: автоопределение + JS-пример
if (langEl) langEl.value = "auto";
codeEl.value = SAMPLES.js;
updateMeta();
runAudit();
