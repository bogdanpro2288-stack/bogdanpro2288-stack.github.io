/* ============================================================
   КОД-АУДИТ — нестандартные детекторы (структурные правила)
   Экспортирует объект DETECTORS: id -> function(code) -> [index, ...]
   Обычные правила-регексы лежат в rules/<язык>.json
   ============================================================ */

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

// Простая модель «испорченных» пользовательских данных для Python:
// переменные, которым присвоено что-то из request.*, и их производные.
function pyTaintedVars(code) {
  const vars = new Set();
  const assignRe = /^\s*([A-Za-z_]\w*)\s*=\s*([^\n]+)$/;
  const lines = code.split(/\r?\n/);
  for (let pass = 0; pass < 4; pass++) {
    let changed = false;
    for (const line of lines) {
      const m = line.match(assignRe);
      if (!m) continue;
      const name = m[1];
      const rhs = m[2];
      if (vars.has(name)) continue;
      if (/\brequest\.(?:args|form|GET|POST|json|data|files|values|cookies|headers)\b/.test(rhs)) {
        vars.add(name);
        changed = true;
        continue;
      }
      for (const v of vars) {
        if (new RegExp("\\b" + escapeRx(v) + "\\b").test(rhs)) {
          vars.add(name);
          changed = true;
          break;
        }
      }
    }
    if (!changed) break;
  }
  return vars;
}

function lineAround(code, index) {
  const start = code.lastIndexOf("\n", index - 1) + 1;
  let end = code.indexOf("\n", index);
  if (end === -1) end = code.length;
  return code.slice(start, end);
}

function taintedInLine(line, vars) {
  if (/\brequest\.(?:args|form|GET|POST|json|data|files|values|cookies|headers)\b/.test(line)) return true;
  for (const v of vars) {
    if (new RegExp("\\b" + escapeRx(v) + "\\b").test(line)) return true;
  }
  return false;
}

function findTaintedCalls(code, callRe) {
  const vars = pyTaintedVars(code);
  if (!vars.size) {
    // всё равно ищем прямой request.* в той же строке
  }
  const out = [];
  const re = new RegExp(callRe.source, callRe.flags.indexOf("g") === -1 ? callRe.flags + "g" : callRe.flags);
  let m;
  while ((m = re.exec(code))) {
    const line = lineAround(code, m.index);
    if (taintedInLine(line, vars)) out.push(m.index);
  }
  return out;
}

export const DETECTORS = {
  /* ================= HTML ================= */
  "html-inline-handler": function (code) {
    const out = [];
    const re = /\son[a-z]{3,}\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi;
    let m;
    while ((m = re.exec(code))) out.push(m.index);
    return out;
  },

  "html-blank-rel": function (code) {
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

  "html-inline-script": function (code) {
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

  "html-no-csp": function (code) {
    if (!/<html\b|<head\b/i.test(code)) return [];
    if (/Content-Security-Policy/i.test(code)) return [];
    const i = code.search(/<head\b/i);
    return [i >= 0 ? i : 0];
  },

  /* ================= C++ / C ================= */
  "cpp-integer-division": function (code) {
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

  "cpp-erase-in-loop": function (code) {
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

  "cpp-missing-semicolon": function (code) {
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

  "cpp-uninitialized-local": function (code) {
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

  "cpp-assignment-in-condition": function (code) {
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

  "cpp-memory-leak-new": function (code) {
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

  "c-memory-leak-malloc": function (code) {
    const out = [];
    const re = /\b(?:[A-Za-z_]\w*(?:\s*\*)+)\s*([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|calloc|realloc)\s*\(|(?<![=!<>+\-*/%])\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|calloc|realloc)\s*\(/g;
    let m;
    while ((m = re.exec(code))) {
      const name = m[1] || m[2];
      if (!name) continue;
      const nm = escapeRx(name);
      const after = code.slice(m.index);
      if (new RegExp("\\bfree\\s*\\(\\s*" + nm + "\\s*\\)").test(after)) continue;
      if (new RegExp("\\breturn\\s+" + nm + "\\b").test(after)) continue;
      out.push(m.index + m[0].lastIndexOf(name));
    }
    return out;
  },

  "cpp-possible-null-deref": function (code) {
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

  "cpp-rule-of-three": function (code) {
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
      out.push(m.index + m[0].indexOf(className));
    }
    return out;
  },

  "cpp-return-pointer-to-container": function (code) {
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

  /* ================= Python: поток данных из request.* ================= */
  "py-open-redirect": function (code) {
    const out = findTaintedCalls(code, /\b(?:redirect|HttpResponseRedirect|HttpResponsePermanentRedirect)\s*\(/);
    const vars = pyTaintedVars(code);
    const re = /(?:\.headers\s*\[\s*['"]Location['"]\s*\]|\[\s*['"]Location['"]\s*\])\s*=/g;
    let m;
    while ((m = re.exec(code))) {
      const line = lineAround(code, m.index);
      if (taintedInLine(line, vars)) out.push(m.index);
    }
    return out;
  },

  "py-tar-extract": function (code) {
    if (!/\btarfile\b/.test(code)) return [];
    const out = [];
    const re = /\.extract(?:all)?\s*\(/g;
    let m;
    while ((m = re.exec(code))) out.push(m.index);
    return out;
  },

  "py-ssrf": function (code) {
    return findTaintedCalls(code, /\b(?:requests\.(?:get|post|put|patch|delete|head|request)|urlopen|httpx\.(?:get|post|put|delete|request|stream))\s*\(/);
  },

  "py-path-traversal": function (code) {
    return findTaintedCalls(code, /(?:\bopen\s*\(|\bos\.(?:remove|unlink|rename|replace)\s*\(|\.save\s*\(|\bsend_file\s*\(|\bsend_from_directory\s*\(|\bshutil\.(?:copy|copyfile|move|rmtree)\s*\()/);
  },

  "py-xss-response": function (code) {
    return findTaintedCalls(code, /\b(?:make_response|HttpResponse|render_template_string)\s*\(/);
  },
};
