"use strict";

const BACKEND = {
  previewWrap: pattern => `^(?:${pattern})$`,
  previewFlags: "u",
  maxPatternLength: 128,
  maxAnalyzeLength: 2000,
  timeoutMs: 1200,
  maxRenderedTokens: 300
};

const JS_SYNTAX = "^$\\.*+?()[]{}|/";
const hex4 = n => "\\u" + n.toString(16).padStart(4, "0");
const isControl = n => n < 32 || n === 127;
const jsLiteral = ch => {
  const n = ch.codePointAt(0);
  if (isControl(n)) return hex4(n);
  return JS_SYNTAX.includes(ch) ? "\\" + ch : ch;
};
const jsClassLiteral = ch => {
  const n = ch.codePointAt(0);
  if (isControl(n)) return hex4(n);
  return "\\]^-[".includes(ch) ? "\\" + ch : ch;
};
const showChar = ch => isControl(ch.codePointAt(0)) ? JSON.stringify(ch) : ch;

// --- Regex Builder ---------------------------------------------------------
// Oracle has no \n, \t or \uXXXX escapes: control characters stay literal.
function buildRegex(text, type = "contains") {
  if (!text.length) return { regex: "", count: 0, warnings: [] };
  let count = 0;
  const literal = text.replace(/[.*+?^${}()|[\]\\]/g, ch => { count++; return "\\" + ch; });
  const prefix = type === "contains" || type === "ends" ? ".*" : "";
  const suffix = type === "contains" || type === "starts" ? ".*" : "";
  const regex = prefix + literal + suffix;
  const warnings = [];
  if (/[\x00-\x1f\x7f]/.test(text)) {
    warnings.push("The text contains control characters (line feed, tab, ...). Oracle REGEXP has no \\n or \\t escapes, so they are kept as literal characters; make sure the place where the pattern is stored keeps them.");
  }
  if (text.includes("\n") && type !== "exact") {
    warnings.push("In Oracle '.*' does not match a line feed: the rest of the provider message around this text must not contain line breaks.");
  }
  const length = [...regex].length;
  if (length > BACKEND.maxPatternLength) {
    warnings.push(`The pattern is ${length} characters long; Maximum pattern length is ${BACKEND.maxPatternLength}.`);
  }
  return { regex, count, warnings };
}

// --- Oracle regex analyzer -------------------------------------------------
const ORACLE_ESCAPES = {
  d: ["Digit 0-9", "[0-9]", true],
  D: ["Any character except a digit", "[^0-9]", true],
  w: ["Word character: letter, digit or _", "[A-Za-z0-9_]", true, "\\w"],
  W: ["Any character except a word character", "[^A-Za-z0-9_]", true, "\\W"],
  s: ["Whitespace: space, tab, LF, VT, FF, CR", "[ \\t\\n\\v\\f\\r]", true],
  S: ["Any character except whitespace", "[^ \\t\\n\\v\\f\\r]", true],
  A: ["Start of string", "^", false],
  Z: ["End of string, or before a final line feed", "(?=\\n?$)", false],
  z: ["Absolute end of string", "$", false]
};
const NOT_IN_ORACLE = {
  b: "word boundary", B: "non-word boundary", n: "line feed", r: "carriage return",
  t: "tab", f: "form feed", v: "vertical tab", e: "escape character", a: "bell character",
  u: "Unicode escape", x: "hexadecimal escape", c: "control-character escape",
  p: "Unicode property", P: "Unicode property", k: "named backreference",
  Q: "quoted literal \\Q...\\E", E: "end of \\Q...\\E", h: "horizontal whitespace",
  H: "non-horizontal whitespace", V: "non-vertical whitespace", R: "line-break sequence",
  X: "grapheme cluster", N: "named character", G: "end of previous match", K: "match reset"
};
const POSIX_CLASSES = {
  alpha: ["A-Za-z", true], digit: ["0-9", false], alnum: ["A-Za-z0-9", true],
  upper: ["A-Z", true], lower: ["a-z", true], space: [" \\t\\n\\v\\f\\r", false],
  blank: [" \\t", false], xdigit: ["0-9A-Fa-f", false], cntrl: ["\\u0000-\\u001f\\u007f", false],
  print: ["\\u0020-\\u007e", true], graph: ["\\u0021-\\u007e", true], punct: ["!-\\/:-@\\[-`{-~", true]
};
const QUANTIFIER = /^(?:[*+?]|\{(\d+)(?:(,)(\d*))?\})(\?)?/;
const SPECIAL = "\\[](){}|^$.*+?";

function indexOfSeq(chars, seq, from) {
  for (let k = from; k + seq.length <= chars.length; k++) {
    if (seq.every((c, n) => chars[k + n] === c)) return k;
  }
  return -1;
}

function describeQuantifier(m) {
  const [, min, comma, max, lazy] = m;
  let meaning = { "*": "Zero or more", "+": "One or more", "?": "Zero or one" }[m[0][0]];
  if (min !== undefined) meaning = !comma ? `Exactly ${min}` : max === "" ? `At least ${min}` : `${min} to ${max}`;
  return `${meaning} repetitions of the preceding element${lazy ? " (lazy)" : " (greedy)"}`;
}

function parseBracket(chars, start, report) {
  let j = start + 1, body = "", first = true;
  const negated = chars[j] === "^";
  if (negated) j++;
  while (j < chars.length) {
    const c = chars[j];
    if (c === "]" && !first) {
      return { end: j + 1, js: `[${negated ? "^" : ""}${body}]`, negated, closed: true };
    }
    first = false;
    if (c === "[" && [":", "=", "."].includes(chars[j + 1])) {
      const kind = chars[j + 1];
      const close = indexOfSeq(chars, [kind, "]"], j + 2);
      if (close >= 0) {
        const name = chars.slice(j + 2, close).join("");
        if (kind === ":") {
          const posix = POSIX_CLASSES[name];
          if (posix) {
            body += posix[0];
            if (posix[1]) report.warnings.add(`[:${name}:] is previewed as ASCII only; Oracle may also classify non-ASCII characters depending on NLS settings.`);
          } else {
            report.errors.add(`Unknown POSIX class [:${name}:].`);
          }
        } else {
          report.unverified.add(`[${kind}${name}${kind}] depends on Oracle NLS collation settings.`);
        }
        j = close + 2; continue;
      }
    }
    if (c === "\\") {
      report.unverified.add("Backslash inside [...]: in Oracle (POSIX) it may be a literal backslash rather than an escape, e.g. [\\d] may mean '\\' or 'd'.");
      body += "\\\\"; j++; continue;
    }
    const to = chars[j + 2];
    if (chars[j + 1] === "-" && to !== undefined && to !== "]") {
      if (to === "\\" || (to === "[" && [":", "=", "."].includes(chars[j + 3]))) {
        report.unverified.add(`Range starting at "${showChar(c)}" ends with a class or escape.`);
        body += jsClassLiteral(c) + "\\-"; j += 2; continue;
      }
      if (c.codePointAt(0) > to.codePointAt(0)) report.errors.add(`Invalid range ${c}-${to}: start is greater than end.`);
      if (!/\d/.test(c) || !/\d/.test(to)) report.warnings.add("Letter ranges such as a-z follow NLS_SORT in Oracle; the preview assumes binary (code point) order.");
      body += jsClassLiteral(c) + "-" + jsClassLiteral(to); j += 3; continue;
    }
    body += jsClassLiteral(c); j++;
  }
  report.errors.add("Unclosed bracket expression '['.");
  return { end: chars.length, js: "", negated, closed: false };
}

function analyzeRegex(source) {
  const tokens = [];
  const report = { errors: new Set(), unverified: new Set(), warnings: new Set() };
  const { errors, unverified, warnings } = report;
  const out = [];
  const chars = [...source];
  const push = (raw, kind, meaning, js) => { tokens.push({ raw, kind, meaning }); out.push(js); };
  let i = 0, depth = 0, atom = false;

  if (chars.length > BACKEND.maxPatternLength) {
    errors.add(`The pattern is ${chars.length} characters long; Maximum pattern length is ${BACKEND.maxPatternLength}.`);
  }

  while (i < chars.length) {
    const ch = chars[i];
    const rest = chars.slice(i, i + 24).join("");

    if (ch === "\\") {
      const next = chars[i + 1];
      if (next === undefined) {
        push("\\", "escaped", "Incomplete escape", "");
        errors.add("The pattern ends with a single backslash.");
        i++; atom = false; continue;
      }
      const raw = "\\" + next;
      if (Object.hasOwn(ORACLE_ESCAPES, next)) {
        const [meaning, js, isAtom, asciiNote] = ORACLE_ESCAPES[next];
        push(raw, isAtom ? "escaped" : "anchor", meaning, js);
        if (asciiNote) warnings.add(`${asciiNote} is previewed as ASCII only; Oracle may also treat non-ASCII letters as word characters.`);
        atom = isAtom;
      } else if (/[1-9]/.test(next)) {
        push(raw, "escaped", "Backreference", "");
        errors.add(`${raw}: the backend wraps the pattern as ^(...)$, so group 1 is the whole pattern and your groups start at \\2. Backreferences will not work as written.`);
        atom = true;
      } else if (/[A-Za-z0]/.test(next)) {
        const name = NOT_IN_ORACLE[next];
        push(raw, "escaped", name ? `Not supported by Oracle (${name} in other engines)` : "Unknown escape", "");
        errors.add(name ? `Oracle REGEXP does not support ${raw} (${name}).` : `Unknown escape ${raw}.`);
        atom = true;
      } else {
        push(raw, "escaped", `Literal character ${JSON.stringify(next)}`, jsLiteral(next));
        atom = true;
      }
      i += 2; continue;
    }

    if (ch === "[") {
      const bracket = parseBracket(chars, i, report);
      const raw = chars.slice(i, bracket.end).join("");
      push(raw, "structure", !bracket.closed ? "Unclosed bracket expression" : bracket.negated ? "One character NOT in this set" : "One character from this set (not the whole text)", bracket.js);
      if (/^\[\d{2,}\]$/.test(raw)) warnings.add(`${raw} matches a single digit from the set, not the complete number. Use alternation such as (10|20) for whole codes.`);
      i = bracket.end; atom = true; continue;
    }

    if (ch === "(") {
      if (chars[i + 1] === "?") {
        const raw = rest.match(/^\(\?(?:<[=!]|[:=!>]|<[A-Za-z][^>]*>|[A-Za-z-]*[):])?/)[0];
        push(raw, "structure", "Group modifier from Perl/Java/JavaScript - not supported by Oracle", "");
        errors.add(`Oracle REGEXP does not support "${raw}" (non-capturing groups, lookaround, named groups and inline flags). Use a plain group (...).`);
        if (!raw.endsWith(")")) depth++;
        i += [...raw].length; atom = raw.endsWith(")"); continue;
      }
      push("(", "structure", "Group", "("); depth++; i++; atom = false; continue;
    }
    if (ch === ")") {
      if (depth === 0) errors.add("Unmatched ')'.");
      else depth--;
      push(")", "structure", "End of group", ")"); i++; atom = true; continue;
    }
    if (ch === "|") {
      push("|", "structure", "OR: either the left or the right alternative", "|"); i++; atom = false; continue;
    }
    if (ch === "^" || ch === "$") {
      push(ch, "anchor", ch === "^" ? "Start of string" : "End of string", ch);
      warnings.add("Explicit ^ or $ is not needed: the backend already wraps the pattern as ^(...)$.");
      i++; atom = false; continue;
    }
    if (ch === ".") {
      const q = chars.slice(i + 1, i + 24).join("").match(QUANTIFIER);
      if (q && "*+?".includes(q[0][0])) {
        const amount = { "*": "Zero or more", "+": "One or more", "?": "Zero or one" }[q[0][0]];
        push("." + q[0], "wildcard", `${amount} characters of any kind except line feed${q[4] ? " (lazy)" : " (greedy)"}`, "[^\\n]" + q[0]);
        i += 1 + q[0].length; atom = false; continue;
      }
      push(".", "wildcard", "Any one character except line feed", "[^\\n]");
      warnings.add(`Unescaped dot at position ${i + 1}. Use \\. if a literal dot was intended.`);
      i++; atom = true; continue;
    }

    const q = rest.match(QUANTIFIER);
    if (q) {
      const [, min, comma, max] = q;
      if (!atom) unverified.add(`Quantifier "${q[0]}" has nothing to repeat or follows another quantifier (e.g. a*+).`);
      if (max && Number(min) > Number(max)) errors.add(`Invalid quantifier ${q[0]}: minimum is greater than maximum.`);
      push(q[0], "wildcard", describeQuantifier(q), q[0]);
      i += q[0].length; atom = false; continue;
    }
    if (ch === "{") {
      push("{", "literal", "Literal '{' (not a valid quantifier)", "\\{");
      unverified.add("Unescaped '{' that is not a quantifier; Oracle may reject it. Escape it as \\{.");
      i++; atom = true; continue;
    }
    if (ch === "}" || ch === "]") {
      push(ch, "literal", `Literal '${ch}'`, "\\" + ch);
      warnings.add(`Unescaped '${ch}' is treated as a literal; escaping it as \\${ch} is clearer.`);
      i++; atom = true; continue;
    }

    const start = i++;
    while (i < chars.length && !SPECIAL.includes(chars[i])) i++;
    const run = chars.slice(start, i);
    const quantified = QUANTIFIER.test(chars.slice(i, i + 24).join(""));
    if (quantified && run.length > 1) {
      push(run.slice(0, -1).join(""), "literal", "Exact literal text", run.slice(0, -1).map(jsLiteral).join(""));
      push(run.at(-1), "literal", "Literal character the next quantifier applies to", jsLiteral(run.at(-1)));
    } else {
      push(run.map(showChar).join(""), "literal", "Exact literal text", run.map(jsLiteral).join(""));
    }
    atom = true;
  }

  if (depth > 0) errors.add("Unclosed group '('.");
  if (source === ".*" || source === ".*?") warnings.add("This pattern matches every error message of the provider.");

  const blocked = errors.size > 0 || unverified.size > 0;
  return {
    tokens,
    errors: [...errors],
    unverified: [...unverified],
    warnings: [...warnings],
    preview: blocked ? null : out.join("")
  };
}

function previewMatch(pattern, value) {
  const analysis = analyzeRegex(pattern);
  if (analysis.preview === null) return null;
  return new RegExp(BACKEND.previewWrap(analysis.preview), BACKEND.previewFlags).test(value);
}

// --- Safe browser preview --------------------------------------------------
// The worker can be terminated if matching takes too long.
function regexWorker() {
  self.onmessage = ({ data }) => {
    let re;
    try {
      re = new RegExp(data.effective, data.flags);
    } catch (error) {
      self.postMessage({ valid: false, error: error.message }); return;
    }
    self.postMessage({ valid: true, matched: data.test === null ? null : re.test(data.test) });
  };
}

function init() {
  const $ = id => document.getElementById(id);
  const original = $("originalInput");
  const output = $("regexOutput");
  const regex = $("regexInput");
  const test = $("testInput");
  const tabs = [$("builderTab"), $("analyzerTab")];
  const panels = [$("builderPanel"), $("analyzerPanel")];
  let worker = null, workerUrl = null, workerTimer = null, debounceTimer = null;
  let generation = 0;

  function setStatus(el, text, kind = "neutral") {
    el.textContent = text;
    el.className = `result ${kind}`;
    if (el.id === "diagnostic") el.hidden = !text;
  }
  function showTab(index, focus = false) {
    tabs.forEach((tab, i) => {
      tab.setAttribute("aria-selected", String(i === index));
      tab.tabIndex = i === index ? 0 : -1;
      panels[i].hidden = i !== index;
    });
    if (focus) tabs[index].focus();
  }
  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => showTab(index));
    tab.addEventListener("keydown", event => {
      if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
      event.preventDefault();
      showTab(event.key === "Home" ? 0 : event.key === "End" ? 1 : 1 - index, true);
    });
  });

  async function copyText(field, status) {
    if (!field.value) return;
    try {
      if (!navigator.clipboard?.writeText) throw new Error("Clipboard unavailable");
      await navigator.clipboard.writeText(field.value);
    } catch {
      field.focus(); field.select();
      try {
        if (!document.execCommand("copy")) throw new Error("Copy failed");
      } catch {
        setStatus(status, "Clipboard unavailable. Press Ctrl+C to copy the selected text.", "warning"); return;
      }
    }
    setStatus(status, "Copied to clipboard.", "success");
  }
  function updateBuilder() {
    const result = buildRegex(original.value, $("matchType").value);
    output.value = result.regex;
    const length = [...result.regex].length;
    $("builderInfo").textContent = `Escaped characters: ${result.count}. Length: ${length}/${BACKEND.maxPatternLength}. Backend anchors ^(...)$ are not included.`;
    $("copyBuilder").disabled = $("openAnalyzer").disabled = !result.regex;
    setStatus($("builderStatus"), result.warnings.join("\n"), result.warnings.length ? "warning" : "neutral");
  }
  original.addEventListener("input", updateBuilder);
  $("matchType").addEventListener("change", updateBuilder);
  $("copyBuilder").addEventListener("click", () => copyText(output, $("builderStatus")));
  $("openAnalyzer").addEventListener("click", () => {
    regex.value = output.value;
    test.value = original.value;
    showTab(1);
    scheduleAnalysis();
    regex.focus();
  });
  $("copyAnalyzer").addEventListener("click", async () => {
    const current = generation;
    await copyText(regex, $("testStatus"));
    if (current === generation) setTimeout(() => { if (current === generation) scheduleAnalysis(); }, 1400);
  });

  function stopWorker() {
    clearTimeout(workerTimer);
    if (worker) worker.terminate();
    if (workerUrl) URL.revokeObjectURL(workerUrl);
    worker = null; workerUrl = null;
  }
  const emptyResult = { tokens: [], errors: [], unverified: [], warnings: [] };
  function renderTokens(result) {
    const highlight = $("highlightOutput"), rows = $("tokenRows"), warningBox = $("warnings");
    highlight.replaceChildren(); rows.replaceChildren(); warningBox.replaceChildren();
    const fragment = document.createDocumentFragment(), rowFragment = document.createDocumentFragment();
    for (const token of result.tokens.slice(0, BACKEND.maxRenderedTokens)) {
      const span = document.createElement("span"); span.className = token.kind; span.textContent = token.raw; fragment.append(span);
      const row = document.createElement("tr"), code = document.createElement("td"), meaning = document.createElement("td");
      code.className = token.kind; code.textContent = token.raw; meaning.textContent = token.meaning;
      row.append(code, meaning); rowFragment.append(row);
    }
    highlight.append(fragment); rows.append(rowFragment);
    $("emptyBreakdown").hidden = result.tokens.length > 0;
    const notices = [
      ...result.errors.map(text => ({ text: `Error: ${text}`, kind: "error" })),
      ...result.unverified.map(text => ({ text: `Check in Oracle: ${text}`, kind: "warning" })),
      ...result.warnings.map(text => ({ text: `Note: ${text}`, kind: "neutral" }))
    ];
    if (result.tokens.length > BACKEND.maxRenderedTokens) notices.push({ text: `Display limited to the first ${BACKEND.maxRenderedTokens} tokens.`, kind: "neutral" });
    for (const notice of notices.slice(0, 20)) {
      const p = document.createElement("p"); p.className = notice.kind; p.textContent = notice.text; warningBox.append(p);
    }
    if (notices.length > 20) { const p = document.createElement("p"); p.className = "neutral"; p.textContent = `... ${notices.length - 20} more notices.`; warningBox.append(p); }
    warningBox.classList.toggle("has-error", result.errors.length > 0);
    warningBox.hidden = !notices.length;
  }
  function runAnalysis(current) {
    const source = regex.value;
    const hasTest = test.value.length > 0;
    $("copyAnalyzer").disabled = !source;
    if (!source) {
      renderTokens(emptyResult);
      setStatus($("diagnostic"), "");
      setStatus($("testStatus"), ""); return;
    }
    if (source.length > BACKEND.maxAnalyzeLength) {
      renderTokens(emptyResult);
      setStatus($("diagnostic"), `Expression is too long to analyze. The backend column holds at most ${BACKEND.maxPatternLength} characters.`, "error");
      setStatus($("testStatus"), hasTest ? "Not tested." : ""); return;
    }
    const result = analyzeRegex(source);
    renderTokens(result);
    if (result.errors.length) {
      setStatus($("diagnostic"), "Oracle will not apply this pattern as written. The pattern contains unsupported or invalid syntax.", "error");
      setStatus($("testStatus"), hasTest ? "Not tested: fix the errors first." : "", "error"); return;
    }
    if (result.unverified.length) {
      setStatus($("diagnostic"), "Preview unavailable for this expression.", "warning");
      setStatus($("testStatus"), hasTest ? "Not tested: check in Oracle." : "", "warning"); return;
    }
    setStatus($("diagnostic"), "");
    setStatus($("testStatus"), hasTest ? "Testing..." : "");
    try {
      workerUrl = URL.createObjectURL(new Blob([`(${regexWorker.toString()})();`], { type: "text/javascript" }));
      worker = new Worker(workerUrl);
      worker.onmessage = ({ data }) => {
        if (current !== generation) return;
        stopWorker();
        if (!data.valid) {
          setStatus($("diagnostic"), `Preview could not compile the translated pattern: ${data.error}. Check it in Oracle.`, "warning");
          setStatus($("testStatus"), hasTest ? "Not tested." : ""); return;
        }
        setStatus($("diagnostic"), "");
        setStatus($("testStatus"), data.matched === null ? "" : data.matched ? "Matched (Oracle semantics, browser preview)" : "Not matched (Oracle semantics, browser preview)", data.matched === null ? "neutral" : data.matched ? "success" : "error");
      };
      worker.onerror = () => {
        if (current !== generation) return;
        stopWorker();
        setStatus($("diagnostic"), "Browser worker unavailable. Check your Content Security Policy.", "warning");
        setStatus($("testStatus"), hasTest ? "Not tested." : "");
      };
      workerTimer = setTimeout(() => {
        if (current !== generation) return;
        stopWorker();
        setStatus($("diagnostic"), "Preview timed out. The pattern may be expensive, or worker startup was slow.", "warning");
        setStatus($("testStatus"), hasTest ? "Test stopped." : "");
      }, BACKEND.timeoutMs);
      worker.postMessage({ effective: BACKEND.previewWrap(result.preview), flags: BACKEND.previewFlags, test: hasTest ? test.value : null });
    } catch {
      stopWorker();
      setStatus($("diagnostic"), "Browser worker unavailable. The match was not checked.", "warning");
      setStatus($("testStatus"), hasTest ? "Not tested." : "");
    }
  }
  function scheduleAnalysis() {
    const current = ++generation;
    clearTimeout(debounceTimer); stopWorker();
    $("copyAnalyzer").disabled = !regex.value;
    setStatus($("diagnostic"), "");
    setStatus($("testStatus"), "");
    debounceTimer = setTimeout(() => runAnalysis(current), 160);
  }
  regex.addEventListener("input", scheduleAnalysis);
  test.addEventListener("input", scheduleAnalysis);
  window.addEventListener("pagehide", stopWorker);
  updateBuilder(); scheduleAnalysis();
}

if (typeof document !== "undefined") init();
if (typeof module !== "undefined" && module.exports) module.exports = { buildRegex, analyzeRegex, previewMatch, BACKEND };
