// Minimal, dependency-free .env parser.
// Deliberately conservative: anything it cannot understand is reported as a
// malformed line (with its line number only — the raw text is never echoed,
// because a malformed line can still contain a real secret).

const KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

/**
 * Parse .env text.
 * @returns {{entries: Array, malformed: Array, lines: Array}}
 *   entries:   {key, value, line, exported, quoted, comment}
 *   malformed: {line, reason}
 *   lines:     per-source-line records used to regenerate .env.example
 *              {kind: 'blank'|'comment'|'entry'|'malformed', raw, entry?}
 */
export function parseEnv(text) {
  const src = String(text ?? "").replace(/^\uFEFF/, "");
  const rawLines = src.split(/\r\n|\r|\n/);
  // A trailing newline produces a final empty string; drop exactly one so
  // line numbers stay honest without inventing a phantom blank line.
  if (rawLines.length > 1 && rawLines[rawLines.length - 1] === "") rawLines.pop();

  const entries = [];
  const malformed = [];
  const lines = [];

  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    const lineNo = i + 1;
    const trimmed = raw.trim();

    if (trimmed === "") {
      lines.push({ kind: "blank", raw, line: lineNo });
      continue;
    }
    if (trimmed.startsWith("#")) {
      lines.push({ kind: "comment", raw, line: lineNo });
      continue;
    }

    let rest = trimmed;
    let exported = false;
    const exportMatch = rest.match(/^export\s+(.*)$/);
    if (exportMatch) {
      exported = true;
      rest = exportMatch[1];
    }

    const eq = rest.indexOf("=");
    if (eq === -1) {
      malformed.push({ line: lineNo, reason: "no '=' found" });
      lines.push({ kind: "malformed", raw, line: lineNo });
      continue;
    }

    const key = rest.slice(0, eq).trim();
    if (!KEY_RE.test(key)) {
      malformed.push({ line: lineNo, reason: `invalid variable name` });
      lines.push({ kind: "malformed", raw, line: lineNo });
      continue;
    }

    let valuePart = rest.slice(eq + 1).trim();
    let value = "";
    let quoted = null;
    let comment = "";

    if (valuePart.startsWith('"') || valuePart.startsWith("'")) {
      const quote = valuePart[0];
      quoted = quote === '"' ? "double" : "single";
      // Support multi-line double-quoted values (common for PEM-ish blobs).
      let body = valuePart.slice(1);
      let closed = findClosingQuote(body, quote);
      while (closed === -1 && quote === '"' && i + 1 < rawLines.length) {
        i++;
        body += "\n" + rawLines[i];
        closed = findClosingQuote(body, quote);
      }
      if (closed === -1) {
        malformed.push({ line: lineNo, reason: "unterminated quoted value" });
        lines.push({ kind: "malformed", raw, line: lineNo });
        continue;
      }
      value = body.slice(0, closed);
      const tail = body.slice(closed + 1).trim();
      if (tail.startsWith("#")) comment = tail.slice(1).trim();
      else if (tail !== "") {
        malformed.push({ line: lineNo, reason: "unexpected text after quoted value" });
        lines.push({ kind: "malformed", raw, line: lineNo });
        continue;
      }
      if (quote === '"') {
        value = value
          .replace(/\\n/g, "\n")
          .replace(/\\r/g, "\r")
          .replace(/\\t/g, "\t")
          .replace(/\\"/g, '"')
          .replace(/\\\\/g, "\\");
      }
    } else {
      // Unquoted: an inline comment starts at " #".
      const hash = valuePart.search(/\s#/);
      if (hash !== -1) {
        comment = valuePart.slice(hash).replace(/^\s#\s?/, "").trim();
        valuePart = valuePart.slice(0, hash).trim();
      }
      value = valuePart;
    }

    const entry = { key, value, line: lineNo, exported, quoted, comment };
    entries.push(entry);
    lines.push({ kind: "entry", raw, line: lineNo, entry });
  }

  return { entries, malformed, lines };
}

function findClosingQuote(body, quote) {
  for (let i = 0; i < body.length; i++) {
    if (body[i] === "\\" && quote === '"') {
      i++;
      continue;
    }
    if (body[i] === quote) return i;
  }
  return -1;
}

export function isValidKey(key) {
  return KEY_RE.test(key);
}
