import { parseEnv } from "./parse.js";
import { findSecretsInText, judgeValue, redactText } from "./secrets.js";

/**
 * Does a .gitignore text cover `basename` (e.g. ".env")?
 * Simplified matcher for the patterns people actually write for env files:
 *   .env  /.env  .env*  *.env  **\/.env  .env.*   (with !negation, last wins)
 * Returns true / false.
 */
export function gitignoreCovers(gitignoreText, basename) {
  if (gitignoreText == null) return false;
  let covered = false;
  for (let line of String(gitignoreText).split(/\r\n|\r|\n/)) {
    line = line.trim();
    if (!line || line.startsWith("#")) continue;
    let negated = false;
    if (line.startsWith("!")) {
      negated = true;
      line = line.slice(1);
    }
    if (patternMatches(line, basename)) covered = !negated;
  }
  return covered;
}

function patternMatches(pattern, basename) {
  let p = pattern.replace(/^\//, "").replace(/\/$/, "");
  if (p.startsWith("**/")) p = p.slice(3);
  if (p.includes("/")) return false; // path-scoped patterns: not a plain env guard
  const re = new RegExp(
    "^" +
      p
        .replace(/[.+^${}()|[\]\\]/g, "\\$&")
        .replace(/\*/g, ".*")
        .replace(/\?/g, ".") +
      "$",
  );
  return re.test(basename);
}

/**
 * Generate a clean .env.example from .env text: comments, blank lines and
 * key order are preserved; every value is emptied; duplicate keys keep the
 * first occurrence; malformed lines are dropped (they might hold a secret);
 * comments are passed through the secret redactor.
 */
export function generateExample(envText) {
  const { lines } = parseEnv(envText);
  const seen = new Set();
  const out = [];
  for (const line of lines) {
    if (line.kind === "blank") {
      out.push("");
    } else if (line.kind === "comment") {
      out.push(redactText(line.raw.trim()));
    } else if (line.kind === "entry") {
      const { key, exported, comment } = line.entry;
      if (seen.has(key)) continue;
      seen.add(key);
      const prefix = exported ? "export " : "";
      const tail = comment ? ` # ${redactText(comment)}` : "";
      out.push(`${prefix}${key}=${tail}`);
    }
    // malformed lines are intentionally dropped
  }
  while (out.length && out[out.length - 1] === "") out.pop();
  return out.join("\n") + "\n";
}

/**
 * Full diagnosis. Pure function — the CLI supplies file contents and git
 * facts, which keeps every rule unit-testable without touching disk.
 *
 * @param {object} input
 * @param {string} input.envText
 * @param {string} [input.envName]        display name, default ".env"
 * @param {string|null} [input.exampleText]  .env.example contents, if any
 * @param {string} [input.exampleName]
 * @param {Array<{name:string,text:string}>} [input.extraFiles] files to secret-scan
 * @param {string|null} [input.gitignoreText]  null = no .gitignore found;
 *                                             undefined = skip the check
 * @param {boolean|null} [input.gitTracked]    true = env file is git-tracked;
 *                                             null/undefined = unknown / no repo
 * @returns report {ok, errors, warnings, issues, keys, missing, extra}
 *   issue: {severity:'error'|'warn', type, message, key?, line?, file?, masked?}
 *   No issue ever contains a full secret value.
 */
export function diagnose(input) {
  const envName = input.envName ?? ".env";
  const issues = [];
  const add = (severity, type, message, extra = {}) =>
    issues.push({ severity, type, message, ...extra });

  const env = parseEnv(input.envText);

  for (const m of env.malformed) {
    add("error", "malformed", `${envName}:${m.line} malformed line (${m.reason})`, {
      line: m.line,
      file: envName,
    });
  }

  const firstSeen = new Map();
  for (const entry of env.entries) {
    if (firstSeen.has(entry.key)) {
      add(
        "error",
        "duplicate",
        `${entry.key} is defined again at ${envName}:${entry.line} (first at line ${firstSeen.get(entry.key)}); the later value usually wins, silently`,
        { key: entry.key, line: entry.line, file: envName },
      );
    } else {
      firstSeen.set(entry.key, entry.line);
    }
    if (entry.value.trim() === "") {
      add("warn", "empty", `${entry.key} is empty (${envName}:${entry.line})`, {
        key: entry.key,
        line: entry.line,
        file: envName,
      });
    }
    const secret = judgeValue(entry.value);
    if (secret) {
      add(
        secret.severity,
        "secret",
        `${entry.key} looks like a real ${secret.label}: ${secret.masked} — keep it out of git`,
        { key: entry.key, line: entry.line, file: envName, masked: secret.masked, kind: secret.kind },
      );
    }
  }

  // Secrets hiding in comments of the env file itself.
  for (const line of env.lines) {
    if (line.kind === "comment") {
      for (const hit of findSecretsInText(line.raw)) {
        add("error", "secret", `comment at ${envName}:${line.line} contains a ${hit.label}: ${hit.masked}`, {
          line: line.line,
          file: envName,
          masked: hit.masked,
          kind: hit.kind,
        });
      }
    }
  }

  let missing = [];
  let extra = [];
  if (input.exampleText != null) {
    const example = parseEnv(input.exampleText);
    const exampleKeys = [...new Set(example.entries.map((e) => e.key))];
    const envKeys = new Set(env.entries.map((e) => e.key));
    missing = exampleKeys.filter((k) => !envKeys.has(k));
    extra = [...envKeys].filter((k) => !exampleKeys.includes(k));
    for (const key of missing) {
      add("error", "missing", `${key} is in ${input.exampleName ?? ".env.example"} but missing from ${envName}`, { key });
    }
    for (const key of extra) {
      add("warn", "undocumented", `${key} is in ${envName} but not documented in ${input.exampleName ?? ".env.example"}`, { key });
    }
  }

  for (const file of input.extraFiles ?? []) {
    const fileLines = String(file.text).split(/\r\n|\r|\n/);
    fileLines.forEach((text, idx) => {
      for (const hit of findSecretsInText(text)) {
        add("error", "secret", `${file.name}:${idx + 1} contains a ${hit.label}: ${hit.masked}`, {
          line: idx + 1,
          file: file.name,
          masked: hit.masked,
          kind: hit.kind,
        });
      }
    });
  }

  if (input.gitignoreText !== undefined) {
    const basename = envName.split(/[\\/]/).pop();
    if (!gitignoreCovers(input.gitignoreText, basename)) {
      add(
        "error",
        "gitignore",
        input.gitignoreText == null
          ? `no .gitignore found next to ${envName} — add one containing "${basename}" before committing`
          : `.gitignore does not cover ${basename} — add "${basename}" to it`,
        { file: envName },
      );
    }
  }

  if (input.gitTracked === true) {
    add("error", "git-tracked", `${envName} is tracked by git — remove it from the index (git rm --cached) and rotate any secrets in it`, {
      file: envName,
    });
  }

  const errors = issues.filter((i) => i.severity === "error").length;
  const warnings = issues.length - errors;
  return {
    ok: issues.length === 0,
    errors,
    warnings,
    issues,
    keys: [...firstSeen.keys()],
    missing,
    extra,
  };
}

export function formatReport(report, { envName = ".env" } = {}) {
  const lines = [];
  lines.push(`env-doctor: ${envName} — ${report.keys.length} variable(s)`);
  if (report.ok) {
    lines.push("  OK: no problems found.");
    return lines.join("\n") + "\n";
  }
  for (const issue of report.issues) {
    const tag = issue.severity === "error" ? "ERROR" : "WARN ";
    lines.push(`  [${tag}] ${issue.message}`);
  }
  lines.push(`  ${report.errors} error(s), ${report.warnings} warning(s)`);
  return lines.join("\n") + "\n";
}
