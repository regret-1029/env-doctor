// Secret detection. Findings NEVER carry the full secret — only a mask
// (first 4 + last 2 characters) so reports are safe to paste into issues,
// CI logs and chat.

export function maskSecret(value) {
  const s = String(value);
  if (s.length <= 8) return "********";
  return `${s.slice(0, 4)}…${s.slice(-2)}`;
}

// Known credential shapes. Order matters: specific prefixes first so the
// generic high-entropy rule does not double-report the same value.
const PATTERNS = [
  { kind: "private-key", label: "private key block", re: /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----/ },
  { kind: "aws-access-key", label: "AWS access key id", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { kind: "github-token", label: "GitHub token", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/ },
  { kind: "github-pat", label: "GitHub fine-grained PAT", re: /\bgithub_pat_[A-Za-z0-9_]{40,}\b/ },
  { kind: "stripe-live-key", label: "Stripe live secret key", re: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/ },
  { kind: "slack-token", label: "Slack token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { kind: "google-api-key", label: "Google API key", re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { kind: "api-key-sk", label: "sk- style API key", re: /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b/ },
  { kind: "jwt", label: "JWT", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b/ },
  { kind: "bearer-token", label: "Bearer token", re: /\bBearer\s+[A-Za-z0-9._-]{20,}\b/ },
];

// Values that are obviously placeholders, not real credentials.
const PLACEHOLDER_RE =
  /^(?:|your[-_ ].*|.*[-_ ]here|changeme|change-me|example.*|sample.*|placeholder.*|xxx+|todo.*|<[^>]*>|\$\{[^}]*\}|none|null|undefined|true|false)$/i;

export function isPlaceholder(value) {
  const v = String(value).trim();
  if (PLACEHOLDER_RE.test(v)) return true;
  if (/(?:^|[-_])(?:fake|dummy)(?:[-_]|$)|not[-_ ]?a[-_ ]?real/i.test(v) && v.length < 64) {
    // Still run prefix checks elsewhere; this only suppresses the generic
    // entropy rule for clearly-labelled fakes. Prefix hits stay reported
    // so a leaked real key cannot hide behind the word "fake" in a comment.
    return true;
  }
  return false;
}

export function shannonEntropy(s) {
  if (!s) return 0;
  const freq = new Map();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/**
 * Scan one string for secret-shaped substrings.
 * @returns {Array<{kind,label,masked}>} masked only, never the raw match.
 */
export function findSecretsInText(text) {
  const findings = [];
  const seen = new Set();
  for (const { kind, label, re } of PATTERNS) {
    const m = String(text).match(re);
    if (m && !seen.has(kind + m[0])) {
      seen.add(kind + m[0]);
      findings.push({ kind, label, masked: maskSecret(m[0]) });
    }
  }
  return findings;
}

/**
 * Judge a single .env value: known prefix, or a long high-entropy string
 * that mixes character classes. URLs, paths and plain words are ignored.
 * @returns {null | {kind,label,masked,severity}}
 */
export function judgeValue(value) {
  const v = String(value ?? "").trim();
  if (!v) return null;

  const prefixHits = findSecretsInText(v);
  if (prefixHits.length > 0) {
    return { ...prefixHits[0], severity: "error" };
  }

  if (isPlaceholder(v)) return null;
  const urlMatch = v.match(/^[a-z][a-z0-9+.-]*:\/\/([^/@\s]+)@/i);
  if (urlMatch) {
    // Connection string / URL: only the password part is a secret.
    const userinfo = urlMatch[1];
    const colon = userinfo.indexOf(":");
    if (colon !== -1) {
      const password = userinfo.slice(colon + 1);
      if (password && !isPlaceholder(password)) {
        return {
          kind: "url-password",
          label: "password embedded in a URL/connection string",
          masked: maskSecret(password),
          severity: "warn",
        };
      }
    }
    return null;
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) return null; // plain URL = config
  if (/^[./~]/.test(v) && v.includes("/")) return null; // filesystem path
  if (v.length < 32) return null;
  if (/\s/.test(v)) return null; // sentences / lists

  const classes =
    (/[a-z]/.test(v) ? 1 : 0) +
    (/[A-Z]/.test(v) ? 1 : 0) +
    (/[0-9]/.test(v) ? 1 : 0) +
    (/[^A-Za-z0-9]/.test(v) ? 1 : 0);
  const entropy = shannonEntropy(v);

  if (classes >= 3 && entropy >= 4.2) {
    return {
      kind: "high-entropy",
      label: `high-entropy string (${v.length} chars, entropy ${entropy.toFixed(2)})`,
      masked: maskSecret(v),
      severity: "warn",
    };
  }
  return null;
}

/** Redact secret-shaped substrings from a comment before re-emitting it. */
export function redactText(text) {
  let out = String(text);
  for (const { re } of PATTERNS) {
    out = out.replace(new RegExp(re.source, "g"), (m) => maskSecret(m));
  }
  return out;
}
