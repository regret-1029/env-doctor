# env-doctor

Validate a `.env` file before it bites you: missing variables, duplicate
keys, empty values, malformed lines, real-looking secrets that are about to
be committed, and a `.env` that `.gitignore` forgot to cover. It can also
generate a clean `.env.example` (keys and comments kept, values emptied).
Zero dependencies, Node 18+. Ships with a `SKILL.md` so AI coding agents
(Claude Code, Cursor, Muse, …) can reuse it as an Agent Skill.

## Why

`.env` files fail quietly: a teammate adds `REDIS_URL` to `.env.example`
but your local `.env` never gets it, a key is defined twice and the second
value silently wins, or a real API key lands in git because `.gitignore`
never mentioned `.env`. env-doctor turns all of that into one command you
can run locally, in a pre-commit hook, or in CI. Secret findings are always
masked (first 4 + last 2 characters), so the report is safe to paste into
an issue or a CI log.

## Usage

```bash
node cli.js                 # check ./.env against ./.env.example
node cli.js path/to/.env    # or a directory: node cli.js path/to/project
node cli.js --check         # exit 1 if anything is wrong (CI / pre-commit)
node cli.js --json          # machine-readable report (secrets masked)
node cli.js --scan config.js --scan deploy.yml   # also scan files for leaks
node cli.js --write-example # generate .env.example from .env (values emptied)
node cli.js --write-example --force   # ... overwriting an existing one
node cli.js --help
```

Or link it as a command: `npm link`, then `env-doctor --check`.

Example (bundled demo, every credential in it is fake):

```bash
$ node cli.js examples/sample.env --example examples/sample.env.example --no-git
env-doctor: sample.env — 7 variable(s)
  [ERROR] sample.env:13 malformed line (no '=' found)
  [ERROR] OPENAI_API_KEY looks like a real sk- style API key: sk-f…34 — keep it out of git
  [ERROR] AWS_ACCESS_KEY_ID looks like a real AWS access key id: AKIA…LE — keep it out of git
  [WARN ] EMPTY_TOKEN is empty (sample.env:11)
  [ERROR] PORT is defined again at sample.env:12 (first at line 4); the later value usually wins, silently
  [ERROR] REDIS_URL is in sample.env.example but missing from sample.env
  [WARN ] UNDOCUMENTED_FLAG is in sample.env but not documented in sample.env.example
  5 error(s), 2 warning(s)
```

A clean file prints `OK: no problems found.` (try
`examples/clean.env` with its `clean.env.example`).

## What it checks

- **Missing / undocumented** — keys in `.env.example` but not `.env`
  (error), and keys in `.env` that `.env.example` never documents (warning).
- **Duplicate keys** — with both line numbers.
- **Empty values** and **malformed lines** (no `=`, invalid name,
  unterminated quote). Malformed lines are reported by line number only;
  their raw text is never echoed, because it might contain a secret.
- **Secret-shaped values** — `sk-…`, `ghp_…` / `github_pat_…`, `AKIA…`,
  `sk_live_…`, Slack `xox…`, Google `AIza…`, JWTs, `Bearer …`, private-key
  headers, passwords embedded in connection strings
  (`postgres://user:pass@host`), and long high-entropy strings. Known
  prefixes are errors; entropy/URL-password hits are warnings. Placeholders
  (`your_key_here`, `changeme`, `<token>`, `${VAR}`) and plain URLs are not
  flagged. Findings show a mask only — never the full value.
- **Git safety** — warns/errors when no `.gitignore` next to the env file
  covers it (`.env`, `/.env`, `.env*`, `*.env`, with `!` negation), and when
  the env file is already tracked by git (`git ls-files`). `--no-git` skips
  both checks; outside a repo the tracked check is skipped automatically.
- **`--scan <file>`** — run the secret patterns over any extra files
  (config, CI YAML, source) with line numbers.

## Generating `.env.example`

```bash
node cli.js --write-example            # refuses to overwrite an existing file
node cli.js --write-example --force    # overwrite
node cli.js --write-example=docs/env.example
```

Comments, blank lines, `export` prefixes and key order are preserved;
every value is emptied, duplicate keys keep the first occurrence, malformed
lines are dropped, and comments are passed through the secret redactor —
so the generated file is safe to commit.

## Exit codes

| code | meaning |
|---:|---|
| 0 | no problems, or report-only mode (no `--check`) |
| 1 | problems found with `--check`, or `--write-example` refused to overwrite |
| 2 | usage or I/O error (e.g. env file not found) |

## Use as an Agent Skill

`SKILL.md` in this repo is a standard Agent Skill (name/description
frontmatter + when to use it, commands, and safety notes). Copy the folder
into your agent's skills directory (e.g. `.claude/skills/env-doctor/` for
Claude Code, or your Cursor/Muse equivalent) and the agent can run
env-doctor whenever it creates or edits a `.env`, before committing, or when
a config value is missing at runtime. The skill instructs the agent to
never print full secret values and to treat `--write-example --force` as a
change that needs care.

## Library use

```js
import { diagnose, generateExample } from "./src/doctor.js";

const report = diagnose({
  envText,                 // contents of .env
  exampleText,             // contents of .env.example (or null)
  gitignoreText,           // contents of .gitignore (null = none, undefined = skip)
  gitTracked: false,
});
console.log(report.ok, report.issues); // issues never contain full secrets
```

## Development

```bash
node --test    # 23 tests, node:test, no dependencies
npm run demo   # run against examples/sample.env
```

## Limitations

- The `.gitignore` matcher covers the patterns people actually write for
  env files, not the full gitignore spec (no directory-scoped patterns).
- Secret detection is heuristic: it catches known prefixes and
  high-entropy strings, but a short or low-entropy password can slip
  through. It complements, not replaces, a dedicated scanner (gitleaks,
  trufflehog) for whole-repo audits.
- It does not check whether variables are actually referenced by your code.

MIT © regret-1029
