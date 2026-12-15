---
name: env-doctor
description: Validate a project's .env file — missing/duplicate/empty variables vs .env.example, malformed lines, leaked-secret detection (always masked), .gitignore coverage and git-tracked checks — and generate a clean .env.example. Use when creating or editing a .env, before committing config changes, when an app fails on a missing environment variable, or when asked to audit a repo for committed secrets. Zero-dependency Node 18+ CLI.
---

# env-doctor

A zero-dependency Node 18+ CLI (`cli.js` in this skill folder) that checks
a `.env` file and reports problems without ever printing a full secret.

## When to use

- You just created or edited a `.env` or `.env.example`.
- Before committing anything that touches configuration — run `--check`.
- An app crashes or misbehaves over a missing/empty environment variable.
- The user asks whether secrets may have leaked into the repo.
- A project has a `.env` but no `.env.example` for new teammates.

## Commands

Run from the project root (adjust the path to where this skill lives):

```bash
node <skill-dir>/cli.js                 # check ./.env vs ./.env.example
node <skill-dir>/cli.js path/to/project # a directory means <dir>/.env
node <skill-dir>/cli.js --check         # exit 1 on any problem (CI/pre-commit)
node <skill-dir>/cli.js --json          # parse this instead of scraping text
node <skill-dir>/cli.js --scan config.js --scan .github/workflows/ci.yml
node <skill-dir>/cli.js --write-example # generate .env.example, values emptied
```

Options: `--example <file>` (compare against a specific file),
`--write-example[=<file>]`, `--force` (allow overwriting `.env.example`),
`--no-git` (skip .gitignore / git-tracked checks), `--help`, `--version`.

Exit codes: `0` ok or report-only, `1` problems with `--check` or
`--write-example` refused to overwrite, `2` usage/I/O error.

## What it reports

Missing variables (in `.env.example`, not in `.env`), undocumented
variables, duplicate keys with line numbers, empty values, malformed
lines, secret-shaped values (`sk-…`, `ghp_…`, `AKIA…`, JWTs, private-key
headers, passwords in connection strings, high-entropy strings), a `.env`
not covered by `.gitignore`, and a `.env` already tracked by git.
`--scan` applies the secret patterns to extra files.

## Safety rules for the agent

- **Never print, log, or commit a full secret value.** env-doctor masks
  findings (first 4 + last 2 chars); keep it that way in your own replies.
  If you read a `.env` directly, do not echo its values back to the user.
- Treat a "secret" or "git-tracked" finding as urgent: tell the user to
  rotate the credential and remove the file from git history/index; do not
  just delete the line and move on.
- `--write-example` refuses to overwrite an existing `.env.example`.
  Only add `--force` when the user asked to regenerate it, and show them
  the diff afterwards.
- The generated `.env.example` empties every value and redacts comments,
  so it is safe to commit — the real `.env` never is.
- Detection is heuristic (known prefixes + entropy). For a whole-repo
  audit, suggest a dedicated scanner (gitleaks/trufflehog) as well.
- Sample files under `examples/` contain only fake credentials; never
  replace them with real ones.
