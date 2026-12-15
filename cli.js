#!/usr/bin/env node
// env-doctor: check a .env file before it bites you. Zero dependencies.
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { execFileSync } from "node:child_process";
import { diagnose, formatReport, generateExample } from "./src/doctor.js";

const HELP = `env-doctor - validate a .env file and catch secrets before they reach git

Usage:
  env-doctor [path] [options]
  path defaults to ./.env; a directory means <dir>/.env

Options:
  --example <file>      compare against this file (default: .env.example
                        next to the env file, if it exists)
  --scan <file>         also scan a file for leaked secrets (repeatable)
  --write-example[=f]   write a clean .env.example (keys + comments, values
                        emptied) to f, default .env.example next to the env
                        file; refuses to overwrite unless --force
  --force               allow --write-example to overwrite
  --check               exit 1 if any problem is found (for CI / pre-commit)
  --json                machine-readable report (secrets are masked)
  --no-git              skip .gitignore / git-tracked checks
  -h, --help            show this help
  --version             show version

Exit codes: 0 = ok (or report-only mode), 1 = problems with --check /
write refused, 2 = usage or I/O error.

Checks: missing variables vs .env.example, undocumented variables,
duplicate keys, empty values, malformed lines, secret-shaped values
(sk-/ghp_/AKIA/JWT/private keys/high-entropy strings, always masked),
.env not covered by .gitignore, and .env already tracked by git.`;

function parseArgs(argv) {
  const opts = { path: null, example: null, scan: [], writeExample: null, force: false, check: false, json: false, noGit: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "--version") opts.version = true;
    else if (a === "--check") opts.check = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--force") opts.force = true;
    else if (a === "--no-git") opts.noGit = true;
    else if (a === "--example") opts.example = argv[++i];
    else if (a.startsWith("--example=")) opts.example = a.slice("--example=".length);
    else if (a === "--scan") opts.scan.push(argv[++i]);
    else if (a.startsWith("--scan=")) opts.scan.push(a.slice("--scan=".length));
    else if (a === "--write-example") opts.writeExample = "";
    else if (a.startsWith("--write-example=")) opts.writeExample = a.slice("--write-example=".length);
    else if (a.startsWith("-")) throw new Error(`unknown option: ${a}`);
    else if (opts.path == null) opts.path = a;
    else throw new Error(`unexpected argument: ${a}`);
  }
  if (opts.example === undefined) throw new Error("--example needs a file");
  if (opts.scan.includes(undefined)) throw new Error("--scan needs a file");
  return opts;
}

function readIfExists(path) {
  return existsSync(path) ? readFileSync(path, "utf8") : null;
}

function gitTracked(envPath) {
  // Returns true/false inside a repo, null when git or the repo is absent.
  try {
    execFileSync("git", ["-C", dirname(envPath), "rev-parse", "--is-inside-work-tree"], {
      stdio: ["ignore", "pipe", "ignore"],
    });
  } catch {
    return null;
  }
  try {
    execFileSync("git", ["-C", dirname(envPath), "ls-files", "--error-unmatch", "--", basename(envPath)], {
      stdio: ["ignore", "pipe", "ignore"],
    });
    return true;
  } catch {
    return false;
  }
}

function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv.slice(2));
  } catch (e) {
    console.error(`env-doctor: ${e.message}\n\n${HELP}`);
    return 2;
  }
  if (opts.help) {
    console.log(HELP);
    return 0;
  }
  if (opts.version) {
    console.log("env-doctor 1.0.0");
    return 0;
  }

  let envPath = resolve(opts.path ?? ".env");
  try {
    if (existsSync(envPath) && statSync(envPath).isDirectory()) {
      envPath = join(envPath, ".env");
    }
  } catch {
    /* fall through to the read error below */
  }

  let envText;
  try {
    envText = readFileSync(envPath, "utf8");
  } catch (e) {
    console.error(`env-doctor: cannot read ${envPath}: ${e.message}`);
    return 2;
  }
  const dir = dirname(envPath);
  const envName = basename(envPath);

  if (opts.writeExample != null) {
    const target = opts.writeExample ? resolve(opts.writeExample) : join(dir, ".env.example");
    if (existsSync(target) && !opts.force) {
      console.error(`env-doctor: ${target} already exists; re-run with --force to overwrite`);
      return 1;
    }
    try {
      writeFileSync(target, generateExample(envText));
    } catch (e) {
      console.error(`env-doctor: cannot write ${target}: ${e.message}`);
      return 2;
    }
    console.log(`env-doctor: wrote clean example to ${target} (values emptied, comments kept)`);
    if (!opts.check && !opts.json) return 0;
  }

  const examplePath = opts.example ? resolve(opts.example) : join(dir, ".env.example");
  const exampleText = opts.example ? readIfExists(examplePath) : readIfExists(examplePath);
  if (opts.example && exampleText == null) {
    console.error(`env-doctor: cannot read example file ${examplePath}`);
    return 2;
  }

  const extraFiles = [];
  for (const scanPath of opts.scan) {
    try {
      extraFiles.push({ name: scanPath, text: readFileSync(resolve(scanPath), "utf8") });
    } catch (e) {
      console.error(`env-doctor: cannot read scan file ${scanPath}: ${e.message}`);
      return 2;
    }
  }

  const report = diagnose({
    envText,
    envName,
    exampleText,
    exampleName: basename(examplePath),
    extraFiles,
    gitignoreText: opts.noGit ? undefined : readIfExists(join(dir, ".gitignore")),
    gitTracked: opts.noGit ? null : gitTracked(envPath),
  });

  if (opts.json) {
    console.log(JSON.stringify({ file: envPath, ...report }, null, 2));
  } else {
    process.stdout.write(formatReport(report, { envName }));
  }
  return opts.check && !report.ok ? 1 : 0;
}

process.exitCode = main(process.argv);
