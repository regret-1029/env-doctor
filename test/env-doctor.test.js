import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { parseEnv } from "../src/parse.js";
import { findSecretsInText, judgeValue, maskSecret, shannonEntropy } from "../src/secrets.js";
import { diagnose, generateExample, gitignoreCovers } from "../src/doctor.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const CLI = join(ROOT, "cli.js");

// Fake credentials, assembled so no scanner mistakes them for real ones.
const FAKE_SK = "sk-" + "fakefakefakefakefakefake1234";
const FAKE_GHP = "ghp_" + "A".repeat(36);
const FAKE_JWT =
  "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "fakeSignature123";

function runCli(args, cwd) {
  try {
    const stdout = execFileSync("node", [CLI, ...args], { cwd, encoding: "utf8" });
    return { code: 0, stdout, stderr: "" };
  } catch (e) {
    return { code: e.status, stdout: e.stdout ?? "", stderr: e.stderr ?? "" };
  }
}

test("parse: basic, export, quotes, inline comment", () => {
  const { entries, malformed } = parseEnv(
    ['A=1', "export B='two words'", 'C="three" # note', "D=four # inline", "# comment", ""].join("\n"),
  );
  assert.equal(malformed.length, 0);
  assert.deepEqual(entries.map((e) => [e.key, e.value]), [
    ["A", "1"], ["B", "two words"], ["C", "three"], ["D", "four"],
  ]);
  assert.equal(entries[1].exported, true);
  assert.equal(entries[2].comment, "note");
});

test("parse: malformed lines reported by number, raw text not required", () => {
  const { malformed } = parseEnv("OK=1\nno equals here\n9BAD=2\nUNTERMINATED=\"oops\n");
  assert.deepEqual(malformed.map((m) => m.line), [2, 3, 4]);
});

test("parse: multi-line double-quoted value", () => {
  const { entries, malformed } = parseEnv('KEY="line1\nline2"\nNEXT=1\n');
  assert.equal(malformed.length, 0);
  assert.equal(entries[0].value, "line1\nline2");
  assert.equal(entries[1].key, "NEXT");
});

test("diagnose: missing, undocumented, duplicate, empty", () => {
  const report = diagnose({
    envText: "A=1\nA=2\nB=\nEXTRA=x\n",
    exampleText: "A=\nB=\nC=\n",
  });
  const types = report.issues.map((i) => i.type);
  assert.ok(types.includes("duplicate"));
  assert.ok(types.includes("empty"));
  assert.ok(types.includes("missing"));
  assert.ok(types.includes("undocumented"));
  assert.deepEqual(report.missing, ["C"]);
  assert.deepEqual(report.extra, ["EXTRA"]);
  assert.equal(report.ok, false);
});

test("diagnose: clean file is ok", () => {
  const report = diagnose({ envText: "A=1\nB=two\n", exampleText: "A=\nB=\n" });
  assert.equal(report.ok, true);
  assert.equal(report.errors, 0);
});

test("secrets: known prefixes detected and masked", () => {
  for (const [value, kind] of [
    [FAKE_SK, "api-key-sk"],
    [FAKE_GHP, "github-token"],
    ["AKIA" + "IOSFODNN7EXAMPLE", "aws-access-key"],
    [FAKE_JWT, "jwt"],
    ["sk_live_" + "fakefakefakefake12", "stripe-live-key"],
  ]) {
    const hit = judgeValue(value);
    assert.equal(hit?.kind, kind, value.slice(0, 8));
    assert.equal(hit.severity, "error");
    assert.ok(!hit.masked.includes(value.slice(4, 12)));
  }
});

test("secrets: private key header in scanned text", () => {
  const hits = findSecretsInText("-----BEGIN " + "PRIVATE KEY-----\nabc\n");
  assert.equal(hits[0].kind, "private-key");
});

test("secrets: high-entropy string flagged as warning", () => {
  const hit = judgeValue("xK9$mQ2!vR7#zL4&pW8@nB3%tY6^sD1*f");
  assert.equal(hit?.kind, "high-entropy");
  assert.equal(hit.severity, "warn");
});

test("secrets: placeholders, URLs and short values are not flagged", () => {
  for (const v of ["your_api_key_here", "changeme", "<token>", "${SECRET}", "https://example.com/a/very/long/path/segment", "3000", "development"]) {
    assert.equal(judgeValue(v), null, v);
  }
});

test("secrets: connection string only flagged when it embeds a password", () => {
  assert.equal(judgeValue("postgres://localhost:5432/myapp_dev"), null);
  const hit = judgeValue("postgres://app:" + "fakePassw0rd" + "@db.internal:5432/myapp");
  assert.equal(hit?.kind, "url-password");
  assert.ok(!hit.masked.includes("fakePassw0rd"));
});

test("mask: first 4 + last 2, short values fully hidden", () => {
  assert.equal(maskSecret("abcdefghijklmnop"), "abcd…op");
  assert.equal(maskSecret("short"), "********");
});

test("entropy: random-looking beats repetitive", () => {
  assert.ok(shannonEntropy("aB3$xK9!mQ2#vR7&") > shannonEntropy("aaaaaaaaaaaaaaaa"));
});

test("report never contains a full secret", () => {
  const report = diagnose({ envText: `KEY=${FAKE_SK}\nTOKEN=${FAKE_GHP}\n` });
  const blob = JSON.stringify(report);
  assert.ok(!blob.includes(FAKE_SK));
  assert.ok(!blob.includes(FAKE_GHP));
  assert.ok(blob.includes("sk-f…34") || blob.includes("masked"));
});

test("extra files are scanned with line numbers", () => {
  const report = diagnose({
    envText: "A=1\n",
    extraFiles: [{ name: "config.js", text: `const a = 1;\nconst k = "${FAKE_SK}";\n` }],
  });
  const hit = report.issues.find((i) => i.file === "config.js");
  assert.equal(hit.line, 2);
  assert.ok(!JSON.stringify(report).includes(FAKE_SK));
});

test("generateExample: keeps comments/keys, empties values, dedupes", () => {
  const out = generateExample(`# database\nDATABASE_URL=postgres://secret-host/db\nPORT=3000 # http\nPORT=3001\nbad line with ${FAKE_SK}\n`);
  assert.match(out, /# database/);
  assert.match(out, /^DATABASE_URL=$/m);
  assert.match(out, /^PORT= # http$/m);
  assert.equal(out.match(/^PORT=/gm).length, 1);
  assert.ok(!out.includes("secret-host"));
  assert.ok(!out.includes(FAKE_SK));
});

test("gitignoreCovers: common patterns and negation", () => {
  assert.equal(gitignoreCovers(".env\n", ".env"), true);
  assert.equal(gitignoreCovers("/.env\nnode_modules\n", ".env"), true);
  assert.equal(gitignoreCovers(".env*\n!.env.example\n", ".env"), true);
  assert.equal(gitignoreCovers("*.env\n", ".env"), true);
  assert.equal(gitignoreCovers("node_modules\n", ".env"), false);
  assert.equal(gitignoreCovers(".env\n!.env\n", ".env"), false);
  assert.equal(gitignoreCovers(null, ".env"), false);
});

test("diagnose: gitignore missing and git-tracked are errors", () => {
  const report = diagnose({ envText: "A=1\n", gitignoreText: null, gitTracked: true });
  const types = report.issues.map((i) => i.type);
  assert.ok(types.includes("gitignore"));
  assert.ok(types.includes("git-tracked"));
  const covered = diagnose({ envText: "A=1\n", gitignoreText: ".env\n", gitTracked: false });
  assert.equal(covered.ok, true);
});

test("cli: --help exits 0 and documents flags", () => {
  const { code, stdout } = runCli(["--help"], ROOT);
  assert.equal(code, 0);
  assert.match(stdout, /--write-example/);
  assert.match(stdout, /--check/);
});

test("cli: --check exits 1 on problems, 0 when clean", () => {
  const dir = mkdtempSync(join(tmpdir(), "env-doctor-"));
  writeFileSync(join(dir, ".env"), "A=1\nA=2\n");
  writeFileSync(join(dir, ".gitignore"), ".env\n");
  assert.equal(runCli(["--check", "--no-git"], dir).code, 1);
  assert.equal(runCli(["--no-git"], dir).code, 0); // report-only
  writeFileSync(join(dir, ".env"), "A=1\n");
  assert.equal(runCli(["--check"], dir).code, 0);
});

test("cli: --json is parseable and masks secrets", () => {
  const dir = mkdtempSync(join(tmpdir(), "env-doctor-"));
  writeFileSync(join(dir, ".env"), `KEY=${FAKE_SK}\n`);
  const { code, stdout } = runCli(["--json", "--no-git"], dir);
  assert.equal(code, 0);
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, false);
  assert.ok(!stdout.includes(FAKE_SK));
});

test("cli: --write-example refuses overwrite, --force replaces", () => {
  const dir = mkdtempSync(join(tmpdir(), "env-doctor-"));
  writeFileSync(join(dir, ".env"), "# hi\nA=secret-value\n");
  const first = runCli(["--write-example", "--no-git"], dir);
  assert.equal(first.code, 0);
  assert.equal(readFileSync(join(dir, ".env.example"), "utf8"), "# hi\nA=\n");
  assert.equal(runCli(["--write-example", "--no-git"], dir).code, 1);
  writeFileSync(join(dir, ".env"), "B=2\n");
  assert.equal(runCli(["--write-example", "--force", "--no-git"], dir).code, 0);
  assert.equal(readFileSync(join(dir, ".env.example"), "utf8"), "B=\n");
});

test("cli: missing env file exits 2", () => {
  const dir = mkdtempSync(join(tmpdir(), "env-doctor-"));
  assert.equal(runCli([join(dir, "nope.env")], dir).code, 2);
  assert.equal(existsSync(join(dir, "nope.env")), false);
});

test("cli: bundled sample demo flags the planted problems", () => {
  const { code, stdout } = runCli(
    ["examples/sample.env", "--example", "examples/sample.env.example", "--no-git", "--check"],
    ROOT,
  );
  assert.equal(code, 1);
  assert.match(stdout, /REDIS_URL/);
  assert.match(stdout, /duplicate|defined again/);
  assert.match(stdout, /malformed/);
  assert.ok(!stdout.includes(FAKE_SK));
});
