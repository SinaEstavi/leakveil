import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { runAudit, formatAuditSarif, formatAuditText } from "../dist/index.js";

const CLI_PATH = path.resolve("dist/cli.js");

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "leakveil-audit-test-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("audits all 4 harnesses (Claude JSONL, Codex SQLite+JSONL, Gemini JSON, Cursor JSONL+vscdb) in read-only mode", () => {
  withTempDir((dir) => {
    const fakeHome = path.join(dir, "home");
    const openaiKey = ["sk", "proj", "AuditClaude9xK2mP7qR4vL8nW3zB6yC5dF1"].join("-");
    const anthropicKey = ["sk", "ant", "api03", "AuditCodex8mN4pQ7rS2tU9vW3xY1zA"].join("-");
    const stripeKey = ["sk", "live", "AuditCodexJsonl9xK2mP7qR4vL8n"].join("_");
    const googleKey = ["AIza", "SyAuditGemini9K2mP7qR4vL8nW3zB6yC5d"].join("");
    const githubKey = ["ghp", "AuditCursorJsonl7aB2cD4eF6gH8iJ0kL2mN4"].join("_");
    const slackKey = ["xoxb", "111222333444", "555666777888", "AuditCursorBlob9xK2m"].join("-");

    // 1. Claude Code JSONL
    const claudeDir = path.join(fakeHome, ".claude", "projects", "sample");
    fs.mkdirSync(claudeDir, { recursive: true });
    fs.writeFileSync(
      path.join(claudeDir, "chat.jsonl"),
      JSON.stringify({ role: "tool", content: `OPENAI_API_KEY=${openaiKey}` }) + "\n",
      "utf8"
    );

    // 2. Codex CLI JSONL + WAL SQLite
    const codexDir = path.join(fakeHome, ".codex", "sessions");
    fs.mkdirSync(codexDir, { recursive: true });
    fs.writeFileSync(
      path.join(codexDir, "session.jsonl"),
      JSON.stringify({ output: `STRIPE=${stripeKey}` }) + "\n",
      "utf8"
    );
    const codexDb = path.join(codexDir, "state.sqlite");
    const wCodex = new DatabaseSync(codexDb);
    try {
      wCodex.exec("PRAGMA journal_mode=WAL; CREATE TABLE events (id INTEGER PRIMARY KEY, payload TEXT);");
      wCodex.prepare("INSERT INTO events (payload) VALUES (?)").run(
        JSON.stringify({ stdout: `ANTHROPIC_API_KEY=${anthropicKey}` })
      );
    } finally {
      wCodex.close();
    }

    // 3. Gemini CLI JSON
    const geminiDir = path.join(fakeHome, ".gemini", "tmp", "proj", "chats");
    fs.mkdirSync(geminiDir, { recursive: true });
    fs.writeFileSync(
      path.join(geminiDir, "session.json"),
      JSON.stringify({ messages: [{ text: `GEMINI_API_KEY=${googleKey}` }] }),
      "utf8"
    );

    // 4. Cursor JSONL + SQLite BLOB table (state.vscdb style)
    const cursorDir = path.join(fakeHome, ".cursor", "projects", "proj");
    fs.mkdirSync(cursorDir, { recursive: true });
    fs.writeFileSync(
      path.join(cursorDir, "transcript.jsonl"),
      JSON.stringify({ text: `GH=${githubKey}` }) + "\n",
      "utf8"
    );
    const cursorDb = path.join(cursorDir, "state.vscdb");
    const wCursor = new DatabaseSync(cursorDb);
    try {
      wCursor.exec("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);");
      wCursor.prepare("INSERT INTO ItemTable (key, value) VALUES (?, ?)").run(
        "composer.history",
        Buffer.from(JSON.stringify({ note: `SLACK=${slackKey}` }), "utf8")
      );
    } finally {
      wCursor.close();
    }
    const cursorStatBefore = fs.statSync(cursorDb);

    const report = runAudit({ homeDir: fakeHome, cwd: dir });
    assert.equal(report.summary.filesScanned, 6);
    assert.equal(report.summary.sqliteDatabasesScanned, 2);
    assert.equal(report.summary.totalFindings, 6);
    assert.equal(report.summary.byHarness["claude"], 1);
    assert.equal(report.summary.byHarness["codex"], 2);
    assert.equal(report.summary.byHarness["gemini"], 1);
    assert.equal(report.summary.byHarness["cursor"], 2);
    assert.ok(report.rotationChecklist.length >= 6);

    // Verify read-only invariant on non-WAL SQLite DB: no -wal/-shm created, mtime/size unchanged
    const cursorStatAfter = fs.statSync(cursorDb);
    assert.equal(cursorStatAfter.size, cursorStatBefore.size);
    assert.equal(cursorStatAfter.mtimeMs, cursorStatBefore.mtimeMs);
    assert.equal(fs.existsSync(`${cursorDb}-wal`), false);
    assert.equal(fs.existsSync(`${cursorDb}-shm`), false);

    // Verify ZERO raw secrets appear in text, JSON, or SARIF output
    const textOut = formatAuditText(report);
    const jsonOut = JSON.stringify(report, null, 2);
    const sarifOut = formatAuditSarif(report);

    const sarif = JSON.parse(sarifOut);
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].results.length, 6);

    for (const rawSecret of [openaiKey, anthropicKey, stripeKey, googleKey, githubKey, slackKey]) {
      assert.ok(!textOut.includes(rawSecret), "Raw secret leaked in text audit report");
      assert.ok(!jsonOut.includes(rawSecret), "Raw secret leaked in JSON audit report");
      assert.ok(!sarifOut.includes(rawSecret), "Raw secret leaked in SARIF audit report");
    }
  });
});

test("audit handles locked SQLite database gracefully with warning and continues scanning", () => {
  withTempDir((dir) => {
    const dbPath = path.join(dir, "locked.sqlite");
    const jsonlPath = path.join(dir, "other.jsonl");
    const ghToken = ["gho", "LockedSiblingToken7aB2cD4eF6gH8iJ0kL2mN4"].join("_");
    fs.writeFileSync(jsonlPath, JSON.stringify({ msg: ghToken }) + "\n", "utf8");

    const writer = new DatabaseSync(dbPath);
    try {
      writer.exec("CREATE TABLE logs (id INTEGER PRIMARY KEY, body TEXT);");
      writer.prepare("INSERT INTO logs (body) VALUES (?)").run("hello");
      writer.exec("BEGIN EXCLUSIVE; INSERT INTO logs (body) VALUES ('in-flight');");

      const report = runAudit({ paths: [dir], cwd: dir });
      assert.equal(report.summary.totalFindings, 1);
      assert.equal(report.summary.sqliteDatabasesScanned, 0);
      assert.ok(
        report.warnings.some((w) => /locked/i.test(w)),
        `Expected locked SQLite warning, got: ${JSON.stringify(report.warnings)}`
      );
    } finally {
      writer.exec("ROLLBACK;");
      writer.close();
    }
  });
});

test("audit CLI returns exit code 0 when clean and exit code 1 when leaks found", () => {
  withTempDir((dir) => {
    const cleanFile = path.join(dir, "clean.jsonl");
    fs.writeFileSync(cleanFile, JSON.stringify({ msg: "all clear here" }) + "\n", "utf8");

    const cleanRes = spawnSync(
      process.execPath,
      [CLI_PATH, "audit", "--path", cleanFile, "--format", "json"],
      { encoding: "utf8" }
    );
    assert.equal(cleanRes.status, 0);
    assert.equal(JSON.parse(cleanRes.stdout).summary.totalFindings, 0);

    const leakyFile = path.join(dir, "leaky.jsonl");
    const fakeAws = ["AKIA", "EXITCODE9K2MP7QR"].join("");
    fs.writeFileSync(leakyFile, JSON.stringify({ msg: `key=${fakeAws}` }) + "\n", "utf8");

    const leakyRes = spawnSync(
      process.execPath,
      [CLI_PATH, "audit", "--path", leakyFile, "--format", "sarif"],
      { encoding: "utf8" }
    );
    assert.equal(leakyRes.status, 1);
    const sarif = JSON.parse(leakyRes.stdout);
    assert.equal(sarif.runs[0].results.length, 1);
    assert.ok(!leakyRes.stdout.includes(fakeAws));
  });
});

test("audit respects .env.example dummy suppression when scanning custom path", () => {
  withTempDir((dir) => {
    const dummy = ["AuditExampleDummy", "9xK2mP7qR4vL8nW3zB6y"].join("_");
    fs.writeFileSync(path.join(dir, ".env.example"), `WEBHOOK_SECRET=${dummy}\n`, "utf8");
    fs.writeFileSync(
      path.join(dir, "log.jsonl"),
      JSON.stringify({ line: `WEBHOOK_SECRET=${dummy}` }) + "\n",
      "utf8"
    );

    const report = runAudit({ paths: [dir], cwd: dir });
    assert.equal(report.summary.totalFindings, 0);
  });
});

test("audit detects structured JSON key-value secrets, never leaks secret JSON keys in location, and validates explicit paths", () => {
  withTempDir((dir) => {
    const cfTok = ["CfAuditJson9xK2mP7qR4vL8nW3zB6yC5dF1gH0j"].join("");
    const awsSec = ["wJalrXUt", "nFEMI/K7MDENG/bPxRfiCY", "AUDIT9K2MP"].join("");
    const jwtSec = ["x9K!mP", "2$vL8qR5nW"].join("");
    const oaiInKey = ["sk", "proj", "KeyNameSecret9xK2mP7qR4vL8nW3zB6yC5dF"].join("-");

    const dirWithHash = path.join(dir, "proj#1");
    fs.mkdirSync(dirWithHash, { recursive: true });
    const jsonl = path.join(dirWithHash, "tool-args.jsonl");
    fs.writeFileSync(
      jsonl,
      [
        JSON.stringify({
          tool_input: {
            cloudflareApiToken: cfTok,
            AWS_SECRET_ACCESS_KEY: awsSec,
            JWT_SECRET: jwtSec,
            tokenizer: "cl100k_base",
            nextPageToken: "ChEK9xK2mP7qR4vL8nW3",
          },
        }),
        JSON.stringify({ [oaiInKey]: "plain value" }),
        "",
      ].join("\n"),
      "utf8"
    );

    const report = runAudit({ paths: [jsonl], cwd: dir });
    assert.equal(report.summary.totalFindings, 4);
    const rules = new Set(report.findings.map((f) => f.ruleId));
    assert.ok(rules.has("cloudflare-api-token"));
    assert.ok(rules.has("aws-secret-access-key"));
    assert.ok(rules.has("env-high-entropy"));
    assert.ok(rules.has("openai-api-key"));

    // Secret in JSON object key must NOT leak into location or serialized output
    const serialized = JSON.stringify(report);
    assert.ok(!serialized.includes(oaiInKey));
    const keyFinding = report.findings.find((f) => f.ruleId === "openai-api-key");
    assert.equal(keyFinding?.location, "line:2 ($.<key>)");

    // SARIF URI must properly percent-encode `#` in directory path
    const sarif = JSON.parse(formatAuditSarif(report));
    assert.match(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, /proj%231/);

    // Explicit nonexistent path must throw (and exit 2 on CLI), never report CLEAN
    assert.throws(() => runAudit({ paths: [path.join(dir, "missing.jsonl")], cwd: dir }), /Path not found/);
    const cliErr = spawnSync(
      process.execPath,
      [CLI_PATH, "audit", "--path", path.join(dir, "missing.jsonl")],
      { encoding: "utf8" }
    );
    assert.equal(cliErr.status, 2);
  });
});

test("audit default Codex scan skips unrelated auth.json while scanning sessions JSONL and SQLite", () => {
  withTempDir((dir) => {
    const fakeHome = path.join(dir, "home");
    const codexRoot = path.join(fakeHome, ".codex");
    const sessionsDir = path.join(codexRoot, "sessions");
    fs.mkdirSync(sessionsDir, { recursive: true });

    const authKey = ["sk", "proj", "AuthStoreIgnored9xK2mP7qR4vL8nW3zB6yC"].join("-");
    const leakedKey = ["sk", "proj", "CodexSessionLeak9xK2mP7qR4vL8nW3zB6yC"].join("-");
    fs.writeFileSync(path.join(codexRoot, "auth.json"), JSON.stringify({ OPENAI_API_KEY: authKey }));
    fs.writeFileSync(
      path.join(sessionsDir, "run.jsonl"),
      JSON.stringify({ content: leakedKey }) + "\n"
    );

    const report = runAudit({ homeDir: fakeHome, harness: "codex", cwd: dir });
    assert.equal(report.summary.filesScanned, 1);
    assert.equal(report.summary.totalFindings, 1);
    assert.match(report.findings[0]?.file ?? "", /run\.jsonl$/);
  });
});

test("audit reports multiple distinct short secrets on the same line without emitting SHA-256 fingerprints", () => {
  withTempDir((dir) => {
    const secA = ["aB3$x9", "K2mQ7v"].join("");
    const secB = ["z9#Km4", "!pR8nW"].join("");
    const logPath = path.join(dir, "shorts.jsonl");
    fs.writeFileSync(
      logPath,
      JSON.stringify({ msg: `APP_SECRET=${secA} TOKEN=${secB}` }) + "\n",
      "utf8"
    );

    const report = runAudit({ paths: [logPath], cwd: dir });
    assert.equal(report.summary.totalFindings, 2);
    assert.equal(report.summary.uniqueFingerprints, 0);
    for (const f of report.findings) {
      assert.equal(f.masked, "****");
      assert.equal(f.fingerprint, "****");
    }

    const textOut = formatAuditText(report);
    const sarif = JSON.parse(formatAuditSarif(report));
    assert.ok(!textOut.includes("sha256:"));
    assert.ok(!textOut.includes(secA));
    assert.ok(!textOut.includes(secB));
    assert.equal(sarif.runs[0].results.length, 2);
    assert.equal(sarif.runs[0].results[0].partialFingerprints, undefined);
  });
});

test("audit CLI exits 2 (INCOMPLETE) when files over 50 MB are skipped with no findings, and 1 if findings exist", () => {
  withTempDir((dir) => {
    const bigFile = path.join(dir, "huge.jsonl");
    const fd = fs.openSync(bigFile, "w");
    try {
      fs.ftruncateSync(fd, 51 * 1024 * 1024);
    } finally {
      fs.closeSync(fd);
    }

    const textRes = spawnSync(
      process.execPath,
      [CLI_PATH, "audit", "--path", bigFile, "--format", "text"],
      { encoding: "utf8" }
    );
    assert.equal(textRes.status, 2);
    assert.match(textRes.stdout, /Status: INCOMPLETE/);
    assert.match(textRes.stdout, /exceeding 50 MB limit/);

    const dirRes = spawnSync(
      process.execPath,
      [CLI_PATH, "audit", "--path", dir, "--format", "json"],
      { encoding: "utf8" }
    );
    assert.equal(dirRes.status, 2);
    assert.ok(JSON.parse(dirRes.stdout).warnings.some((w) => /50 MB limit/.test(w)));

    const leakyFile = path.join(dir, "small-leak.jsonl");
    const fakeAws = ["AKIA", "BIGSKIP9K2MP7QRS"].join("");
    fs.writeFileSync(leakyFile, JSON.stringify({ msg: `key=${fakeAws}` }) + "\n", "utf8");
    const mixedRes = spawnSync(
      process.execPath,
      [CLI_PATH, "audit", "--path", dir, "--format", "text"],
      { encoding: "utf8" }
    );
    assert.equal(mixedRes.status, 1);
    assert.match(mixedRes.stdout, /exceeding 50 MB limit/);
    assert.ok(!mixedRes.stdout.includes(fakeAws));
  });
});
