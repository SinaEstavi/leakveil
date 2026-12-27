import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import {
  runAudit,
  runGuard,
  scrubJsonlFile,
  evaluateHookPayload,
  detectBlockedShellTarget,
} from "../dist/index.js";

const CLI_PATH = path.resolve("dist/cli.js");

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "leakveil-edge-test-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("scrub refuses symbolic links and non-JSONL files without touching targets", () => {
  withTempDir((dir) => {
    const realFile = path.join(dir, "real.jsonl");
    const linkFile = path.join(dir, "link.jsonl");
    fs.writeFileSync(realFile, '{"msg":"hello"}\n', "utf8");
    fs.symlinkSync(realFile, linkFile);

    assert.throws(() => scrubJsonlFile(linkFile, { apply: true }), /symbolic link/i);

    const jsonFile = path.join(dir, "session.json");
    fs.writeFileSync(jsonFile, '{"msg":"hello"}\n', "utf8");
    assert.throws(() => scrubJsonlFile(jsonFile, { apply: true }), /non-JSONL/i);
  });
});

test("audit scans SQLite WITHOUT ROWID tables and ignores non-SQLite .db files cleanly", () => {
  withTempDir((dir) => {
    const dbPath = path.join(dir, "without-rowid.sqlite");
    const fakeStripe = ["rk", "live", "WithoutRowId9xK2mP7qR4vL8nW3zB6y"].join("_");
    const db = new DatabaseSync(dbPath);
    try {
      db.exec("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;");
      db.prepare("INSERT INTO kv (k, v) VALUES (?, ?)").run("secret", fakeStripe);
    } finally {
      db.close();
    }

    // Fake non-SQLite binary with .db extension
    fs.writeFileSync(path.join(dir, "not-sqlite.db"), Buffer.from("NOT_A_SQLITE_DB_HEADER_123456"));

    const report = runAudit({ paths: [dir], cwd: dir });
    assert.equal(report.summary.sqliteDatabasesScanned, 1);
    assert.equal(report.summary.totalFindings, 1);
    assert.equal(report.findings[0]?.ruleId, "stripe-live-key");
    assert.match(report.findings[0]?.location ?? "", /^table:kv row:1 col:v/);
  });
});

test("audit and scrub handle JSON-escaped multiline PEM private key completely", () => {
  withTempDir((dir) => {
    const pem = [
      ["-----BEGIN", "OPENSSH PRIVATE KEY-----"].join(" "),
      "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW",
      "SyntheticPemBody9xK2mP7qR4vL8nW3zB6yC5dF1gH0jK2lM4nO6pQ8rS0tU2vW4xY6zA",
      ["-----END", "OPENSSH PRIVATE KEY-----"].join(" "),
    ].join("\n");

    const file = path.join(dir, "pem-session.jsonl");
    fs.writeFileSync(file, JSON.stringify({ tool_output: pem }) + "\n", "utf8");
    const past = new Date(Date.now() - 120_000);
    fs.utimesSync(file, past, past);

    const auditBefore = runAudit({ paths: [file], cwd: dir });
    assert.equal(auditBefore.summary.totalFindings, 1);
    assert.equal(auditBefore.findings[0]?.ruleId, "private-key-pem");
    assert.equal(auditBefore.findings[0]?.masked, "****");
    assert.equal(auditBefore.findings[0]?.fingerprint, "****");

    const scrubRes = scrubJsonlFile(file, { apply: true, cwd: dir });
    assert.equal(scrubRes.applied, true);
    assert.equal(scrubRes.totalRedactions, 1);
    assert.ok(scrubRes.backupPath?.endsWith(".jsonl.leakveil-backup"));

    const afterText = fs.readFileSync(file, "utf8");
    assert.ok(!afterText.includes("SyntheticPemBody"));
    assert.ok(!afterText.includes("BEGIN OPENSSH PRIVATE KEY"));
    assert.ok(afterText.includes("[REDACTED:private-key-pem:short]"));
    assert.equal(runAudit({ paths: [dir], cwd: dir }).summary.totalFindings, 0);
  });
});

test("hook-filter handles empty stdin, malformed JSON, and auto harness/stage detection", () => {
  // Empty stdin -> exit 0
  const emptyRes = spawnSync(process.execPath, [CLI_PATH, "hook-filter", "--stage", "pre"], {
    input: "",
    encoding: "utf8",
  });
  assert.equal(emptyRes.status, 0);

  // Malformed JSON on pre -> fail closed exit 2, fixed stderr without echoing raw input
  const badPre = spawnSync(process.execPath, [CLI_PATH, "hook-filter", "--stage", "pre"], {
    input: "{SECRET_SNIPPET_NOT_ECHOED",
    encoding: "utf8",
  });
  assert.equal(badPre.status, 2);
  assert.equal(badPre.stderr, "leakveil hook-filter: invalid JSON payload on stdin\n");
  assert.ok(!badPre.stderr.includes("SECRET_SNIPPET_NOT_ECHOED"));

  // Malformed JSON on post -> non-blocking exit 0
  const badPost = spawnSync(process.execPath, [CLI_PATH, "hook-filter", "--stage", "post"], {
    input: "{not-json",
    encoding: "utf8",
  });
  assert.equal(badPost.status, 0);

  // Auto-detect Gemini BeforeTool
  const autoGemini = evaluateHookPayload({
    hook_event_name: "BeforeTool",
    tool_name: "read_file",
    tool_input: { path: ".dev.vars" },
  });
  assert.equal(autoGemini.harness, "gemini");
  assert.equal(autoGemini.stage, "pre");
  assert.equal(autoGemini.exitCode, 2);

  // Auto-detect Cursor preToolUse
  const autoCursor = evaluateHookPayload({
    hook_event_name: "preToolUse",
    tool_name: "Bash",
    tool_input: { command: "cat .env" },
  });
  assert.equal(autoCursor.harness, "cursor");
  assert.equal(autoCursor.stdoutJson?.permission, "deny");
  assert.equal(typeof autoCursor.stdoutJson?.user_message, "string");
  assert.equal(typeof autoCursor.stdoutJson?.agent_message, "string");
  assert.equal(autoCursor.exitCode, 2);
});

test("hook-filter catches redirections, subshells, and git show on secret files", () => {
  for (const cmd of [
    "wc -c < .env",
    "grep TOKEN <.dev.vars",
    "echo $(cat .env)",
    "echo `cat .env.local`",
    "git show HEAD:.env",
    "powershell -Command \"Get-Content deploy\\.env\"",
  ]) {
    assert.ok(detectBlockedShellTarget(cmd), `Expected shell bypass to be blocked: ${cmd}`);
  }
});

test("hook-filter post-tool passes clean output through with exit 0 and empty stdout", () => {
  const cleanPost = spawnSync(
    process.execPath,
    [CLI_PATH, "hook-filter", "--harness", "claude", "--stage", "post"],
    {
      input: JSON.stringify({
        hook_event_name: "PostToolUse",
        tool_name: "Bash",
        tool_response: "All 42 unit tests passed in 120ms.",
      }),
      encoding: "utf8",
    }
  );
  assert.equal(cleanPost.status, 0);
  assert.equal(cleanPost.stdout, "");
  assert.equal(cleanPost.stderr, "");
});

test("guard --write creates codex, gemini, and cursor config files cleanly", () => {
  withTempDir((dir) => {
    const res = runGuard("all", { dir, write: true });
    assert.equal(res.written, true);
    assert.equal(res.items.length, 4);

    assert.ok(fs.existsSync(path.join(dir, ".claude", "settings.json")));
    assert.ok(fs.existsSync(path.join(dir, ".codex", "hooks.json")));
    assert.ok(fs.existsSync(path.join(dir, ".gemini", "settings.json")));
    assert.ok(fs.existsSync(path.join(dir, ".cursor", "hooks.json")));

    const geminiCfg = JSON.parse(fs.readFileSync(path.join(dir, ".gemini", "settings.json"), "utf8"));
    assert.ok(Array.isArray(geminiCfg.hooks.BeforeTool));
    assert.ok(Array.isArray(geminiCfg.hooks.AfterTool));

    const codexCfg = JSON.parse(fs.readFileSync(path.join(dir, ".codex", "hooks.json"), "utf8"));
    assert.equal(codexCfg.lastVerified, "2026-12-25");
  });
});

test("CLI --version, --help, subcommand help, and invalid argument exit codes work properly", () => {
  const ver = spawnSync(process.execPath, [CLI_PATH, "--version"], { encoding: "utf8" });
  assert.equal(ver.status, 0);
  assert.equal(ver.stdout.trim(), "0.1.1");

  const help = spawnSync(process.execPath, [CLI_PATH, "--help"], { encoding: "utf8" });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /leakveil audit/);

  for (const sub of ["audit", "keys", "guard", "hook-filter", "scrub", "demo"]) {
    const subHelp = spawnSync(process.execPath, [CLI_PATH, sub, "--help"], { encoding: "utf8" });
    assert.equal(subHelp.status, 0, `${sub} --help failed`);
    if (sub === "scrub") {
      assert.match(subHelp.stdout, /Close the active coding-agent session before running/i);
      assert.match(subHelp.stdout, /--force/);
    }
  }

  const unknown = spawnSync(process.execPath, [CLI_PATH, "not-a-command"], { encoding: "utf8" });
  assert.equal(unknown.status, 2);

  const badFmt = spawnSync(process.execPath, [CLI_PATH, "audit", "--format", "xml"], {
    encoding: "utf8",
  });
  assert.equal(badFmt.status, 2);
});

test("non-SQLite CLI commands never load node:sqlite (prevents Node 22 ExperimentalWarning on stderr)", () => {
  for (const args of [
    ["--version"],
    ["guard", "claude"],
    ["hook-filter", "--harness", "claude", "--stage", "post"],
  ]) {
    const proc = spawnSync(
      process.execPath,
      ["--no-experimental-sqlite", CLI_PATH, ...args],
      {
        input: args[0] === "hook-filter"
          ? JSON.stringify({ hook_event_name: "PostToolUse", tool_name: "Bash", tool_response: "ok" })
          : undefined,
        encoding: "utf8",
      }
    );
    assert.equal(proc.status, 0, `Command ${args.join(" ")} failed with --no-experimental-sqlite: ${proc.stderr}`);
    assert.equal(proc.stderr, "", `Unexpected stderr for ${args.join(" ")}: ${proc.stderr}`);
  }
});

test("repository enforces zero runtime dependencies and 100% offline source invariants", () => {
  const pkg = JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf8"));
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.license, "MIT");
  assert.equal(pkg.engines.node, ">=22.13.0");

  const srcDir = path.resolve("src");
  for (const name of fs.readdirSync(srcDir)) {
    if (!name.endsWith(".ts")) continue;
    const content = fs.readFileSync(path.join(srcDir, name), "utf8");
    assert.ok(
      !/from\s+["']node:https?["']/.test(content),
      `${name} must not import node:http/node:https`
    );
    assert.ok(!/\bfetch\s*\(/.test(content), `${name} must not invoke fetch()`);
    const localHomePrefix = ["", "Users", ""].join("/");
    assert.ok(!content.includes(localHomePrefix), `${name} must not contain local home paths`);
  }
});
