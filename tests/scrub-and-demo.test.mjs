import test, { mock } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { scrubJsonlFile, runAudit } from "../dist/index.js";

const CLI_PATH = path.resolve("dist/cli.js");

function ageFile(filePath, ageSeconds = 120) {
  const past = new Date(Date.now() - ageSeconds * 1000);
  fs.utimesSync(filePath, past, past);
}

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "leakveil-scrub-test-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("scrub is strictly dry-run by default and never touches disk without --apply", () => {
  withTempDir((dir) => {
    const file = path.join(dir, "session.jsonl");
    const fakeKey = ["sk", "proj", "ScrubDryRun9xK2mP7qR4vL8nW3zB6yC5dF"].join("-");
    const original = [
      JSON.stringify({ id: 1, msg: "hello" }),
      JSON.stringify({ id: 2, msg: `OPENAI_API_KEY=${fakeKey}` }),
      JSON.stringify({ id: 3, msg: "done" }),
      "",
    ].join("\n");
    fs.writeFileSync(file, original, "utf8");

    const res = scrubJsonlFile(file, { apply: false, cwd: dir });
    assert.equal(res.applied, false);
    assert.equal(res.totalLines, 3);
    assert.equal(res.affectedLines, 1);
    assert.equal(res.totalRedactions, 1);
    assert.equal(res.backupPath, null);

    // Original file is byte-for-byte unchanged and no extra backup files exist
    assert.equal(fs.readFileSync(file, "utf8"), original);
    assert.deepEqual(fs.readdirSync(dir), ["session.jsonl"]);
  });
});

test("scrub explicitly refuses SQLite files, WAL sidecars, and SQLite binaries disguised as .jsonl", () => {
  withTempDir((dir) => {
    const dbFile = path.join(dir, "state.sqlite");
    const db = new DatabaseSync(dbFile);
    try {
      db.exec("PRAGMA journal_mode=WAL; CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('a');");
    } finally {
      db.close();
    }

    const dbBytesBefore = fs.readFileSync(dbFile);

    // 1. Direct .sqlite refusal
    assert.throws(() => scrubJsonlFile(dbFile, { apply: true }), /Refusing to mutate SQLite\/WAL/);

    // 2. WAL file refusal
    const walFile = path.join(dir, "state.sqlite-wal");
    fs.writeFileSync(walFile, Buffer.from([0x37, 0x7f, 0x06, 0x82, 0x00, 0x00]));
    assert.throws(() => scrubJsonlFile(walFile, { apply: true }), /Refusing to mutate SQLite\/WAL/);

    // 3. SQLite binary renamed to .jsonl MUST still be caught via magic header
    const disguised = path.join(dir, "disguised.jsonl");
    fs.copyFileSync(dbFile, disguised);
    assert.throws(
      () => scrubJsonlFile(disguised, { apply: true }),
      /Refusing to mutate SQLite\/WAL/
    );

    // 4. CLI exit code 2 on SQLite refusal
    const proc = spawnSync(process.execPath, [CLI_PATH, "scrub", dbFile, "--apply"], {
      encoding: "utf8",
    });
    assert.equal(proc.status, 2);
    assert.match(proc.stderr, /SQLite\/WAL/);

    // DB bytes untouched
    assert.ok(fs.readFileSync(dbFile).equals(dbBytesBefore));
  });
});

test("scrub --apply creates 0600 backup, preserves JSON & line count parity, and leaves 0 audit leaks", () => {
  withTempDir((dir) => {
    const file = path.join(dir, "claude.jsonl");
    const backupDir = path.join(dir, "backups");
    const fakeAnthropic = ["sk", "ant", "api03", "ScrubApply8mN4pQ7rS2tU9vW3xY1zA"].join("-");
    const fakeShort = ["q7#Kp", "3!mR9", "xL2n"].join("");

    const line1 = JSON.stringify({ role: "user", text: "unchanged line 1" });
    const line2 = JSON.stringify({
      role: "tool",
      text: `ANTHROPIC_API_KEY=${fakeAnthropic}\nAPP_SECRET=${fakeShort}`,
    });
    const line3 = JSON.stringify({ role: "assistant", text: "unchanged line 3" });
    const original = `${line1}\n${line2}\n${line3}\n`;
    fs.writeFileSync(file, original, "utf8");
    ageFile(file);

    const res = scrubJsonlFile(file, { apply: true, backupDir, cwd: dir });
    assert.equal(res.applied, true);
    assert.equal(res.totalLines, 3);
    assert.equal(res.affectedLines, 1);
    assert.equal(res.totalRedactions, 2);
    assert.ok(res.backupPath);
    assert.ok(res.backupPath.endsWith(".jsonl.leakveil-backup"));
    assert.ok(!res.backupPath.endsWith(".jsonl"));
    assert.equal(res.backupMode, "0600");

    // Verify backup permissions are strictly 0600 on POSIX
    if (process.platform !== "win32") {
      const mode = fs.statSync(res.backupPath).mode & 0o777;
      assert.equal(mode, 0o600);
    }
    assert.equal(fs.readFileSync(res.backupPath, "utf8"), original);

    // Verify scrubbed target file: exact line count, untouched lines verbatim, valid JSON, zero leaks
    const scrubbedContent = fs.readFileSync(file, "utf8");
    const lines = scrubbedContent.trimEnd().split("\n");
    assert.equal(lines.length, 3);
    assert.equal(lines[0], line1);
    assert.equal(lines[2], line3);
    assert.doesNotThrow(() => lines.forEach((l) => JSON.parse(l)));
    assert.ok(!scrubbedContent.includes(fakeAnthropic));
    assert.ok(!scrubbedContent.includes(fakeShort));
    assert.match(lines[1], /\[REDACTED:anthropic-api-key:/);
    assert.match(lines[1], /\[REDACTED:env-high-entropy:short\]/);

    // Re-auditing scrubbed file AND directory (including backup) MUST yield 0 findings
    const reaudit = runAudit({ paths: [dir], cwd: dir });
    assert.equal(reaudit.summary.totalFindings, 0);
  });
});

test("scrub refuses malformed JSONL without touching disk and leaves clean JSONL untouched on --apply", () => {
  withTempDir((dir) => {
    const broken = path.join(dir, "broken.jsonl");
    fs.writeFileSync(broken, '{"ok":true}\nnot valid json\n', "utf8");
    ageFile(broken);
    assert.throws(() => scrubJsonlFile(broken, { apply: true }), /line 2 is not valid JSON/);

    const clean = path.join(dir, "clean.jsonl");
    const cleanText = '{"ok":true}\n{"msg":"clean"}\n';
    fs.writeFileSync(clean, cleanText, "utf8");
    ageFile(clean);
    const res = scrubJsonlFile(clean, { apply: true });
    assert.equal(res.applied, false);
    assert.equal(res.backupPath, null);
    assert.equal(fs.readFileSync(clean, "utf8"), cleanText);
  });
});

test("scrub handles mixed provider + JSON key-value secrets and UTF-8 BOM JSONL without failing post-verification", () => {
  withTempDir((dir) => {
    const file = path.join(dir, "bom-mixed.jsonl");
    const oai = ["sk", "proj", "ScrubMix9xK2mP7qR4vL8nW3zB6yC5dF1gH"].join("-");
    const cfTok = ["CfScrubMix9xK2mP7qR4vL8nW3zB6yC5dF1gH0j"].join("");
    const jwtSec = ["x9K!mP", "2$vL8qR5nW"].join("");

    const original =
      "\uFEFF" +
      JSON.stringify({ openai: oai, cloudflareApiToken: cfTok, JWT_SECRET: jwtSec }) +
      "\n";
    fs.writeFileSync(file, original, "utf8");
    ageFile(file);

    const res = scrubJsonlFile(file, { apply: true, cwd: dir });
    assert.equal(res.applied, true);
    assert.equal(res.totalRedactions, 3);
    assert.ok(res.backupPath);
    assert.ok(res.backupPath.endsWith(".jsonl.leakveil-backup"));
    assert.equal(fs.readFileSync(res.backupPath, "utf8"), original);

    const scrubbed = fs.readFileSync(file, "utf8");
    assert.ok(!scrubbed.includes(oai));
    assert.ok(!scrubbed.includes(cfTok));
    assert.ok(!scrubbed.includes(jwtSec));
    // Auditing entire directory ignores `.jsonl.leakveil-backup` and finds 0 leaks
    assert.equal(runAudit({ paths: [dir], cwd: dir }).summary.totalFindings, 0);
  });
});

test("scrub refuses --apply on recently modified (< 60s) JSONL unless --force is passed", () => {
  withTempDir((dir) => {
    const file = path.join(dir, "active-session.jsonl");
    const fakeKey = ["sk", "proj", "RecentGuard9xK2mP7qR4vL8nW3zB6yC5dF"].join("-");
    const original = JSON.stringify({ role: "tool", content: fakeKey }) + "\n";
    fs.writeFileSync(file, original, "utf8");

    // Dry-run still succeeds on a freshly modified file
    const dryRes = scrubJsonlFile(file, { apply: false, cwd: dir });
    assert.equal(dryRes.applied, false);
    assert.equal(dryRes.totalRedactions, 1);

    // Programmatic --apply without force refuses and touches nothing
    assert.throws(
      () => scrubJsonlFile(file, { apply: true, cwd: dir }),
      /active-session guard/i
    );
    assert.equal(fs.readFileSync(file, "utf8"), original);
    assert.deepEqual(fs.readdirSync(dir), ["active-session.jsonl"]);

    // CLI --apply without --force exits with code 2 and advises closing active session
    const blockedCli = spawnSync(process.execPath, [CLI_PATH, "scrub", file, "--apply"], {
      encoding: "utf8",
    });
    assert.equal(blockedCli.status, 2);
    assert.match(blockedCli.stderr, /Close the active coding-agent session/i);
    assert.match(blockedCli.stderr, /--force/);

    // CLI --apply --force overrides the 60s window cleanly
    const forcedCli = spawnSync(
      process.execPath,
      [CLI_PATH, "scrub", file, "--apply", "--force", "--format", "json"],
      { encoding: "utf8" }
    );
    assert.equal(forcedCli.status, 0, `forced scrub failed: ${forcedCli.stderr}`);
    const forcedJson = JSON.parse(forcedCli.stdout);
    assert.equal(forcedJson.applied, true);
    assert.ok(forcedJson.backupPath.endsWith(".jsonl.leakveil-backup"));
    assert.ok(!fs.readFileSync(file, "utf8").includes(fakeKey));
  });
});

test("scrub aborts cleanly if target file changes concurrently before rename (size/mtimeMs or ino)", () => {
  withTempDir((dir) => {
    const fakeKey = ["sk", "proj", "Concurrent9xK2mP7qR4vL8nW3zB6yC5dF1"].join("-");

    // Case 1: Concurrent append changes size & mtimeMs before commit
    const file1 = path.join(dir, "concurrent-append.jsonl");
    const original1 = JSON.stringify({ id: 1, secret: fakeKey }) + "\n";
    fs.writeFileSync(file1, original1, "utf8");
    ageFile(file1);

    const appendedLine = JSON.stringify({ id: 2, msg: "new live agent turn" }) + "\n";
    let mutated1 = false;
    const realFsync1 = fs.fsyncSync.bind(fs);
    const fsyncMock1 = mock.method(fs, "fsyncSync", (fd) => {
      realFsync1(fd);
      if (!mutated1) {
        mutated1 = true;
        fs.appendFileSync(file1, appendedLine, "utf8");
      }
    });
    try {
      assert.throws(
        () => scrubJsonlFile(file1, { apply: true, cwd: dir }),
        /modified concurrently/i
      );
    } finally {
      fsyncMock1.mock.restore();
    }
    assert.equal(fs.readFileSync(file1, "utf8"), original1 + appendedLine);
    assert.deepEqual(
      fs.readdirSync(dir).filter((f) => f.includes("leakveil")),
      []
    );

    // Case 2: Concurrent atomic replacement changes inode even with identical size and mtimeMs
    const file2 = path.join(dir, "concurrent-inode.jsonl");
    const original2 = JSON.stringify({ id: 1, secret: fakeKey, tag: "A" }) + "\n";
    const swapped2 = JSON.stringify({ id: 1, secret: fakeKey, tag: "B" }) + "\n";
    assert.equal(Buffer.byteLength(original2), Buffer.byteLength(swapped2));
    fs.writeFileSync(file2, original2, "utf8");
    ageFile(file2);
    const statBefore2 = fs.lstatSync(file2);

    let fsyncCount2 = 0;
    const realFsync2 = fs.fsyncSync.bind(fs);
    const fsyncMock2 = mock.method(fs, "fsyncSync", (fd) => {
      realFsync2(fd);
      fsyncCount2++;
      // Trigger after the 2nd fsync (backup created, immediately before rename) to verify BOTH temp & backup cleanup
      if (fsyncCount2 === 2) {
        const swapTmp = path.join(dir, "swap-replacement.tmp");
        fs.writeFileSync(swapTmp, swapped2, "utf8");
        fs.utimesSync(swapTmp, statBefore2.atime, statBefore2.mtime);
        fs.renameSync(swapTmp, file2);
      }
    });
    try {
      assert.throws(
        () => scrubJsonlFile(file2, { apply: true, cwd: dir }),
        /modified concurrently/i
      );
    } finally {
      fsyncMock2.mock.restore();
    }
    assert.equal(fs.readFileSync(file2, "utf8"), swapped2);
    assert.deepEqual(
      fs.readdirSync(dir).filter((f) => f.includes("leakveil")),
      []
    );
  });
});

test("scrub patches secrets losslessly in place without corrupting >MAX_SAFE_INTEGER integers or dropping __proto__ keys", () => {
  withTempDir((dir) => {
    const file = path.join(dir, "lossless.jsonl");
    const fakeKey = ["sk", "proj", "LosslessPatch9xK2mP7qR4vL8nW3zB6yC5"].join("-");
    const jwtSec = ["x9K!mP", "2$vL8qR5nW"].join("");
    const protoSec = ["ghp", "ProtoSecret7aB2cD4eF6gH8iJ0kL2mN4oP"].join("_");

    // Raw JSON lines with exact >MAX_SAFE_INTEGER integers and "__proto__" keys alongside secrets
    const line1 =
      `{"bigId": 12345678901234567890, "__proto__": {"keep": true, "nestedBig": 98765432109876543210}, "apiKey": "${fakeKey}", "JWT_SECRET": "${jwtSec}"}`;
    const line2 =
      `{"unchangedBig": 12345678901234567890, "__proto__": {"token": "${protoSec}"}, "note": "ok"}`;
    const original = `${line1}\n${line2}\n`;
    fs.writeFileSync(file, original, "utf8");
    ageFile(file);

    const res = scrubJsonlFile(file, { apply: true, cwd: dir });
    assert.equal(res.applied, true);
    assert.equal(res.affectedLines, 2);
    assert.equal(res.totalRedactions, 3);

    const scrubbedRaw = fs.readFileSync(file, "utf8");
    const outLines = scrubbedRaw.trimEnd().split("\n");
    assert.equal(outLines.length, 2);

    // Exact large integer literals survive byte-for-byte (NOT rounded to 12345678901234567000)
    assert.ok(outLines[0].includes("12345678901234567890"));
    assert.ok(outLines[0].includes("98765432109876543210"));
    assert.ok(outLines[1].includes("12345678901234567890"));

    // Exact "__proto__" keys survive byte-for-byte on both lines
    assert.ok(outLines[0].includes('"__proto__": {"keep": true, "nestedBig": 98765432109876543210}'));
    assert.ok(outLines[1].includes('"__proto__": {"token": "[REDACTED:github-token:'));

    // Every line parses as valid JSON and retains "__proto__" as own property
    const parsed0 = JSON.parse(outLines[0]);
    const parsed1 = JSON.parse(outLines[1]);
    assert.equal(Object.prototype.hasOwnProperty.call(parsed0, "__proto__"), true);
    assert.equal(Object.prototype.hasOwnProperty.call(parsed1, "__proto__"), true);

    // Zero raw secrets survive anywhere and re-audit is completely clean
    assert.ok(!scrubbedRaw.includes(fakeKey));
    assert.ok(!scrubbedRaw.includes(jwtSec));
    assert.ok(!scrubbedRaw.includes(protoSec));
    assert.match(outLines[0], /\[REDACTED:env-high-entropy:short\]/);
    assert.equal(runAudit({ paths: [dir], cwd: dir }).summary.totalFindings, 0);
  });
});

test("scrub handles compound sensitive-key tokens, DB URIs, mixed EOLs, duplicate/unicode keys, future mtime, and cleans up partial backup on write failure", () => {
  withTempDir((dir) => {
    const oai = ["sk", "proj", "CompoundTest9xK2mP7qR4vL8nW3zB6yC5dF1"].join("-");
    const dbPass = ["DbP@ss", "8mK2qR"].join("");
    const shortSec = ["x9K!mP", "2$vL8qR5nW"].join("");

    // 1. Compound sensitive-key + embedded token/DB URI + duplicate/unicode keys + mixed EOLs + emoji
    const file = path.join(dir, "compound.jsonl");
    const line1 = JSON.stringify({
      AUTH_TOKEN: `token=${oai}`,
      JWT_SECRET: `abc9X!2-${oai}`,
      DATABASE_SECRET: `postgres://admin:${dbPass}@db.internal:5432/prod`,
    });
    const line2 =
      `{"emoji":"🔐","\\u004aWT_SECRET":"${shortSec}","JWT_SECRET":"${shortSec}","big":12345678901234567890}`;
    const line3 = `{"unchanged":12345678901234567890}`;
    fs.writeFileSync(file, `${line1}\r\n${line2}\n${line3}\n`, "utf8");
    ageFile(file);

    const res = scrubJsonlFile(file, { apply: true, cwd: dir });
    assert.equal(res.applied, true);
    assert.equal(res.affectedLines, 2);
    const out = fs.readFileSync(file, "utf8");
    assert.ok(!out.includes(oai));
    assert.ok(!out.includes("abc9X!2-"));
    assert.ok(!out.includes(dbPass));
    assert.ok(!out.includes(shortSec));
    assert.ok(out.includes("12345678901234567890"));
    assert.ok(out.includes(`\r\n{"emoji":"🔐"`), "CRLF on line 1 should be preserved");
    assert.ok(out.endsWith(`\n${line3}\n`), "LF on untouched lines should stay byte-identical");
    assert.equal(runAudit({ paths: [dir], cwd: dir }).summary.totalFindings, 0);

    // 2. Future mtime (clock skew) must be refused without --force
    const futureFile = path.join(dir, "future.jsonl");
    fs.writeFileSync(futureFile, JSON.stringify({ token: oai }) + "\n", "utf8");
    const future = new Date(Date.now() + 300_000);
    fs.utimesSync(futureFile, future, future);
    assert.throws(
      () => scrubJsonlFile(futureFile, { apply: true, cwd: dir }),
      /modified in the future/i
    );

    // 3. Mid-write backup failure must immediately unlink partial unredacted backup AND temp file
    const failDir = path.join(dir, "fail-case");
    fs.mkdirSync(failDir, { recursive: true });
    const failFile = path.join(failDir, "diskfull.jsonl");
    const failOriginal = JSON.stringify({ secret: oai }) + "\n";
    fs.writeFileSync(failFile, failOriginal, "utf8");
    ageFile(failFile);

    let fsyncCalls = 0;
    const realFsync = fs.fsyncSync.bind(fs);
    const fsyncMock = mock.method(fs, "fsyncSync", (fd) => {
      fsyncCalls++;
      if (fsyncCalls === 2) {
        // Fail during backup fsync (after backup file was created and written)
        throw new Error("ENOSPC: simulated disk full");
      }
      realFsync(fd);
    });
    try {
      assert.throws(
        () => scrubJsonlFile(failFile, { apply: true, cwd: failDir }),
        /ENOSPC/
      );
    } finally {
      fsyncMock.mock.restore();
    }
    assert.equal(fs.readFileSync(failFile, "utf8"), failOriginal);
    assert.deepEqual(fs.readdirSync(failDir), ["diskfull.jsonl"]);
  });
});

test("end-to-end `leakveil demo` CLI runs offline in under 2s, leaks no raw secrets, and cleans up temp sandbox", () => {
  const beforeTmp = new Set(
    fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith("leakveil-demo-"))
  );

  const t0 = Date.now();
  const proc = spawnSync(process.execPath, [CLI_PATH, "demo"], { encoding: "utf8" });
  const elapsed = Date.now() - t0;

  assert.equal(proc.status, 0, `demo failed: ${proc.stderr}`);
  assert.ok(elapsed < 2000, `demo took ${elapsed}ms (expected < 2000ms)`);

  assert.match(proc.stdout, /Safe \.env Inspection/);
  assert.match(proc.stdout, /Read-Only 4-Harness Transcript Audit/);
  assert.match(proc.stdout, /Cross-Harness Hook Protection/);
  assert.match(proc.stdout, /Opt-In JSONL Scrubber/);
  assert.match(proc.stdout, /SQLite protection check: Refusing to mutate SQLite\/WAL/);
  assert.match(proc.stdout, /Provider Key-Rotation Checklist:/);

  // Confirm none of the synthetic demo raw secrets were printed anywhere
  assert.ok(!proc.stdout.includes("SyntheticDemoKey"));
  assert.ok(!proc.stdout.includes("SyntheticDemoAnthropic"));
  assert.ok(!proc.stdout.includes("SyDemoFake"));
  assert.ok(!proc.stdout.includes("SyntheticDemoToken"));
  assert.ok(!proc.stdout.includes("k9#Xm2!pQ7vR4n"));
  assert.ok(!proc.stdout.includes("DbP@ss8mK2qR"));

  // Confirm temporary sandbox was deleted cleanly
  const afterTmp = fs
    .readdirSync(os.tmpdir())
    .filter((n) => n.startsWith("leakveil-demo-") && !beforeTmp.has(n));
  assert.deepEqual(afterTmp, []);
});
