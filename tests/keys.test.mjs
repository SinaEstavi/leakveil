import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { inspectEnvFiles, formatKeysText, parseEnvContent } from "../dist/index.js";

const CLI_PATH = path.resolve("dist/cli.js");

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "leakveil-keys-test-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("leakveil keys classifies shapes, buckets, and .env.example diffs accurately", () => {
  withTempDir((dir) => {
    const fakeKey = ["sk", "proj", "KeysTestSynth9xK2mP7qR4vL8nW3zB6yC5dF1"].join("-");
    const fakeJwt = [
      "eyJhbGciOiJIUzI1NiJ9",
      "eyJzdWIiOiJ0ZXN0LXVzZXIifQ",
      "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    ].join(".");
    const sharedPlaceholder = ["SharedExampleVal", "9xK2mP7qR4vL8nW3"].join("_");

    fs.writeFileSync(
      path.join(dir, ".env.example"),
      [
        "OPENAI_API_KEY=replace_me",
        `SHARED_SECRET=${sharedPlaceholder}`,
        "MISSING_REQUIRED_KEY=replace_me",
        "PORT=3000",
        "",
      ].join("\n"),
      "utf8"
    );

    const dbUri = ["postgres://", "u", ":", "FakeDbVal99", "@db.local:5432/app"].join("");
    fs.writeFileSync(
      path.join(dir, ".env"),
      [
        `export OPENAI_API_KEY="${fakeKey}"`,
        `SHARED_SECRET=${sharedPlaceholder}`,
        `AUTH_JWT=${fakeJwt}`,
        `DATABASE_URL=${dbUri}`,
        `PORT=8080 # inline comment`,
        `ENABLE_CACHE=true`,
        `JSON_CONFIG={"region":"eu-west"}`,
        `EMPTY_VAR=`,
        `EXTRA_SECRET=x9Kp2mQ7vR4n`,
        "",
      ].join("\n"),
      "utf8"
    );

    const report = inspectEnvFiles([".env"], { cwd: dir });
    assert.equal(report.files.length, 1);
    const file = report.files[0];
    assert.equal(file.totalKeys, 9);
    assert.equal(file.setKeys, 8);
    assert.equal(file.emptyKeys, 1);

    const byName = new Map(file.keys.map((k) => [k.name, k]));
    assert.equal(byName.get("OPENAI_API_KEY")?.shape, "key-like");
    assert.equal(byName.get("AUTH_JWT")?.shape, "jwt");
    assert.equal(byName.get("DATABASE_URL")?.shape, "url");
    assert.equal(byName.get("PORT")?.shape, "numeric");
    assert.equal(byName.get("ENABLE_CACHE")?.shape, "boolean");
    assert.equal(byName.get("JSON_CONFIG")?.shape, "json");
    assert.equal(byName.get("EMPTY_VAR")?.status, "empty");
    assert.equal(byName.get("EMPTY_VAR")?.lengthBucket, "0B");
    assert.equal(byName.get("SHARED_SECRET")?.matchesExample, true);
    assert.equal(byName.get("OPENAI_API_KEY")?.matchesExample, false);

    assert.deepEqual(report.comparison.missingFromEnv, ["MISSING_REQUIRED_KEY"]);
    assert.ok(report.comparison.extraInEnv.includes("EXTRA_SECRET"));
    assert.ok(report.comparison.extraInEnv.includes("AUTH_JWT"));
  });
});

test("leakveil keys NEVER leaks ANY 4-char substring of ANY .env value in text or JSON CLI output", () => {
  withTempDir((dir) => {
    const secrets = [
      ["Z9qW", "7xM2", "pL5n", "V8kR"].join(""),
      ["sk", "ant", "api03", "Q7wE9rT2yU4iO6pA8sD0fG2hJ4kL6zX8cV"].join("-"),
      ["DbUniq", "Pass84", "91XyZq"].join(""),
      ["Short", "91Qz"].join(""),
      ["MultiLine", "SecretVal", "77Kp3m"].join("\n"),
    ];

    const dbUri = ["postgres://", "dbuser", ":", secrets[2], "@db.example:5432/prod"].join("");
    const envFile = path.join(dir, ".dev.vars");
    fs.writeFileSync(
      envFile,
      [
        `SECRET_ONE=${secrets[0]}`,
        `ANTHROPIC_KEY=${secrets[1]}`,
        `DATABASE_URL=${dbUri}`,
        `SHORT_TOKEN=${secrets[3]}`,
        `MULTILINE_KEY="${secrets[4]}"`,
        "",
      ].join("\n"),
      "utf8"
    );

    const textOut = execFileSync(process.execPath, [CLI_PATH, "keys", envFile], {
      cwd: dir,
      encoding: "utf8",
    });
    const jsonOut = execFileSync(
      process.execPath,
      [CLI_PATH, "keys", envFile, "--format", "json"],
      {
        cwd: dir,
        encoding: "utf8",
      }
    );

    const parsed = JSON.parse(jsonOut);
    assert.equal(parsed.files[0].totalKeys, 5);

    const combined = `${textOut}\n${jsonOut}`;
    for (const secret of secrets) {
      const singleLine = secret.replaceAll("\n", "");
      for (let i = 0; i <= singleLine.length - 4; i++) {
        const chunk = singleLine.slice(i, i + 4);
        assert.ok(
          !combined.includes(chunk),
          `leakveil keys leaked 4-char value chunk "${chunk}"!`
        );
      }
    }
  });
});

test("parseEnvContent preserves '=' inside base64 values and handles CRLF", () => {
  const raw = "BASE64_KEY=YWJjZGVmZ2hpamtsbW5vcA==\r\nQUOTED='a=b=c'\r\n# comment\r\n";
  const map = parseEnvContent(raw);
  assert.equal(map.get("BASE64_KEY"), "YWJjZGVmZ2hpamtsbW5vcA==");
  assert.equal(map.get("QUOTED"), "a=b=c");
});

test("leakveil keys handles empty directory cleanly, shows missing template keys, and keeps whitespace values consistent", () => {
  withTempDir((dir) => {
    const emptyReport = inspectEnvFiles([], { cwd: dir });
    assert.equal(emptyReport.files.length, 0);
    assert.match(formatKeysText(emptyReport), /No \.env files found/);

    // With .env.example present and no .env yet, text output should still display missing keys
    fs.writeFileSync(path.join(dir, ".env.example"), "REQUIRED_API_KEY=replace_me\n", "utf8");
    const missingReport = inspectEnvFiles([], { cwd: dir });
    assert.deepEqual(missingReport.comparison.missingFromEnv, ["REQUIRED_API_KEY"]);
    assert.match(formatKeysText(missingReport), /Missing or empty \(1\): REQUIRED_API_KEY/);

    // Whitespace-only quoted value has consistent status="set" and shape="string"
    fs.writeFileSync(path.join(dir, ".env"), 'SPACE_SEP="   "\nEMPTY_KEY=\n', "utf8");
    const wsReport = inspectEnvFiles([".env"], { cwd: dir });
    const byName = new Map(wsReport.files[0].keys.map((k) => [k.name, k]));
    assert.equal(byName.get("SPACE_SEP")?.status, "set");
    assert.equal(byName.get("SPACE_SEP")?.shape, "string");
    assert.equal(byName.get("EMPTY_KEY")?.status, "empty");
    assert.equal(byName.get("EMPTY_KEY")?.shape, "empty");

    assert.throws(() => inspectEnvFiles(["missing.env"], { cwd: dir }), /Env file not found/);
  });
});

test("leakveil keys redacts pasted base64/secret variable names as <suspicious-name #N> with warning and never leaks them", () => {
  withTempDir((dir) => {
    const pastedBase64DoubleEq = ["Zm9vYmFy", "YmF6cXV4", "MTIzNDU2Nzg5MA", "=="].join("");
    const pastedShortBase64DoubleEq = ["c2Vj", "cmV0", "=="].join("");
    const pastedBase64SingleEq = ["dG9rZW4x", "MjM0NTY3", "ODkwMTIzNDU2", "="].join("");
    const pastedProviderKey = ["sk", "proj", "Qx9K2mP7qR4vL8nW3zB6yC5dF1gH0jK="].join("-");

    fs.writeFileSync(
      path.join(dir, ".env.example"),
      "OPENAI_API_KEY=replace_me\nNORMAL_PORT=3000\n",
      "utf8"
    );
    const envPath = path.join(dir, ".env");
    fs.writeFileSync(
      envPath,
      [
        "NORMAL_PORT=8080",
        "EMPTY_TOKEN=",
        "OPENAI_API_KEY=",
        "myCustomConfig=",
        pastedBase64DoubleEq,
        pastedShortBase64DoubleEq,
        pastedBase64SingleEq,
        pastedProviderKey,
        "",
      ].join("\n"),
      "utf8"
    );

    const report = inspectEnvFiles([".env"], { cwd: dir });
    const textOut = formatKeysText(report);
    const jsonOut = JSON.stringify(report, null, 2);

    const cliText = execFileSync(process.execPath, [CLI_PATH, "keys", envPath], {
      cwd: dir,
      encoding: "utf8",
    });
    const cliJson = execFileSync(
      process.execPath,
      [CLI_PATH, "keys", envPath, "--format", "json"],
      {
        cwd: dir,
        encoding: "utf8",
      }
    );

    const names = report.files[0].keys.map((k) => k.name);
    assert.ok(names.includes("NORMAL_PORT"));
    assert.ok(names.includes("EMPTY_TOKEN"));
    assert.ok(names.includes("OPENAI_API_KEY"));
    assert.ok(names.includes("myCustomConfig"));
    assert.ok(names.includes("<suspicious-name #1>"));
    assert.ok(names.includes("<suspicious-name #2>"));
    assert.ok(names.includes("<suspicious-name #3>"));
    assert.ok(names.includes("<suspicious-name #4>"));

    const suspiciousKeys = report.files[0].keys.filter((k) => k.suspiciousName);
    assert.equal(suspiciousKeys.length, 4);
    assert.equal(report.warnings.length, 4);
    assert.match(textOut, /Warnings:/);
    assert.match(textOut, /<suspicious-name #1>/);
    assert.match(textOut, /suspicious variable name redacted/);

    // Verify ZERO 4-char substrings of any pasted token leak into text, JSON, warnings, or extraInEnv
    const combined = `${textOut}\n${jsonOut}\n${cliText}\n${cliJson}`;
    for (const raw of [
      pastedBase64DoubleEq.replace(/=+$/, ""),
      pastedShortBase64DoubleEq.replace(/=+$/, ""),
      pastedBase64SingleEq.replace(/=+$/, ""),
      pastedProviderKey.replace(/=+$/, ""),
    ]) {
      for (let i = 0; i <= raw.length - 4; i++) {
        const chunk = raw.slice(i, i + 4);
        assert.ok(
          !combined.includes(chunk),
          `leakveil keys leaked suspicious variable-name chunk "${chunk}"!`
        );
      }
    }

    // Suspicious placeholder names must not pollute comparison.extraInEnv
    assert.ok(
      report.comparison.extraInEnv.every((k) => !k.startsWith("<suspicious-name")),
      `extraInEnv should exclude suspicious placeholders: ${JSON.stringify(report.comparison.extraInEnv)}`
    );
  });
});

test("leakveil keys catches short/hex/url-safe pasted secrets while preserving normal camelCase/versioned variable names", () => {
  withTempDir((dir) => {
    const pastedTokens = [
      ["dGVzdA", "=="].join(""),
      ["aB3x9K", "=="].join(""),
      ["c2VjcmV0", "MTIzNDU", "="].join(""),
      ["dG9rZW5f", "MTIz", "="].join(""),
      ["ab_cd9e_", "f12345678901234567", "=="].join(""),
      ["A9F3E2C8", "D1B407E5", "="].join(""),
    ];
    const benignLines = [
      "cloudflareApiTokenV2=someval",
      "oauth2ClientSecretV1=someval",
      "awsS3BucketRegion2026=us-east-1",
      "myCustomConfigV2=",
      "base64EncodedCert=",
      "mySqlDbHost=",
      "spring.datasource.password=",
      "app-api-v2-key=",
    ];

    fs.writeFileSync(
      path.join(dir, ".env"),
      [...benignLines, ...pastedTokens, ""].join("\n"),
      "utf8"
    );

    const report = inspectEnvFiles([".env"], { cwd: dir });
    const names = new Set(report.files[0].keys.map((k) => k.name));

    for (const line of benignLines) {
      const varName = line.split("=")[0];
      assert.ok(names.has(varName), `Normal variable name "${varName}" was wrongly redacted!`);
    }

    const suspiciousKeys = report.files[0].keys.filter((k) => k.suspiciousName);
    assert.equal(suspiciousKeys.length, pastedTokens.length);
    assert.equal(report.warnings.length, pastedTokens.length);

    const serialized = `${formatKeysText(report)}\n${JSON.stringify(report)}`;
    for (const tok of pastedTokens) {
      const bare = tok.replace(/=+$/, "");
      assert.ok(!serialized.includes(bare), `Leaked suspicious token "${bare}"!`);
    }
  });
});
