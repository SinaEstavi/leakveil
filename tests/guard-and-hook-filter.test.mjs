import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import {
  runGuard,
  GUARD_LAST_VERIFIED,
  evaluateHookPayload,
  detectBlockedShellTarget,
  isProtectedSecretFile,
} from "../dist/index.js";

const CLI_PATH = path.resolve("dist/cli.js");

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "leakveil-guard-test-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function runHookFilterCli(payload, args = []) {
  return spawnSync(process.execPath, [CLI_PATH, "hook-filter", ...args], {
    input: JSON.stringify(payload),
    encoding: "utf8",
  });
}

test("guard generates dated configs for all 4 harnesses and documents Cursor observational postToolUse", () => {
  withTempDir((dir) => {
    const res = runGuard("all", { dir, write: false });
    assert.equal(res.lastVerified, GUARD_LAST_VERIFIED);
    assert.equal(res.written, false);
    assert.equal(res.items.length, 4);

    // Ensure preview mode did not write any files
    assert.equal(fs.existsSync(path.join(dir, ".claude")), false);
    assert.equal(fs.existsSync(path.join(dir, ".codex")), false);
    assert.equal(fs.existsSync(path.join(dir, ".gemini")), false);
    assert.equal(fs.existsSync(path.join(dir, ".cursor")), false);

    const cursor = res.items.find((i) => i.harness === "cursor");
    assert.ok(cursor);
    assert.equal(cursor.config.hooks.preToolUse[0].failClosed, true);
    assert.match(String(cursor.config._note), /observational only/i);

    const claude = res.items.find((i) => i.harness === "claude");
    assert.ok(claude);
    assert.ok(claude.config.permissions.deny.includes("Read(.env)"));
    assert.ok(claude.config.permissions.deny.includes("Read(.dev.vars)"));
    assert.ok(claude.config.permissions.deny.includes("Read(*.pem)"));
    assert.ok(claude.config.permissions.deny.includes("Edit(**/.env*)"));
    assert.ok(claude.config.permissions.deny.includes("MultiEdit(**/.env*)"));
    assert.ok(claude.config.permissions.deny.includes("Write(**/.env*)"));
    assert.ok(claude.config.permissions.deny.includes("Edit(**/.dev.vars)"));
    assert.ok(claude.config.permissions.deny.includes("MultiEdit(**/.dev.vars)"));
    assert.ok(claude.config.permissions.deny.includes("Write(**/.dev.vars)"));
    assert.ok(claude.notes.some((n) => n.includes("v2.1.121")));
    assert.ok(claude.notes.some((n) => n.includes("v2.1.295")));
    assert.equal(claude.config.hooks.PreToolUse[0].matcher, "Read|Edit|MultiEdit|Write|Bash|PowerShell|Grep|Glob");
    assert.equal(claude.config.hooks.PreToolUse[0].hooks[0].onFailure, "block");
    assert.equal(claude.config.hooks.PostToolUse[0].matcher, "Bash|PowerShell|Read|Grep|WebFetch|mcp__.*");
    assert.equal(claude.config.hooks.PostToolUse[0].hooks[0].onFailure, undefined);
    assert.equal(claude.config.hooks.PostToolUseFailure[0].matcher, "Bash|PowerShell|Read|Grep|WebFetch|mcp__.*");
  });
});

test("guard --write merges cleanly without overwriting existing unrelated settings and is idempotent", () => {
  withTempDir((dir) => {
    const claudeDir = path.join(dir, ".claude");
    fs.mkdirSync(claudeDir, { recursive: true });
    const settingsPath = path.join(claudeDir, "settings.json");

    fs.writeFileSync(
      settingsPath,
      JSON.stringify(
        {
          model: "custom-model",
          permissions: {
            allow: ["Bash(npm test)"],
            deny: ["Read(private.txt)"],
          },
          hooks: {
            PreToolUse: [
              {
                matcher: "Write",
                hooks: [{ type: "command", command: "echo custom-hook" }],
              },
            ],
          },
        },
        null,
        2
      ),
      "utf8"
    );

    runGuard("claude", { dir, write: true });
    runGuard("claude", { dir, write: true }); // second run must be idempotent

    const merged = JSON.parse(fs.readFileSync(settingsPath, "utf8"));
    assert.equal(merged.model, "custom-model");
    assert.deepEqual(merged.permissions.allow, ["Bash(npm test)"]);
    assert.ok(merged.permissions.deny.includes("Read(private.txt)"));
    assert.ok(merged.permissions.deny.includes("Read(.env)"));
    assert.equal(merged.hooks.PreToolUse.length, 2); // 1 custom + 1 leakveil (no duplicates)
    assert.equal(merged.hooks.PostToolUse.length, 1);
  });
});

test("guard --write refuses to overwrite invalid JSON config", () => {
  withTempDir((dir) => {
    fs.mkdirSync(path.join(dir, ".codex"), { recursive: true });
    fs.writeFileSync(path.join(dir, ".codex", "hooks.json"), "{ broken json", "utf8");
    assert.throws(() => runGuard("codex", { dir, write: true }), /invalid JSON/i);
  });
});

test("hook-filter blocks raw .env / .dev.vars / Windows backslash shell reads with exit code 2", () => {
  const blockedCommands = [
    "cat .env",
    "cat .env.local",
    "grep SECRET .dev.vars",
    "rg API_KEY .env.production",
    "Get-Content deploy\\.env",
    "type .\\.dev.vars",
    "bash -c 'cat .env'",
    "leakveil keys .env && cat .env",
    "head -n 20 ./config/server.pem",
    "printenv",
    "echo $OPENAI_API_KEY",
    "python3 -c \"print(open('.env').read())\"",
  ];

  for (const command of blockedCommands) {
    assert.ok(detectBlockedShellTarget(command), `Expected command to be blocked: ${command}`);

    const proc = runHookFilterCli(
      {
        hook_event_name: "PreToolUse",
        tool_name: "Bash",
        tool_input: { command },
      },
      ["--harness", "claude", "--stage", "pre"]
    );
    assert.equal(proc.status, 2, `Expected exit 2 for command: ${command}`);
    assert.match(proc.stderr, /leakveil keys/);
  }
});

test("hook-filter blocks direct Read tool on secret files and allows safe templates & normal code", () => {
  assert.equal(isProtectedSecretFile("deploy\\.env"), true);
  assert.equal(isProtectedSecretFile(".env.example"), false);
  assert.equal(isProtectedSecretFile(".dev.vars.example"), false);

  const blockedRead = evaluateHookPayload(
    {
      hook_event_name: "PreToolUse",
      tool_name: "Read",
      tool_input: { file_path: "/workspace/app/.env.production" },
    },
    { harness: "claude", stage: "pre" }
  );
  assert.equal(blockedRead.action, "block");
  assert.equal(blockedRead.exitCode, 2);

  const allowedCommands = [
    "leakveil keys .env",
    "cat .env.example",
    "grep PORT .env.example",
    "cat README.md",
    "git status",
    "env NODE_ENV=test npm test",
  ];
  for (const cmd of allowedCommands) {
    assert.equal(detectBlockedShellTarget(cmd), null, `Unexpectedly blocked safe command: ${cmd}`);
  }

  const allowedRead = evaluateHookPayload(
    {
      hook_event_name: "PreToolUse",
      tool_name: "Read",
      tool_input: { file_path: "/workspace/app/.env.example" },
    },
    { harness: "claude", stage: "pre" }
  );
  assert.equal(allowedRead.action, "allow");
  assert.equal(allowedRead.exitCode, 0);

  for (const editTool of ["Edit", "MultiEdit", "Write"]) {
    const blockedEdit = evaluateHookPayload(
      {
        hook_event_name: "PreToolUse",
        tool_name: editTool,
        tool_input: { file_path: "/workspace/app/.env" },
      },
      { harness: "claude", stage: "pre" }
    );
    assert.equal(blockedEdit.action, "block", `Expected ${editTool} on .env to be blocked`);
    assert.equal(blockedEdit.exitCode, 2);

    const allowedEdit = evaluateHookPayload(
      {
        hook_event_name: "PreToolUse",
        tool_name: editTool,
        tool_input: { file_path: "/workspace/app/.env.example" },
      },
      { harness: "claude", stage: "pre" }
    );
    assert.equal(allowedEdit.action, "allow", `Expected ${editTool} on .env.example to be allowed`);

    const allowedSourceWithSecretBody = evaluateHookPayload(
      {
        hook_event_name: "PreToolUse",
        tool_name: editTool,
        tool_input: {
          file_path: "/workspace/app/src/app.ts",
          old_string: "const oldVal = '.env'",
          new_string: "const newVal = 'cat .env'",
          content: "export const note = 'never read .env';",
        },
      },
      { harness: "claude", stage: "pre" }
    );
    assert.equal(allowedSourceWithSecretBody.action, "allow", `Expected ${editTool} on src/app.ts to be allowed`);
  }

  // Claude PowerShell pre-tool blocking
  const psBlocked = evaluateHookPayload(
    {
      hook_event_name: "PreToolUse",
      tool_name: "PowerShell",
      tool_input: { command: "Get-Content deploy\\.env" },
    },
    { harness: "claude", stage: "pre" }
  );
  assert.equal(psBlocked.action, "block");
  assert.equal(psBlocked.exitCode, 2);

  // Cursor preToolUse allow emits {"permission":"allow"} for failClosed: true compatibility
  const cursorAllowProc = runHookFilterCli(
    {
      hook_event_name: "preToolUse",
      tool_name: "Bash",
      tool_input: { command: "ls -la" },
    },
    ["--harness", "cursor", "--stage", "pre"]
  );
  assert.equal(cursorAllowProc.status, 0);
  assert.deepEqual(JSON.parse(cursorAllowProc.stdout), { permission: "allow" });
});

test("hook-filter post-tool redacts leaked secrets for Claude, Codex, Gemini, and warns for Cursor", () => {
  const synthKey = ["sk", "proj", "HookPostSynth9xK2mP7qR4vL8nW3zB6yC5dF"].join("-");
  const shortSec = ["p9#Xm", "2!kQ7", "vR4z"].join("");
  const leakyOutput = `API=${synthKey} AND APP_SECRET=${shortSec}`;

  // Claude Code: updatedToolOutput, exit 0
  const claudeProc = runHookFilterCli(
    { hook_event_name: "PostToolUse", tool_name: "Bash", tool_response: leakyOutput },
    ["--harness", "claude", "--stage", "post"]
  );
  assert.equal(claudeProc.status, 0);
  const claudeJson = JSON.parse(claudeProc.stdout);
  assert.match(claudeJson.hookSpecificOutput.updatedToolOutput, /\[REDACTED:openai-api-key:/);
  assert.match(claudeJson.hookSpecificOutput.updatedToolOutput, /\[REDACTED:env-high-entropy:short\]/);
  assert.ok(!claudeProc.stdout.includes(synthKey));
  assert.ok(!claudeProc.stdout.includes(shortSec));

  // Codex CLI: strict { decision, reason } ONLY (additionalProperties: false in Codex schema), exit 0
  const codexProc = runHookFilterCli(
    { hook_event_name: "PostToolUse", tool_name: "shell", tool_output: leakyOutput },
    ["--harness", "codex", "--stage", "post"]
  );
  assert.equal(codexProc.status, 0);
  const codexJson = JSON.parse(codexProc.stdout);
  assert.deepEqual(Object.keys(codexJson).sort(), ["decision", "reason"]);
  assert.equal(codexJson.decision, "block");
  assert.equal(typeof codexJson.reason, "string");
  assert.ok(!("redactedOutput" in codexJson));
  assert.ok(!("findings" in codexJson));
  assert.match(codexJson.reason, /\[REDACTED:openai-api-key:/);
  assert.ok(!codexProc.stdout.includes(synthKey));
  assert.ok(!codexProc.stdout.includes(shortSec));

  // Gemini CLI: decision: "deny", exit 2
  const geminiProc = runHookFilterCli(
    { hook_event_name: "AfterTool", tool_name: "run_shell_command", tool_response: leakyOutput },
    ["--harness", "gemini", "--stage", "post"]
  );
  assert.equal(geminiProc.status, 2);
  const geminiJson = JSON.parse(geminiProc.stdout);
  assert.equal(geminiJson.decision, "deny");
  assert.match(geminiJson.reason, /\[REDACTED:openai-api-key:/);
  assert.ok(!geminiProc.stdout.includes(synthKey));
  assert.ok(!geminiProc.stderr.includes(synthKey));
  assert.ok(!geminiProc.stdout.includes(shortSec));

  // Claude Code PostToolUseFailure: scans `error` field, emits masked additionalContext warning only
  const failProc = runHookFilterCli(
    {
      hook_event_name: "PostToolUseFailure",
      tool_name: "Bash",
      error: `Exit code 1\nOPENAI_API_KEY=${synthKey}`,
    },
    ["--harness", "claude", "--stage", "post"]
  );
  assert.equal(failProc.status, 0);
  const failJson = JSON.parse(failProc.stdout);
  assert.equal(failJson.hookSpecificOutput.hookEventName, "PostToolUseFailure");
  assert.match(failJson.hookSpecificOutput.additionalContext, /PostToolUseFailure cannot replace raw error output/);
  assert.ok(!failProc.stdout.includes(synthKey));
  assert.ok(!failProc.stderr.includes(synthKey));

  // Claude Code PowerShell PostToolUse redaction
  const psPostProc = runHookFilterCli(
    {
      hook_event_name: "PostToolUse",
      tool_name: "PowerShell",
      tool_response: leakyOutput,
    },
    ["--harness", "claude", "--stage", "post"]
  );
  assert.equal(psPostProc.status, 0);
  assert.match(JSON.parse(psPostProc.stdout).hookSpecificOutput.updatedToolOutput, /\[REDACTED:openai-api-key:/);
  assert.ok(!psPostProc.stdout.includes(synthKey));

  // Cursor: strictly { additional_context } only, observational warning for standard tools, exit 0, no raw secrets
  const cursorProc = runHookFilterCli(
    { hook_event_name: "postToolUse", tool_name: "shell", tool_output: leakyOutput },
    ["--harness", "cursor", "--stage", "post"]
  );
  assert.equal(cursorProc.status, 0);
  const cursorJson = JSON.parse(cursorProc.stdout);
  assert.deepEqual(Object.keys(cursorJson), ["additional_context"]);
  assert.match(cursorJson.additional_context, /cannot rewrite standard tool output/i);
  assert.ok(!cursorProc.stdout.includes(synthKey));
  assert.ok(!cursorProc.stderr.includes(synthKey));
});

test("hook-filter blocks wrapper/subshell/redirection/argv bypasses, allows safe commands, and redacts structured multiline PostToolUse objects", () => {
  for (const bypassCmd of [
    "env printenv",
    "sudo env printenv",
    "sudo -u root printenv",
    "env -u PATH",
    "ls $(ls $(cat .env))",
    'wc -c < "my dir/.env"',
    "cat .env{,.local}",
    "git show HEAD:id_rsa",
  ]) {
    assert.ok(
      detectBlockedShellTarget(bypassCmd),
      `Expected bypass command to be blocked: ${bypassCmd}`
    );
  }

  for (const safeCmd of [
    "env leakveil keys .env",
    "echo .env",
    "git show HEAD:.env.example",
  ]) {
    assert.equal(
      detectBlockedShellTarget(safeCmd),
      null,
      `Unexpectedly blocked safe command: ${safeCmd}`
    );
  }

  // Argv array commands (Codex exec_command style)
  for (const cmdArray of [
    ["cat", ".env"],
    ["bash", "-lc", "cat 'my dir/.env'"],
  ]) {
    const decision = evaluateHookPayload(
      {
        hook_event_name: "PreToolUse",
        tool_name: "exec_command",
        tool_input: { cmd: cmdArray },
      },
      { harness: "codex", stage: "pre" }
    );
    assert.equal(decision.action, "block");
    assert.equal(decision.exitCode, 2);
  }

  // Structured PostToolUse object with multiline stdout + JSON key-value secret
  const shortSec = ["k9#Xm", "2!pQ7", "vR4n"].join("");
  const cfTok = ["CfPostHook9xK2mP7qR4vL8nW3zB6yC5dF1gH0j"].join("");
  const postRes = evaluateHookPayload(
    {
      hook_event_name: "PostToolUse",
      tool_name: "Bash",
      tool_response: {
        stdout: `line1\nAPI_KEY=${shortSec}\n`,
        cloudflareApiToken: cfTok,
        interrupted: false,
      },
    },
    { harness: "claude", stage: "post" }
  );
  assert.equal(postRes.action, "redact");
  assert.equal(postRes.findings.length, 2);
  const serialized = JSON.stringify(postRes);
  assert.ok(!serialized.includes(shortSec));
  assert.ok(!serialized.includes(cfTok));
});

test("guard --write preserves unrelated user $comment and co-located custom hooks in same matcher block", () => {
  withTempDir((dir) => {
    const claudeDir = path.join(dir, ".claude");
    fs.mkdirSync(claudeDir, { recursive: true });
    const settingsPath = path.join(claudeDir, "settings.json");

    fs.writeFileSync(
      settingsPath,
      JSON.stringify(
        {
          $comment: "User owned config comment",
          hooks: {
            PreToolUse: [
              {
                matcher: "Read|Bash",
                hooks: [
                  { type: "command", command: "my-custom-auditor" },
                  { type: "command", command: "leakveil hook-filter --harness claude --stage pre" },
                ],
              },
            ],
          },
        },
        null,
        2
      ),
      "utf8"
    );

    runGuard("claude", { dir, write: true });
    const merged = JSON.parse(fs.readFileSync(settingsPath, "utf8"));
    assert.equal(merged.$comment, "User owned config comment");
    const commands = merged.hooks.PreToolUse.flatMap((entry) =>
      entry.hooks.map((h) => h.command)
    );
    assert.ok(commands.includes("my-custom-auditor"));
    assert.equal(
      commands.filter((c) => c.includes("leakveil hook-filter")).length,
      1
    );
  });
});

test("Claude PostToolUse preserves native tool_response shape for structured Bash objects, arrays, and strings", () => {
  const synthKey = ["sk", "proj", "BashShape9xK2mP7qR4vL8nW3zB6yC5dF1gH"].join("-");
  const shortSec = ["q8#Xm", "2!kR7", "vP4z"].join("");
  const ghTok = ["ghp", "McpArrayTok7aB2cD4eF6gH8iJ0kL2mN4oP"].join("_");

  // 1. Structured Bash tool_response object -> updatedToolOutput MUST remain a native object with exact keys
  const bashProc = runHookFilterCli(
    {
      hook_event_name: "PostToolUse",
      tool_name: "Bash",
      tool_response: {
        stdout: `Running check...\nOPENAI_API_KEY=${synthKey}\nAPP_SECRET=${shortSec}\nDone.\n`,
        stderr: "",
        exitCode: 0,
        interrupted: false,
      },
    },
    ["--harness", "claude", "--stage", "post"]
  );
  assert.equal(bashProc.status, 0);
  assert.equal(bashProc.stderr, "");
  assert.ok(!bashProc.stdout.includes(synthKey));
  assert.ok(!bashProc.stdout.includes(shortSec));

  const output = JSON.parse(bashProc.stdout);
  assert.deepEqual(Object.keys(output), ["hookSpecificOutput"]);
  assert.deepEqual(Object.keys(output.hookSpecificOutput), [
    "hookEventName",
    "updatedToolOutput",
  ]);
  assert.equal(output.hookSpecificOutput.hookEventName, "PostToolUse");
  assert.equal(typeof output.hookSpecificOutput.updatedToolOutput, "object");
  assert.notEqual(output.hookSpecificOutput.updatedToolOutput, null);
  assert.equal(Array.isArray(output.hookSpecificOutput.updatedToolOutput), false);
  assert.deepEqual(Object.keys(output.hookSpecificOutput.updatedToolOutput), [
    "stdout",
    "stderr",
    "exitCode",
    "interrupted",
  ]);
  assert.equal(output.hookSpecificOutput.updatedToolOutput.stderr, "");
  assert.equal(output.hookSpecificOutput.updatedToolOutput.exitCode, 0);
  assert.equal(output.hookSpecificOutput.updatedToolOutput.interrupted, false);
  assert.match(
    output.hookSpecificOutput.updatedToolOutput.stdout,
    /^Running check\.\.\.\nOPENAI_API_KEY=\[REDACTED:openai-api-key:\*{4}F1gH:sha256:[0-9a-f]{8}\]\nAPP_SECRET=\[REDACTED:env-high-entropy:short\]\nDone\.\n$/
  );

  // 2. Clean structured Bash object -> passes through with empty stdout
  const cleanBashProc = runHookFilterCli(
    {
      hook_event_name: "PostToolUse",
      tool_name: "Bash",
      tool_response: {
        stdout: "All checks passed.\n",
        stderr: "",
        exitCode: 0,
        interrupted: false,
      },
    },
    ["--harness", "claude", "--stage", "post"]
  );
  assert.equal(cleanBashProc.status, 0);
  assert.equal(cleanBashProc.stdout, "");
  assert.equal(cleanBashProc.stderr, "");

  // 3. Structured Bash object with secret in stderr, null field, and non-zero exitCode
  const stderrDecision = evaluateHookPayload(
    {
      hook_event_name: "PostToolUse",
      tool_name: "Bash",
      tool_response: {
        stdout: "",
        stderr: `Auth failed using ${synthKey}`,
        exitCode: 1,
        interrupted: false,
        returnCodeInterpretation: null,
      },
    },
    { harness: "claude", stage: "post" }
  );
  const stderrUpdated = stderrDecision.stdoutJson.hookSpecificOutput.updatedToolOutput;
  assert.equal(typeof stderrUpdated, "object");
  assert.equal(stderrUpdated.stdout, "");
  assert.equal(stderrUpdated.exitCode, 1);
  assert.equal(stderrUpdated.interrupted, false);
  assert.equal(stderrUpdated.returnCodeInterpretation, null);
  assert.match(stderrUpdated.stderr, /^Auth failed using \[REDACTED:openai-api-key:\*{4}F1gH:sha256:[0-9a-f]{8}\]$/);
  assert.ok(!JSON.stringify(stderrDecision).includes(synthKey));

  // 4. Nested structured object (Read-style response) -> preserves nested shape & numeric fields
  const readDecision = evaluateHookPayload(
    {
      hook_event_name: "PostToolUse",
      tool_name: "Read",
      tool_response: {
        type: "text",
        file: {
          filePath: "/workspace/config.txt",
          content: `TOKEN=${synthKey}`,
          numLines: 1,
          startLine: 1,
          totalLines: 1,
        },
      },
    },
    { harness: "claude", stage: "post" }
  );
  const readUpdated = readDecision.stdoutJson.hookSpecificOutput.updatedToolOutput;
  assert.equal(typeof readUpdated, "object");
  assert.equal(readUpdated.type, "text");
  assert.equal(readUpdated.file.filePath, "/workspace/config.txt");
  assert.equal(readUpdated.file.numLines, 1);
  assert.equal(readUpdated.file.startLine, 1);
  assert.equal(readUpdated.file.totalLines, 1);
  assert.match(readUpdated.file.content, /^TOKEN=\[REDACTED:openai-api-key:\*{4}F1gH:sha256:[0-9a-f]{8}\]$/);
  assert.ok(!JSON.stringify(readDecision).includes(synthKey));

  // 5. Array tool_response (MCP content blocks) -> updatedToolOutput MUST remain a native array
  const arrayProc = runHookFilterCli(
    {
      hook_event_name: "PostToolUse",
      tool_name: "mcp__github__get_file",
      tool_response: [
        { type: "text", text: `GITHUB_TOKEN=${ghTok}` },
        { type: "text", text: "clean metadata" },
      ],
    },
    ["--harness", "claude", "--stage", "post"]
  );
  assert.equal(arrayProc.status, 0);
  assert.ok(!arrayProc.stdout.includes(ghTok));
  const arrayOutput = JSON.parse(arrayProc.stdout);
  assert.equal(Array.isArray(arrayOutput.hookSpecificOutput.updatedToolOutput), true);
  assert.equal(arrayOutput.hookSpecificOutput.updatedToolOutput.length, 2);
  assert.equal(arrayOutput.hookSpecificOutput.updatedToolOutput[0].type, "text");
  assert.match(
    arrayOutput.hookSpecificOutput.updatedToolOutput[0].text,
    /^GITHUB_TOKEN=\[REDACTED:github-token:\*{4}N4oP:sha256:[0-9a-f]{8}\]$/
  );
  assert.deepEqual(arrayOutput.hookSpecificOutput.updatedToolOutput[1], {
    type: "text",
    text: "clean metadata",
  });

  // 6. String tool_response -> updatedToolOutput MUST remain a native string
  const stringProc = runHookFilterCli(
    {
      hook_event_name: "PostToolUse",
      tool_name: "Bash",
      tool_response: `plain output ${synthKey}`,
    },
    ["--harness", "claude", "--stage", "post"]
  );
  assert.equal(stringProc.status, 0);
  assert.ok(!stringProc.stdout.includes(synthKey));
  const stringOutput = JSON.parse(stringProc.stdout);
  assert.equal(typeof stringOutput.hookSpecificOutput.updatedToolOutput, "string");
  assert.match(
    stringOutput.hookSpecificOutput.updatedToolOutput,
    /^plain output \[REDACTED:openai-api-key:\*{4}F1gH:sha256:[0-9a-f]{8}\]$/
  );

  // 7. Structured object containing a literal "__proto__" key does not pollute prototypes and preserves key
  const protoProc = spawnSync(
    process.execPath,
    [CLI_PATH, "hook-filter", "--harness", "claude", "--stage", "post"],
    {
      input: `{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":{"__proto__":{"token":"${synthKey}"},"exitCode":0}}`,
      encoding: "utf8",
    }
  );
  assert.equal(protoProc.status, 0);
  assert.ok(!protoProc.stdout.includes(synthKey));
  const protoOutput = JSON.parse(protoProc.stdout);
  const protoUpdated = protoOutput.hookSpecificOutput.updatedToolOutput;
  assert.equal(typeof protoUpdated, "object");
  assert.equal(Object.prototype.hasOwnProperty.call(protoUpdated, "__proto__"), true);
  assert.equal(protoUpdated.exitCode, 0);
  assert.match(
    protoUpdated["__proto__"].token,
    /^\[REDACTED:openai-api-key:\*{4}F1gH:sha256:[0-9a-f]{8}\]$/
  );

  // 8. Arrays under sensitive keys inherit parentKey without false-positiving on plural metadata keys
  const cfTok = ["CfArrayTok9xK2mP7qR4vL8nW3zB6yC5dF1gH0j"].join("");
  const arrayKeyInput = {
    apiTokens: [shortSec, [shortSec]],
    cloudflareApiToken: [cfTok],
    secretNames: ["STRIPE_WEBHOOK_SECRET", "OPENAI_API_KEY"],
    secretPaths: ["config/app.conf"],
    items: [{ name: "prod", token: shortSec }],
  };
  const arrayKeyDecision = evaluateHookPayload(
    {
      hook_event_name: "PostToolUse",
      tool_name: "mcp__vault__list",
      tool_response: arrayKeyInput,
    },
    { harness: "claude", stage: "post" }
  );
  assert.equal(arrayKeyDecision.action, "redact");
  assert.equal(arrayKeyDecision.findings.length, 4);
  assert.deepEqual(Object.keys(arrayKeyDecision.stdoutJson), ["hookSpecificOutput"]);
  const arrayKeyUpdated = arrayKeyDecision.stdoutJson.hookSpecificOutput.updatedToolOutput;
  assert.deepEqual(arrayKeyUpdated.apiTokens, [
    "[REDACTED:env-high-entropy:short]",
    ["[REDACTED:env-high-entropy:short]"],
  ]);
  assert.match(
    arrayKeyUpdated.cloudflareApiToken[0],
    /^\[REDACTED:cloudflare-api-token:\*{4}gH0j:sha256:[0-9a-f]{8}\]$/
  );
  assert.deepEqual(arrayKeyUpdated.secretNames, ["STRIPE_WEBHOOK_SECRET", "OPENAI_API_KEY"]);
  assert.deepEqual(arrayKeyUpdated.secretPaths, ["config/app.conf"]);
  assert.deepEqual(arrayKeyUpdated.items, [
    { name: "prod", token: "[REDACTED:env-high-entropy:short]" },
  ]);
  // Input object must never be mutated
  assert.equal(arrayKeyInput.apiTokens[0], shortSec);
  assert.ok(!JSON.stringify(arrayKeyDecision).includes(shortSec));
  assert.ok(!JSON.stringify(arrayKeyDecision).includes(cfTok));

  // 9. Colliding redacted object keys preserve both entries via suffix disambiguation
  const shortSec2 = ["k9#Zp", "3!mN8", "wQ5x"].join("");
  const collisionDecision = evaluateHookPayload(
    {
      hook_event_name: "PostToolUse",
      tool_name: "Bash",
      tool_response: {
        [`APP_SECRET=${shortSec}`]: "first",
        [`APP_SECRET=${shortSec2}`]: "second",
      },
    },
    { harness: "claude", stage: "post" }
  );
  const collisionUpdated = collisionDecision.stdoutJson.hookSpecificOutput.updatedToolOutput;
  assert.deepEqual(collisionUpdated, {
    "APP_SECRET=[REDACTED:env-high-entropy:short]": "first",
    "APP_SECRET=[REDACTED:env-high-entropy:short]#2": "second",
  });
  assert.ok(!JSON.stringify(collisionDecision).includes(shortSec));
  assert.ok(!JSON.stringify(collisionDecision).includes(shortSec2));

  // 10. Deeply nested JSON (2500 levels) redacts without stack overflow, and circular objects terminate safely
  const depth = 2500;
  const deepPayloadJson =
    `{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":` +
    "[".repeat(depth) +
    JSON.stringify(`API_KEY=${shortSec}`) +
    "]".repeat(depth) +
    "}";
  const deepProc = spawnSync(
    process.execPath,
    [CLI_PATH, "hook-filter", "--harness", "claude", "--stage", "post"],
    { input: deepPayloadJson, encoding: "utf8" }
  );
  assert.equal(deepProc.status, 0, `Deep JSON failed: ${deepProc.stderr}`);
  assert.equal(deepProc.stderr, "");
  assert.ok(!deepProc.stdout.includes(shortSec));
  assert.match(deepProc.stdout, /\[REDACTED:env-high-entropy:short\]/);

  const circularResp = { stdout: `TOKEN=${synthKey}` };
  circularResp.self = circularResp;
  const circularDecision = evaluateHookPayload(
    {
      hook_event_name: "PostToolUse",
      tool_name: "Bash",
      tool_response: circularResp,
    },
    { harness: "claude", stage: "post" }
  );
  assert.equal(circularDecision.action, "redact");
  assert.equal(circularDecision.stdoutJson.hookSpecificOutput.updatedToolOutput.self, "[Circular]");
  assert.ok(!JSON.stringify(circularDecision).includes(synthKey));
});
