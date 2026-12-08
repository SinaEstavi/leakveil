import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { formatAuditText, runAudit } from "./audit.js";
import { formatKeysText, inspectEnvFiles } from "./env-parser.js";
import { evaluateHookPayload } from "./hook-filter.js";
import { formatScrubText, scrubJsonlFile } from "./scrub.js";

/**
 * Construct obviously synthetic fake secrets dynamically at runtime so no static
 * secret-like literals ever live in repository source code.
 */
function buildSyntheticFixtures(): {
  openaiKey: string;
  anthropicKey: string;
  googleKey: string;
  githubToken: string;
  shortSecret: string;
  sharedExampleDummy: string;
  dbUri: string;
} {
  const openaiKey = ["sk", "proj", "SyntheticDemoKey9xK2mP7qR4vL8nW3zB6yC5dF1gH"].join("-");
  const anthropicKey = ["sk", "ant", "api03", "SyntheticDemoAnthropic8mN4pQ7rS2tU9vW3xY"].join("-");
  const googleKey = ["AIza", "SyDemoFake9K2mP7qR4vL8nW3zB6yC5dF1g"].join("");
  const githubToken = ["ghp", "SyntheticDemoToken7aB2cD4eF6gH8iJ0kL2mN4oP"].join("_");
  const shortSecret = ["k9#Xm", "2!pQ7", "vR4n"].join(""); // 14 chars (< 20 => must mask as **** only!)
  const sharedExampleDummy = ["ExampleSharedPlaceholder", "9xK2mP7qR4vL8nW3"].join("_");
  const dbPass = ["DbP@ss", "8mK2qR"].join(""); // 12 chars (< 20)
  const dbUri = `postgres://appuser:${dbPass}@db.demo.internal:5432/appdb`;

  return {
    openaiKey,
    anthropicKey,
    googleKey,
    githubToken,
    shortSecret,
    sharedExampleDummy,
    dbUri,
  };
}

/**
 * Run a fast (<2s), 100% offline, isolated sandbox demo of all core leakveil commands.
 * Never touches real user ~/.claude, ~/.codex, ~/.gemini, or ~/.cursor directories.
 */
export function runDemo(): string {
  const startMs = Date.now();
  const sandboxDir = fs.mkdtempSync(path.join(os.tmpdir(), "leakveil-demo-"));
  const sections: string[] = [];

  try {
    const fx = buildSyntheticFixtures();

    // 1. Create synthetic workspace .env + .env.example
    const projectDir = path.join(sandboxDir, "demo-project");
    fs.mkdirSync(projectDir, { recursive: true });

    const envExamplePath = path.join(projectDir, ".env.example");
    const envPath = path.join(projectDir, ".env");

    fs.writeFileSync(
      envExamplePath,
      [
        `OPENAI_API_KEY=your_openai_key_here`,
        `JWT_SIGNING_SECRET=${fx.sharedExampleDummy}`,
        `DATABASE_URL=postgres://user:password@localhost:5432/dev`,
        `APP_PORT=3000`,
        `STRIPE_WEBHOOK_SECRET=your_webhook_secret_here`,
        "",
      ].join("\n"),
      "utf8"
    );

    fs.writeFileSync(
      envPath,
      [
        `OPENAI_API_KEY=${fx.openaiKey}`,
        `JWT_SIGNING_SECRET=${fx.sharedExampleDummy}`,
        `SHORT_APP_SECRET=${fx.shortSecret}`,
        `DATABASE_URL=${fx.dbUri}`,
        `APP_PORT=8080`,
        `DEBUG_MODE=true`,
        `EMPTY_TOKEN=`,
        "",
      ].join("\n"),
      "utf8"
    );

    // 2. Create isolated fake home directory with all 4 harness transcript formats
    const fakeHome = path.join(sandboxDir, "home");

    // 2a. Claude Code JSONL
    const claudeDir = path.join(fakeHome, ".claude", "projects", "demo-project");
    fs.mkdirSync(claudeDir, { recursive: true });
    const claudeFile = path.join(claudeDir, "session-001.jsonl");
    fs.writeFileSync(
      claudeFile,
      [
        JSON.stringify({ type: "user", content: "Check local configuration" }),
        JSON.stringify({
          type: "tool_result",
          content: `OPENAI_API_KEY=${fx.openaiKey}\nSHORT_APP_SECRET=${fx.shortSecret}\nJWT_SIGNING_SECRET=${fx.sharedExampleDummy}`,
        }),
        JSON.stringify({ type: "assistant", content: "Configuration reviewed." }),
        "",
      ].join("\n"),
      "utf8"
    );

    // 2b. Codex CLI SQLite database (WAL mode, closed before read-only audit)
    const codexDir = path.join(fakeHome, ".codex", "sessions");
    fs.mkdirSync(codexDir, { recursive: true });
    const codexDbPath = path.join(codexDir, "state.sqlite");
    const { DatabaseSync } = createRequire(import.meta.url)(
      "node:sqlite"
    ) as typeof import("node:sqlite");
    const db = new DatabaseSync(codexDbPath);
    try {
      db.exec(
        "PRAGMA journal_mode=WAL; CREATE TABLE tool_events (id INTEGER PRIMARY KEY, output TEXT);"
      );
      db.prepare("INSERT INTO tool_events (output) VALUES (?)").run(
        JSON.stringify({
          stdout: `ANTHROPIC_API_KEY=${fx.anthropicKey}\nDATABASE_URL=${fx.dbUri}`,
        })
      );
    } finally {
      db.close();
    }

    // 2c. Gemini CLI JSON transcript
    const geminiDir = path.join(fakeHome, ".gemini", "tmp", "demo", "chats");
    fs.mkdirSync(geminiDir, { recursive: true });
    fs.writeFileSync(
      path.join(geminiDir, "session-demo.json"),
      JSON.stringify(
        {
          sessionId: "demo-gemini",
          messages: [
            { role: "user", text: "Inspect environment" },
            { role: "tool", text: `GEMINI_API_KEY=${fx.googleKey}` },
          ],
        },
        null,
        2
      ),
      "utf8"
    );

    // 2d. Cursor JSONL transcript
    const cursorDir = path.join(fakeHome, ".cursor", "projects", "demo", "agent-transcripts");
    fs.mkdirSync(cursorDir, { recursive: true });
    fs.writeFileSync(
      path.join(cursorDir, "chat-001.jsonl"),
      JSON.stringify({
        role: "tool",
        output: `GITHUB_TOKEN=${fx.githubToken}`,
      }) + "\n",
      "utf8"
    );

    sections.push("======================================================================");
    sections.push("leakveil v0.1.0 -- Offline Sandbox Demo (zero API keys, zero telemetry)");
    sections.push("======================================================================");

    // Step 1: leakveil keys
    sections.push("");
    sections.push("[1/4] Safe .env Inspection (`leakveil keys`)");
    const keysReport = inspectEnvFiles([envPath], {
      cwd: projectDir,
      exampleFile: envExamplePath,
    });
    sections.push(formatKeysText(keysReport));

    // Step 2: leakveil audit across all 4 harnesses
    sections.push("");
    sections.push("[2/4] Read-Only 4-Harness Transcript Audit (`leakveil audit`)");
    const auditReport = runAudit({
      homeDir: fakeHome,
      cwd: projectDir,
      exampleFiles: [envExamplePath],
    });
    sections.push(formatAuditText(auditReport));

    // Step 3: leakveil hook-filter (pre-tool block + post-tool redaction)
    sections.push("");
    sections.push("[3/4] Cross-Harness Hook Protection (`leakveil hook-filter`)");
    const preDecision = evaluateHookPayload(
      {
        hook_event_name: "PreToolUse",
        tool_name: "Bash",
        tool_input: { command: "cat .env" },
      },
      { harness: "claude", stage: "pre", cwd: projectDir }
    );
    sections.push(
      `  PreToolUse (cat .env) -> action=${preDecision.action}, exitCode=${preDecision.exitCode}`
    );
    sections.push(`    reason: ${preDecision.reason}`);

    const postDecision = evaluateHookPayload(
      {
        hook_event_name: "PostToolUse",
        tool_name: "Bash",
        tool_response: {
          stdout: `Loaded token: ${fx.openaiKey} and SHORT_APP_SECRET=${fx.shortSecret}`,
          stderr: "",
          exitCode: 0,
          interrupted: false,
        },
      },
      { harness: "claude", stage: "post", cwd: projectDir }
    );
    const updatedOut = (
      postDecision.stdoutJson?.["hookSpecificOutput"] as Record<string, unknown> | undefined
    )?.["updatedToolOutput"];
    sections.push(
      `  PostToolUse (Claude redaction) -> action=${postDecision.action}, findings=${postDecision.findings.length}`
    );
    sections.push(
      `    updatedToolOutput: ${
        typeof updatedOut === "string" ? updatedOut : JSON.stringify(updatedOut)
      }`
    );

    // Step 4: leakveil scrub (dry-run on JSONL + explicit refusal on SQLite)
    sections.push("");
    sections.push("[4/4] Opt-In JSONL Scrubber (`leakveil scrub` dry-run & SQLite safety)");
    const scrubResult = scrubJsonlFile(claudeFile, {
      apply: false,
      cwd: projectDir,
      exampleFiles: [envExamplePath],
    });
    sections.push(formatScrubText(scrubResult));

    try {
      scrubJsonlFile(codexDbPath, { apply: false, cwd: projectDir });
    } catch (err) {
      sections.push("");
      sections.push(
        `  SQLite protection check: ${err instanceof Error ? err.message : String(err)}`
      );
    }

    const elapsedMs = Date.now() - startMs;
    sections.push("");
    sections.push(
      `Demo completed offline in ${elapsedMs}ms. Temporary sandbox cleaned up.`
    );
  } finally {
    fs.rmSync(sandboxDir, { recursive: true, force: true });
  }

  return sections.join("\n");
}
