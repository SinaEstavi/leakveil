#!/usr/bin/env node
import { parseArgs } from "node:util";
import { formatAuditSarif, formatAuditText, hasSkippedLargeFiles, runAudit } from "./audit.js";
import { runDemo } from "./demo.js";
import { formatKeysText, inspectEnvFiles } from "./env-parser.js";
import { formatGuardText, runGuard } from "./guard.js";
import { evaluateHookPayload } from "./hook-filter.js";
import { formatScrubText, scrubJsonlFile } from "./scrub.js";
import type { AuditFormat, KeysFormat, SupportedHarness } from "./types.js";

const VERSION = "0.1.1";
const MAX_STDIN_BYTES = 10 * 1024 * 1024;

const HELP_TEXT = `leakveil v${VERSION} -- Offline secret audit, safe .env inspector, and hook guard for coding agents

Usage:
  leakveil audit [paths...] [options]       Read-only scan of coding-agent transcripts & SQLite DBs
  leakveil keys [env-files...] [options]    Safe agent-facing .env inspector (never prints values)
  leakveil guard <harness|all> [options]    Generate hook & deny configs (claude|codex|gemini|cursor|all)
  leakveil hook-filter [options]            Stdin hook processor for pre-tool block & post-tool redaction
  leakveil scrub <file.jsonl> [options]     Opt-in JSONL scrubber (dry-run by default; refuses SQLite)
  leakveil demo                             Run fast offline sandbox demo with synthetic fixtures

Common options:
  -h, --help                                Show help for leakveil or a specific subcommand
  -v, --version                             Print version
`;

const SUBCOMMAND_HELP: Record<string, string> = {
  audit: `Usage: leakveil audit [paths...] [options]

Read-only secret inventory across Claude Code, Codex CLI (JSONL + read-only SQLite),
Gemini CLI, and Cursor transcript stores, or explicit custom paths.

Options:
  --path <path>               Additional file or directory to scan (repeatable)
  --harness <name>            Filter default scan: claude | codex | gemini | cursor | all
  --home <dir>                Override home directory for default harness discovery
  --example <file>            .env.example file for dummy-placeholder suppression (repeatable)
  --no-example-filter         Disable .env.example placeholder suppression
  --format <fmt>              Output format: text | json | sarif (default: text)
  -h, --help                  Show this help

Exit codes:
  0  Clean (no secrets detected)
  1  Leaked secrets detected
  2  Invalid usage, fatal error, or incomplete scan (e.g., file > 50 MB skipped with no findings)
`,
  keys: `Usage: leakveil keys [env-files...] [options]

Inspect .env / .dev.vars variable names, presence, value shapes, and .env.example diffs.
NEVER prints any value, prefix, or suffix.

Options:
  --example <file>            Explicit .env.example template file
  --format <fmt>              Output format: text | json (default: text)
  -h, --help                  Show this help
`,
  guard: `Usage: leakveil guard <claude|codex|gemini|cursor|all> [options]

Generate dated cross-harness hook & deny configurations. Prints preview to stdout by default.

Options:
  --dir <project>             Target project directory (default: current working directory)
  --write                     Write/merge config files non-destructively without overwriting unrelated settings
  --format <fmt>              Output format: text | json (default: text)
  -h, --help                  Show this help
`,
  "hook-filter": `Usage: leakveil hook-filter [options]

Reads hook JSON payload from stdin.
- Pre-tool: blocks raw .env/.dev.vars/key reads & shell dumps with exit code 2 (advising \`leakveil keys\`).
- Post-tool: redacts leaked secret values in tool output using harness-specific response format.

Options:
  --harness <name>            claude | codex | gemini | cursor | auto (default: auto)
  --stage <stage>             pre | post | auto (default: auto)
  --example <file>            .env.example file for placeholder suppression (repeatable)
  -h, --help                  Show this help
`,
  scrub: `Usage: leakveil scrub <file.jsonl> [options]

Safely redact secrets from a line-delimited JSON (.jsonl) transcript file.
Dry-run by default. Explicitly refuses SQLite/WAL files to prevent database corruption.
Close the active coding-agent session before running \`scrub --apply\`.

Options:
  --apply                     Apply redactions atomically (creates 0600 backup, fsync + rename)
  --force                     Allow --apply on a file modified within the last 60 seconds
  --backup-dir <dir>          Directory to store the 0600 backup copy
  --example <file>            .env.example file for placeholder suppression (repeatable)
  --format <fmt>              Output format: text | json (default: text)
  -h, --help                  Show this help
`,
  demo: `Usage: leakveil demo

Runs a fast (<2s), 100% offline isolated temporary sandbox demo exercising:
  1. leakveil keys
  2. leakveil audit (Claude JSONL, Codex read-only SQLite, Gemini JSON, Cursor JSONL)
  3. leakveil hook-filter (pre-tool block + post-tool redaction)
  4. leakveil scrub (dry-run + SQLite refusal check)
`,
};

function isSupportedHarness(value: string): value is SupportedHarness {
  return value === "claude" || value === "codex" || value === "gemini" || value === "cursor";
}

async function readStdinBounded(): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;

  for await (const rawChunk of process.stdin) {
    const buf = typeof rawChunk === "string" ? Buffer.from(rawChunk, "utf8") : (rawChunk as Buffer);
    total += buf.byteLength;
    if (total > MAX_STDIN_BYTES) {
      throw new Error("Stdin payload exceeds 10 MB limit.");
    }
    chunks.push(buf);
  }

  return Buffer.concat(chunks).toString("utf8");
}

function handleAudit(argv: string[]): number {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      path: { type: "string", multiple: true },
      harness: { type: "string" },
      home: { type: "string" },
      example: { type: "string", multiple: true },
      "no-example-filter": { type: "boolean", default: false },
      format: { type: "string", default: "text" },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help) {
    process.stdout.write(SUBCOMMAND_HELP["audit"]!);
    return 0;
  }

  const format = values.format as AuditFormat;
  if (format !== "text" && format !== "json" && format !== "sarif") {
    throw new Error(`Invalid --format "${values.format}". Expected text, json, or sarif.`);
  }

  let harness: SupportedHarness | "all" = "all";
  if (values.harness !== undefined) {
    if (values.harness !== "all" && !isSupportedHarness(values.harness)) {
      throw new Error(
        `Invalid --harness "${values.harness}". Expected claude, codex, gemini, cursor, or all.`
      );
    }
    harness = values.harness;
  }

  const paths = [...positionals, ...(values.path ?? [])];
  const report = runAudit({
    paths: paths.length > 0 ? paths : undefined,
    harness,
    homeDir: values.home,
    exampleFiles: values.example,
    disableExampleFilter: values["no-example-filter"],
  });

  if (format === "json") {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  } else if (format === "sarif") {
    process.stdout.write(formatAuditSarif(report) + "\n");
  } else {
    process.stdout.write(formatAuditText(report) + "\n");
  }

  if (report.summary.totalFindings > 0) return 1;
  if (hasSkippedLargeFiles(report)) return 2;
  return 0;
}

function handleKeys(argv: string[]): number {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      example: { type: "string" },
      format: { type: "string", default: "text" },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help) {
    process.stdout.write(SUBCOMMAND_HELP["keys"]!);
    return 0;
  }

  const format = values.format as KeysFormat;
  if (format !== "text" && format !== "json") {
    throw new Error(`Invalid --format "${values.format}". Expected text or json.`);
  }

  const report = inspectEnvFiles(positionals, {
    exampleFile: values.example,
  });

  if (format === "json") {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  } else {
    process.stdout.write(formatKeysText(report) + "\n");
  }
  return 0;
}

function handleGuard(argv: string[]): number {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      dir: { type: "string" },
      write: { type: "boolean", default: false },
      format: { type: "string", default: "text" },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help) {
    process.stdout.write(SUBCOMMAND_HELP["guard"]!);
    return 0;
  }

  const target = positionals[0];
  if (!target || (target !== "all" && !isSupportedHarness(target))) {
    throw new Error(
      "Expected harness argument: claude | codex | gemini | cursor | all. Example: leakveil guard all"
    );
  }

  const format = values.format;
  if (format !== "text" && format !== "json") {
    throw new Error(`Invalid --format "${format}". Expected text or json.`);
  }

  const result = runGuard(target, {
    dir: values.dir,
    write: values.write,
  });

  if (format === "json") {
    process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  } else {
    process.stdout.write(formatGuardText(result) + "\n");
  }
  return 0;
}

async function handleHookFilter(argv: string[]): Promise<number> {
  const { values } = parseArgs({
    args: argv,
    allowPositionals: false,
    options: {
      harness: { type: "string", default: "auto" },
      stage: { type: "string", default: "auto" },
      example: { type: "string", multiple: true },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help) {
    process.stdout.write(SUBCOMMAND_HELP["hook-filter"]!);
    return 0;
  }

  const harness = values.harness;
  if (harness !== "auto" && !isSupportedHarness(harness)) {
    throw new Error(
      `Invalid --harness "${harness}". Expected claude, codex, gemini, cursor, or auto.`
    );
  }

  const stage = values.stage;
  if (stage !== "pre" && stage !== "post" && stage !== "auto") {
    throw new Error(`Invalid --stage "${stage}". Expected pre, post, or auto.`);
  }

  const rawStdin = (await readStdinBounded()).trim();
  if (rawStdin.length === 0) {
    return 0;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawStdin);
  } catch (err) {
    process.stderr.write(
      `leakveil hook-filter: invalid JSON payload on stdin (${
        err instanceof Error ? err.message : String(err)
      })\n`
    );
    return stage === "pre" ? 2 : 0;
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    process.stderr.write("leakveil hook-filter: expected JSON object payload on stdin\n");
    return stage === "pre" ? 2 : 0;
  }

  const decision = evaluateHookPayload(parsed as Record<string, unknown>, {
    harness,
    stage,
    exampleFiles: values.example,
  });

  if (decision.stdoutJson) {
    process.stdout.write(JSON.stringify(decision.stdoutJson) + "\n");
  }
  if (decision.stderrMessage) {
    process.stderr.write(decision.stderrMessage + "\n");
  }
  return decision.exitCode;
}

function handleScrub(argv: string[]): number {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      apply: { type: "boolean", default: false },
      force: { type: "boolean", default: false },
      "backup-dir": { type: "string" },
      example: { type: "string", multiple: true },
      format: { type: "string", default: "text" },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help) {
    process.stdout.write(SUBCOMMAND_HELP["scrub"]!);
    return 0;
  }

  const targetFile = positionals[0];
  if (!targetFile) {
    throw new Error("Expected target JSONL file. Example: leakveil scrub session.jsonl");
  }

  const format = values.format;
  if (format !== "text" && format !== "json") {
    throw new Error(`Invalid --format "${format}". Expected text or json.`);
  }

  const result = scrubJsonlFile(targetFile, {
    apply: values.apply,
    force: values.force,
    backupDir: values["backup-dir"],
    exampleFiles: values.example,
  });

  if (format === "json") {
    process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  } else {
    process.stdout.write(formatScrubText(result) + "\n");
  }
  return 0;
}

function handleDemo(argv: string[]): number {
  if (argv.includes("-h") || argv.includes("--help")) {
    process.stdout.write(SUBCOMMAND_HELP["demo"]!);
    return 0;
  }
  process.stdout.write(runDemo() + "\n");
  return 0;
}

async function main(): Promise<number> {
  const args = process.argv.slice(2);
  if (args.length === 0 || args[0] === "-h" || args[0] === "--help") {
    process.stdout.write(HELP_TEXT);
    return 0;
  }
  if (args[0] === "-v" || args[0] === "--version") {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }

  const [subcommand, ...rest] = args;
  switch (subcommand) {
    case "audit":
      return handleAudit(rest);
    case "keys":
      return handleKeys(rest);
    case "guard":
      return handleGuard(rest);
    case "hook-filter":
      return await handleHookFilter(rest);
    case "scrub":
      return handleScrub(rest);
    case "demo":
      return handleDemo(rest);
    default:
      process.stderr.write(`Unknown command: ${subcommand}\n\n${HELP_TEXT}`);
      return 2;
  }
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err: unknown) => {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 2;
  });
