# leakveil

Zero-dependency, 100% offline, zero-telemetry CLI to audit coding-agent transcript stores for leaked secrets, safely inspect `.env` files without exposing values, generate cross-harness guard hooks, and atomically scrub JSONL transcripts.

Supports **Claude Code**, **OpenAI Codex CLI**, **Gemini CLI**, and **Cursor**.

## Why leakveil

Coding agents frequently run `cat .env`, `grep KEY .dev.vars`, or read local config files during debugging. Even when a prompt is private, tool outputs are persisted locally in JSONL files and SQLite databases (`~/.claude`, `~/.codex`, `~/.gemini`, `~/.cursor`).

`leakveil` addresses all three parts of the problem offline:

1. **Prevent**: `leakveil keys` lets agents verify `.env` keys, presence, value shapes, and `.env.example` parity without ever seeing a single secret byte. `leakveil guard` + `leakveil hook-filter` block raw `.env`/`.dev.vars`/key reads across all four harnesses (`PreToolUse` `"onFailure": "block"` on Claude Code `>= v2.1.295`) and apply each harness's native post-tool protection (inline native-shape `updatedToolOutput` redaction on successful Claude Code `>= v2.1.121` tool calls plus `PostToolUseFailure` rotation warnings on failed commands, strict `{"decision":"block","reason":"..."}` replacement on Codex CLI once trusted via `/hooks`, `AfterTool` deny/exit-2 replacement on Gemini CLI, and observational `additional_context` leak warnings on Cursor).
2. **Audit**: `leakveil audit` scans local transcripts (including Codex/Cursor SQLite stores via Node's built-in `node:sqlite` in strict read-only mode) and produces a masked inventory plus official provider key-rotation URLs.
3. **Scrub (Opt-In)**: `leakveil scrub` safely redacts JSONL transcripts (dry-run by default, `0600` backup, JSON and line-count verification, `fsync` + atomic `rename`, explicit refusal on SQLite/WAL files).

## Requirements

- Node.js `>= 22.13.0` (uses built-in `node:sqlite`, `node:crypto`, `node:util`)
- Zero runtime npm dependencies
- Zero network calls, zero telemetry

## Quick Start

Clone, build, and run the self-contained offline sandbox demo from source (creates temporary synthetic fixtures, never reads real `~/.claude`, `~/.codex`, `~/.gemini`, or `~/.cursor` directories, and cleans up automatically in under 2 seconds):

```bash
git clone https://github.com/SinaEstavi/leakveil.git && cd leakveil && npm ci && npm run build && node dist/cli.js demo
```

To expose the `leakveil` binary on your `PATH` from your local checkout (recommended when configuring harness hooks):

```bash
npm link
leakveil demo
```

> **npm registry availability:** `npm install -g leakveil` and `npx leakveil` will become available upon the first npm registry release (`v0.1.1`). Until then, build and run from source as shown above.

## Commands

### `leakveil keys [env-files...]`

Safe agent-facing `.env` inspector. Guarantees that NO value, prefix, suffix, or hash from any `.env` file is ever written to stdout or JSON output.

```bash
leakveil keys
leakveil keys .env .dev.vars --example .env.example
leakveil keys .env --format json
```

Reported metadata per key:
- `status`: `set` | `empty`
- `shape`: `empty` | `url` | `jwt` | `pem` | `boolean` | `numeric` | `json` | `key-like` | `string`
- `lengthBucket`: `0B`, `1-8B`, `9-16B`, `17-32B`, `33-64B`, `65-128B`, `129B+`
- `matchesExample`: whether the value equals the placeholder in `.env.example`
- `comparison`: `missingFromEnv` and `extraInEnv` relative to `.env.example`
- Suspicious variable-name guard: if a malformed `.env` line parses a pasted secret or base64 token as a variable name (such as a bare base64 string ending in `==`), `leakveil keys` never prints it—replacing it with `<suspicious-name #N>` and emitting a warning.

### `leakveil audit [paths...]`

100% read-only scanner across local coding-agent transcript stores or explicit custom paths.

```bash
# Audit default local transcript stores across Claude Code, Codex CLI, Gemini CLI, and Cursor
leakveil audit

# Filter to one harness
leakveil audit --harness codex

# Audit explicit paths and output JSON or SARIF 2.1.0
leakveil audit --path ./transcripts --format json
leakveil audit ./transcripts --format sarif > results.sarif
```

Exit codes:
- `0`: clean (no secrets detected in scanned files; warnings list any skipped locked or unreadable files)
- `1`: one or more secrets detected (CI-friendly)
- `2`: invalid CLI usage, fatal error, or incomplete scan (e.g., one or more candidate files exceeded the 50 MB limit and were skipped with no findings)

SQLite safety:
- Databases are opened strictly with `new DatabaseSync(file, { readOnly: true })`.
- Locked or active WAL databases that cannot be opened read-only are skipped with a non-fatal warning rather than modified or checkpointed.

### `leakveil guard <harness|all> [--dir <project>] [--write]`

Generates dated (`lastVerified: "2026-12-25"`) hook and deny configurations. Prints to stdout by default; pass `--write` to merge cleanly into existing config files without overwriting unrelated settings or third-party hooks.

```bash
leakveil guard all
leakveil guard claude --dir . --write
leakveil guard codex --dir . --write
leakveil guard gemini --dir . --write
leakveil guard cursor --dir . --write
```

| Harness | Target File | Pre-Tool Blocking | Post-Tool Capability & Behavior |
| --- | --- | --- | --- |
| Claude Code (`>= v2.1.121` / `>= v2.1.295` for `PreToolUse` `onFailure`) | `.claude/settings.json` | `permissions.deny` (`Read`/`Edit`/`MultiEdit`/`Write`) + `PreToolUse` (`Read`/`Edit`/`MultiEdit`/`Write`/`Bash`/`PowerShell`/`Grep`/`Glob`) exit-2 + `"onFailure": "block"` | **Inline rewrite on success + warning on failure:** `PostToolUse` (`Bash`/`PowerShell`/`Read`/`Grep`/`WebFetch`/`mcp__.*`) emits `hookSpecificOutput.updatedToolOutput` preserving native `tool_response` shape on successful calls (`>= v2.1.121`; a crashing `PostToolUse` hook leaves raw output visible). Failing commands fire `PostToolUseFailure`, which emits a masked rotation warning via `additionalContext` only (cannot replace raw error output) |
| Codex CLI | `.codex/hooks.json` | `PreToolUse` exit-2 (requires trusting hooks via `/hooks`; hook-failure blocking is opt-in) | **Block + result replacement:** `PostToolUse` emits strict `{"decision":"block","reason":"..."}` (no unknown fields) so Codex replaces the tool result with the redacted feedback (hook-failure blocking is opt-in in Codex) |
| Gemini CLI | `.gemini/settings.json` | `BeforeTool` exit-2 | **Deny / exit-2 replacement:** `AfterTool` exits with code `2` and emits `{"decision":"deny","reason":"..."}` to replace tool output with the redacted reason |
| Cursor | `.cursor/hooks.json` | `preToolUse` with `"failClosed": true` (emits `{"permission":"allow"}` when allowed) | **Observational warning only (standard tools):** `postToolUse` detects leaks and returns strictly `{"additional_context":"..."}` warning text for immediate key rotation, but cannot rewrite standard tool output before it enters model context (hard prevention relies on `preToolUse` with `"failClosed": true`; MCP `updated_mcp_tool_output` is not emitted in v0.1.1) |

> **Post-tool capability note:** Universal native-shape `hookSpecificOutput.updatedToolOutput` rewriting on successful Claude Code tool calls requires **Claude Code `>= v2.1.121`**. Fail-closed `"onFailure": "block"` (**Claude Code `>= v2.1.295`**) applies only to `PreToolUse` — a crashed or timed-out `PostToolUse` hook shows stderr while leaving raw output visible because the tool already ran. Failed Claude Code commands fire `PostToolUseFailure`, where `leakveil` emits a masked rotation warning in `additionalContext` and cannot replace raw error output. Codex CLI replaces the tool result with the `reason` string from strict `{"decision":"block","reason":"..."}` (new or changed hooks must be trusted with `/hooks`; hook-failure blocking is opt-in in Codex). Gemini CLI supports `AfterTool` deny/exit-2 replacement. Cursor `postToolUse` emits strictly `additional_context` and remains observational only for standard tools. Note: Claude Code `permissions.deny` `.env.*`/`.env*` globs may also match `.env.example` — use `leakveil keys` to inspect templates safely. Pre-tool blocking and `leakveil keys` remain the primary defense across all versions and harnesses.

### `leakveil hook-filter`

Executable stdin hook handler invoked by generated guard configs:

```bash
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat .env"}}' \
  | leakveil hook-filter --harness claude --stage pre
```

- Blocks direct file reads and shell commands (`cat`, `grep`, `rg`, `sed`, `awk`, `Get-Content`, `printenv`, `bash -c`, etc., including Windows backslash paths like `deploy\.env`) targeting `.env*`, `.dev.vars`, `*.pem`, `*.key`, and similar secret files, while allowing safe templates such as `.env.example`.
- Instructs the agent with exit code `2` to run `leakveil keys` instead.
- Scans and redacts detected secret values in post-tool outputs using each harness's native protocol (preserving native `tool_response` object/array/string shape for Claude Code `hookSpecificOutput.updatedToolOutput`, strict `{"decision":"block","reason":"..."}` with no extra fields for Codex CLI, `decision: "deny"` + exit-2 replacement for Gemini CLI, and observational `additional_context` warnings for Cursor).

### `leakveil scrub <file.jsonl> [--apply] [--force] [--backup-dir <dir>]`

Safe opt-in redactor for line-delimited JSON (`.jsonl`) transcript files. **Close the active coding-agent session before running `scrub --apply`.**

```bash
# Dry-run (default, never touches disk)
leakveil scrub session.jsonl

# Apply atomically with a 0600 backup (after closing the active agent session)
leakveil scrub session.jsonl --apply --backup-dir ./scrub-backups

# Override the 60-second active-session mtime guard only if you are sure no session is writing
leakveil scrub session.jsonl --apply --force
```

Safety invariants:
- Dry-run by default; disk is never touched without `--apply`.
- Active-session data-loss guard: refuses `--apply` on any `.jsonl` file modified within the last 60 seconds unless `--force` is passed, and re-`stat`s (`size`, `mtimeMs`, `ino`) immediately before atomic `rename` to abort cleanly if the file changed concurrently.
- Explicitly refuses to mutate SQLite or WAL files (checked by both extension and magic header bytes).
- Lossless in-place JSON string patching: unchanged lines stay byte-identical, and redacted lines preserve non-string tokens (including integers `> Number.MAX_SAFE_INTEGER`) and `"__proto__"` keys verbatim.
- Verifies every line parses as valid JSON before and after redaction, enforces strict line-count parity, and re-scans redacted lines before committing.
- Writes a `0600`-permissioned backup with a `.jsonl.leakveil-backup` suffix (not ending in `.jsonl`, so harnesses and `leakveil audit` ignore it) and commits changes via same-directory temp file `fsync` + atomic `rename`. Delete the backup securely after verification and key rotation.

## Secret Masking Contract

`leakveil` never writes raw secret values to stdout, stderr, text reports, JSON reports, or SARIF files:

- Prefix characters are NEVER revealed.
- Secrets shorter than 20 code points (and all multiline/PEM blocks) emit `****` only with **no** unsalted SHA-256 fingerprint (`[REDACTED:<rule>:short]` in redaction tags) to prevent offline dictionary attacks against short passwords.
- Single-line secrets of length `>= 20` code points show `****` plus the final 4 characters only (`****W3xY`) alongside an 8-hex-character SHA-256 fingerprint (`sha256:a1b2c3d4`).
- High-entropy `.env` assignments are cross-checked against `.env.example` / `.env.sample` / `.env.template` placeholders to eliminate dummy-token noise.

## Supported Secret Rules

- OpenAI API keys (`sk-proj-*`, `sk-svcacct-*`, `sk-admin-*`, legacy `sk-*`)
- Anthropic API keys (`sk-ant-*`)
- Google / Gemini API keys (`AIza*`)
- GitHub tokens (`ghp_*`, `gho_*`, `ghu_*`, `ghs_*`, `ghr_*`, `github_pat_*`)
- AWS Access Key IDs (`AKIA*`, `ASIA*`) and explicit `AWS_SECRET_ACCESS_KEY` assignments
- Cloudflare API tokens and Origin CA keys
- Stripe live keys (`sk_live_*`, `rk_live_*`)
- Slack tokens (`xoxb-*`, `xoxp-*`, `xoxa-*`, `xoxr-*`, `xoxs-*`)
- Private key PEM blocks (RSA, EC, DSA, OpenSSH, PKCS8)
- Database connection URIs with embedded passwords (`postgres://`, `mysql://`, `mongodb://`, `redis://`, `amqp://`, etc.)
- Generic high-entropy secret assignments cross-checked against `.env.example`

## Architecture Blueprint & Companion Research

![The Inference Credential Leak Surface — Defense-in-Depth Blueprint](./docs/architecture-blueprint.webp)

- **Interactive Lab Kit (Video, 15-Slide PDF, 12-Question Quiz, 18 Flashcards):** [sinaestavi.com/lab/leakveil/](https://sinaestavi.com/lab/leakveil/)
- **Canonical Systems Monograph:** [*The Inference Credential Leak Surface*](https://sinaestavi.com/lab/research/inference-credential-leak-surface/)
- **31-Minute Architectural Deep Dive Podcast:** [sinaestavi.com/podcast/inference-credential-leak-surface-deep-dive/](https://sinaestavi.com/podcast/inference-credential-leak-surface-deep-dive/)
- **Offline Study Guide & Vector Diagram:** [`docs/architecture-study-guide.md`](./docs/architecture-study-guide.md) · [`docs/architecture-blueprint.svg`](./docs/architecture-blueprint.svg)
- **Machine-Readable Agent Skill:** [`SKILL.md`](./SKILL.md) (hosted copy: [sinaestavi.com/lab/skills/leakveil.md](https://sinaestavi.com/lab/skills/leakveil.md))

## Agent Skill

This repository ships [SKILL.md](./SKILL.md) at the root so Claude Code, Codex CLI, Gemini CLI, and Cursor can learn to invoke `leakveil keys` instead of reading `.env` files directly.

## Development

```bash
npm install
npm run typecheck
npm test
npm run demo
```

## License

MIT License. Copyright (c) 2026 Sina Estavi. See [LICENSE](./LICENSE).
