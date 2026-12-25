---
name: leakveil
description: Safe secret inspection, coding-agent transcript auditing, and cross-harness secret-leak prevention. Use whenever checking .env / .dev.vars configuration, verifying required environment variables, auditing local agent transcripts, or configuring pre/post tool hooks across Claude Code, Codex CLI, Gemini CLI, or Cursor.
license: MIT
---

# leakveil Agent Skill

## Core Rule: Never Read `.env` or `.dev.vars` Directly

Do NOT run `cat .env`, `grep ... .env`, `head .dev.vars`, `Get-Content .env`, `printenv`, or direct file-read tools on `.env`, `.env.*`, `.dev.vars`, `*.pem`, or `*.key` files. Direct reads copy raw credentials permanently into local agent transcript logs and model context.

Instead, always use `leakveil keys`:

```bash
leakveil keys
leakveil keys .env .dev.vars --format json
leakveil keys .env --example .env.example
```

`leakveil keys` reports ONLY:
- Variable names
- Presence (`set` / `empty`)
- Value shape (`url`, `jwt`, `pem`, `boolean`, `numeric`, `json`, `key-like`, `string`)
- Coarse byte-length bucket (`0B`, `1-8B`, `9-16B`, `17-32B`, `33-64B`, `65-128B`, `129B+`)
- Comparison against `.env.example` (`missingFromEnv`, `extraInEnv`, and `matchesExample`)

It NEVER prints any value, prefix, suffix, or hash of a `.env` variable.

## Auditing Local Transcripts (Read-Only)

To check whether secrets have leaked into local coding-agent transcript stores across Claude Code, Codex CLI, Gemini CLI, and Cursor:

```bash
leakveil audit
leakveil audit --path ./logs --format json
leakveil audit --format sarif > leakveil.sarif
```

- `leakveil audit` is 100% read-only (SQLite stores are opened strictly read-only).
- Output never includes raw secrets: secrets `< 20` code points (and multiline/PEM blocks) emit `****` only with no SHA-256 hash; single-line secrets `>= 20` code points emit `****` + last 4 characters and an 8-hex SHA-256 fingerprint.
- Exit code is `0` when clean, `1` when leaks are detected, and `2` on invalid usage, fatal error, or incomplete scan (e.g., files exceeding 50 MB were skipped with no findings).

## Generating Cross-Harness Guard Hooks

To preview or install non-destructive hook and deny configurations for a project:

```bash
leakveil guard all
leakveil guard claude --write
leakveil guard codex --write
leakveil guard gemini --write
leakveil guard cursor --write
```

Note on Claude Code, Codex CLI, & Cursor: Claude Code universal `hookSpecificOutput.updatedToolOutput` support applies to successful tool calls on `>= v2.1.121`; `"onFailure": "block"` (`>= v2.1.295`) fails closed only on `PreToolUse` (a failed `PostToolUse` hook leaves raw output visible). Failed Claude Code commands fire `PostToolUseFailure`, where `leakveil` emits a masked rotation warning via `additionalContext` only. Codex CLI requires trusting new or changed hooks via `/hooks`, leaves hook-failure blocking opt-in, and replaces the tool result with the `reason` from strict `{"decision":"block","reason":"..."}` (no unknown fields allowed). Cursor `postToolUse` hooks emit strictly `additional_context` and remain observational only for standard tools; hard prevention in Cursor relies on `preToolUse` with `"failClosed": true` (MCP `updated_mcp_tool_output` is not emitted in v0.1.1).

## Scrubbing JSONL Transcripts (Opt-In)

Close the active coding-agent session before running `scrub --apply`. Always run dry-run first:

```bash
leakveil scrub path/to/session.jsonl
```

Apply only after closing the active session and reviewing the dry-run summary (creates a `0600` `.jsonl.leakveil-backup`, verifies concurrent-modification stat parity, and commits atomically via `fsync` + `rename`):

```bash
leakveil scrub path/to/session.jsonl --apply
```

Note: `leakveil scrub` explicitly refuses to mutate SQLite and WAL files to prevent database corruption. Rotate compromised credentials with your provider immediately; scrubbing local files never replaces key rotation.
