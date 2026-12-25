# Changelog

All notable changes to `leakveil` are documented in this file.

## [0.1.1] - 2026-12-25

### Fixed
- **Security (P0):** Removed non-schema fields (`redactedOutput`, `findings`) from Codex CLI `PostToolUse` stdout JSON in `src/hook-filter.ts`. Previously Codex's strict `#[serde(deny_unknown_fields)]` / `additionalProperties: false` schema rejected the payload as invalid, marked the hook failed, and passed raw secret output to the model. Output now strictly matches `{"decision":"block","reason":"..."}`.
- Added `Edit`, `MultiEdit`, `Write`, and `PowerShell` to Claude Code's `PreToolUse` matcher, `PowerShell` to `PostToolUse`, and registered `PostToolUseFailure` (masked rotation warning via `additionalContext` only; `src/guard.ts`, `src/hook-filter.ts`). Corresponding `DIRECT_FILE_TOOLS` / `SHELL_TOOLS` entries are defensive alongside the matcher fix.
- Added `"onFailure": "block"` to Claude Code `PreToolUse` (`src/guard.ts`; requires Claude Code `>= v2.1.295`; applies to `PreToolUse` only because a failed `PostToolUse` hook leaves raw output visible).
- Cursor `preToolUse` allow now emits `{"permission":"allow"}` for `failClosed: true`, `preToolUse` deny uses snake_case `user_message`/`agent_message`, and `postToolUse` emits strictly `{"additional_context":"..."}` (`src/hook-filter.ts`) while keeping the observational-only disclosure for standard tools.
- Fixed `hook-filter` invalid-JSON stderr to emit a fixed string without echoing parser input snippets (`src/cli.ts`).
- `leakveil audit` now moves the 50 MB check after file-type/harness filtering, marks text status `INCOMPLETE`, and exits with code `2` (instead of `0`) when no findings are reported and a candidate file exceeded the 50 MB limit (`src/audit.ts`, `src/cli.ts`).
- Updated `GUARD_LAST_VERIFIED` to `2026-12-25` and clarified Codex `/hooks` trust requirement, Codex opt-in failure policy, `PostToolUse` result-replacement behavior, and audit exit codes in `README.md` and `SKILL.md`.

## [0.1.0] - 2026-12-08

### Added
- Zero-runtime-dependency, offline TypeScript/Node (`>= 22.13.0`) CLI and programmatic API.
- Strict secret masking engine (`src/mask.ts`): zero prefix exposure, full `****` masking without unsalted SHA-256 fingerprints (`[REDACTED:<rule>:short]`) for secrets `< 20` code points and multiline/PEM keys, and 8-hex SHA-256 fingerprints + last-4 suffix for `>= 20`-char tokens.
- High-precision provider and structured secret detectors (`src/detectors.ts`) with `.env.example` placeholder suppression and official provider key-rotation URLs.
- `leakveil audit`: 100% read-only transcript auditor for Claude Code, Codex CLI (JSONL + strict read-only `node:sqlite`), Gemini CLI, and Cursor with `text`, `json`, and `sarif` output formats.
- `leakveil keys`: safe agent-facing `.env` / `.dev.vars` inspector reporting variable names, status, value shapes, coarse byte-length buckets, `.env.example` diffs, and suspicious-variable-name redaction (`<suspicious-name #N>`) without exposing any values.
- `leakveil guard` and `leakveil hook-filter`: dated (`2026-12-08`) cross-harness hook & deny generator (`Claude Code >= v2.1.121` universal `updatedToolOutput`, `Read`/`Edit`/`MultiEdit`/`Write` deny rules) and executable stdin pre/post tool filter.
- `leakveil scrub`: dry-run-by-default JSONL-only scrubber with explicit SQLite/WAL refusal, 60-second active-session mtime guard (`--force` override), pre-rename concurrent-modification stat guard, lossless in-place JSON string patching (preserving integers `> Number.MAX_SAFE_INTEGER` and `"__proto__"`), `0600` `.jsonl.leakveil-backup` backup creation, JSON/line-count verification, and `fsync` + atomic `rename`.
- `leakveil demo`: sub-2-second offline isolated sandbox demo with synthetic fixtures.
- Root `SKILL.md` teaching coding agents to use `leakveil keys` instead of reading `.env` files.
