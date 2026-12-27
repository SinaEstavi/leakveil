# Changelog

All notable changes to `leakveil` are documented in this file.

## [0.1.1] - 2026-12-25 (Pending Merge, Tag & npm Publish)

### Security & Fixed (`7eba97d`, `b8e9e1b`)
- **P0 — Strict Codex CLI `PostToolUse` schema compliance (`src/hook-filter.ts`):** Removed non-schema fields (`redactedOutput`, `findings`) from Codex CLI `PostToolUse` stdout JSON. Previously Codex's strict `#[serde(deny_unknown_fields)]` / `additionalProperties: false` schema rejected the payload as invalid, marked the hook failed, and passed raw secret output to the model. Output now strictly matches `{"decision":"block","reason":"..."}`.
- **P1 — Claude Code `Edit`/`MultiEdit`/`Write`/`PowerShell` & `PostToolUseFailure` coverage (`src/guard.ts`, `src/hook-filter.ts`):** Added `Edit`, `MultiEdit`, `Write`, and `PowerShell` to Claude Code's `PreToolUse` matcher, added `PowerShell` to `PostToolUse`, and registered `PostToolUseFailure` (emitting a masked rotation warning via `additionalContext` only, since failed commands cannot replace raw error output). Matching `DIRECT_FILE_TOOLS` and `SHELL_TOOLS` entries provide defense in depth.
- **P1 — Claude Code `PreToolUse` fail-closed policy (`src/guard.ts`):** Added `"onFailure": "block"` to Claude Code `PreToolUse` (requires Claude Code `>= v2.1.295`; scoped to `PreToolUse` only because a crashing `PostToolUse` hook leaves raw tool output visible).
- **P1 — Cursor `preToolUse` `failClosed` & strict `postToolUse` contract (`src/hook-filter.ts`):** Cursor `preToolUse` allow now emits `{"permission":"allow"}` for `"failClosed": true`, `preToolUse` deny uses snake_case `user_message`/`agent_message`, and `postToolUse` emits strictly `{"additional_context":"..."}` while preserving the honest observational-only disclosure for standard tools.
- **P1 — Fixed invalid-JSON stderr (`src/cli.ts`):** `leakveil hook-filter` now emits a constant error message on invalid stdin JSON without echoing parser input snippets.
- **P1 — `leakveil audit` 50 MB incomplete-scan exit code (`src/audit.ts`, `src/cli.ts`):** Moved the 50 MB size check after file-type and harness filtering, labeled text output `INCOMPLETE`, and changed exit code from `0` to `2` when a candidate file exceeds 50 MB and no findings are reported.
- Updated `GUARD_LAST_VERIFIED` to `2026-12-25` and synced `package-lock.json` to `0.1.1`.

### Added & Release-Readiness Hardening
- Polished `README.md` with top status badges, live offline `node dist/cli.js demo` capture, honest 4-harness capability matrix, architectural comparison vs `gitleaks`/`trufflehog`, and `sinaestavi.com/lab/leakveil/` companion links.
- Added repository security, governance, and agent-discovery files: `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CITATION.cff`, `agents.json`, `llms.txt`, `.github/ISSUE_TEMPLATE/{bug_report,config}.yml`, `.github/dependabot.yml`, and `.github/FUNDING.yml`.
- Hardened `.github/workflows/release.yml` with SHA-pinned actions, `npm >= 11.5.1` OIDC Trusted Publishing guard, git-tag vs `package.json`/`package-lock.json` version verification, `< 120 KB` tarball & no-image-bloat guard, `npm publish --provenance --access public`, and automated `gh release create --generate-notes --verify-tag`.
- Included `SECURITY.md`, `agents.json`, and `llms.txt` in `package.json` `"files"` while keeping `docs/*.webp` excluded.

### Pre-Publish Verification Gate
- **Live Cursor `P3-1` check (before tagging/publishing `v0.1.1`):** Verify in a live Cursor session that `preToolUse` returning `{"permission":"allow"}` under `"failClosed": true` permits benign commands (such as `ls`) without auto-approving arbitrary non-allowlisted commands.
- Cross-family static & unit-test gate on `b8e9e1b`: `50/50` tests pass (`P0=0, P1=0, P2=0`).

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
