# Changelog

All notable changes to `leakveil` are documented in this file.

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
