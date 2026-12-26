# Security Policy

## Supported Versions

| Version | Supported | Notes |
| --- | --- | --- |
| `0.1.1` (latest) | Yes | Includes P0 Codex `PostToolUse` schema fix, Claude `PowerShell`/`PostToolUseFailure`/`onFailure` hardening, Cursor `preToolUse` `failClosed` allow response, and `audit` 50 MB exit-2 signaling |
| `0.1.0` | No — upgrade immediately | Public `0.1.0` emitted non-schema fields in Codex `PostToolUse` JSON, causing Codex CLI to reject the payload and pass raw tool output through |

## Reporting a Vulnerability

**Do NOT open a public GitHub issue, pull request, or discussion for suspected security vulnerabilities.**

1. **Preferred:** Submit a report via **GitHub Private Vulnerability Reporting**:
   `https://github.com/SinaEstavi/leakveil/security/advisories/new`
2. **Fallback:** Email `hello@sinaestavi.com` with subject `[SECURITY] leakveil`.

Include **only minimal synthetic reproductions** (fake tokens, synthetic fixtures). Never email or upload real API keys, private transcripts, `.env` files, or customer data.

We aim to acknowledge reports within **72 hours** and coordinate disclosure before publishing a fix and regression test.

## Security Guarantees & Trust Boundary

### What `leakveil` Guarantees

- **100% offline & zero runtime dependencies:** `leakveil` performs zero network calls, zero telemetry, and zero update pings. Automated tests enforce `dependencies === undefined` and the absence of `node:http`, `node:https`, and `fetch()` across `src/`.
- **Zero raw secret echo:**
  - `leakveil keys` never prints any `.env` value, prefix, suffix, or hash — only variable names, presence, value shapes, coarse byte-length buckets, and `.env.example` parity. Suspicious pasted secrets in variable names are redacted as `<suspicious-name #N>`.
  - `leakveil audit` and `leakveil scrub` never print raw matched secrets. Short secrets (`< 20` code points) and all multiline/PEM blocks emit `****` only with no unsalted SHA-256 fingerprint (`[REDACTED:<rule>:short]`). Single-line secrets `>= 20` code points show `****` + final 4 characters + 8-hex SHA-256 fingerprint.
  - `leakveil hook-filter` emits a fixed error string on malformed stdin JSON without echoing raw input snippets.
- **Fail-closed posture:**
  - Invalid CLI usage, fatal errors, and incomplete `audit` scans where a candidate file exceeds the 50 MB cap (with no other findings) exit with code `2` (`INCOMPLETE`) rather than `0`.
  - Generated Claude Code `PreToolUse` configs set `"onFailure": "block"` (`>= v2.1.295`), and generated Cursor `preToolUse` configs set `"failClosed": true`.
- **Read-only SQLite & safe atomic JSONL scrubbing:**
  - `leakveil audit` opens SQLite databases strictly with `{ readOnly: true }` and skips locked or active WAL files with a warning rather than modifying or checkpointing them.
  - `leakveil scrub` is dry-run by default, refuses SQLite/WAL files (by extension and magic header) and symlinks, enforces a 60-second active-session mtime guard (`--force` override), re-`stat`s (`size`, `mtimeMs`, `ino`) immediately before atomic `rename`, and writes a `0600` `.jsonl.leakveil-backup`.

### Explicit OS & Harness Boundaries (Non-Claims)

- **Not an OS kernel sandbox:** `leakveil` is a user-space CLI and hook handler, not a container, mandatory access control layer, or OS firewall. A compromised process or unrestricted shell that bypasses harness hooks can still access files readable by your OS user.
- **Harness-native post-tool limits:**
  - **Claude Code:** `"onFailure": "block"` (`>= v2.1.295`) protects `PreToolUse` only; a crashing or timed-out `PostToolUse` hook leaves raw tool output visible because the tool already ran. Failed commands fire `PostToolUseFailure`, where `leakveil` emits a masked rotation warning via `additionalContext` and cannot replace raw error output.
  - **Codex CLI:** New or modified `.codex/hooks.json` entries must be explicitly trusted via `/hooks`, and hook-failure blocking is opt-in in Codex.
  - **Cursor:** `postToolUse` is observational only for standard tools (`additional_context` warning text cannot rewrite standard tool output before model ingestion); hard prevention depends on `preToolUse` with `"failClosed": true`.
- **Scrubbing never replaces rotation:** Local `.jsonl` scrubbing removes persisted lines on disk only. It does not revoke credentials or erase copies already transmitted to a model provider or persisted in SQLite stores. **Rotate any exposed credential immediately** using the provider URLs emitted by `leakveil audit`.
