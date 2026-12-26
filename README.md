# leakveil

[![CI](https://github.com/SinaEstavi/leakveil/actions/workflows/ci.yml/badge.svg)](https://github.com/SinaEstavi/leakveil/actions/workflows/ci.yml)
[![npm (pending v0.1.1)](https://img.shields.io/badge/npm-pending_v0.1.1-lightgrey.svg)](#installation--quick-start)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Runtime Dependencies: 0](https://img.shields.io/badge/runtime_deps-0-brightgreen.svg)](package.json)
[![Node.js >= 22.13](https://img.shields.io/badge/node-%3E%3D22.13-brightgreen.svg)](package.json)

**Your coding agent already ran `cat .env`. Now your API keys sit in `~/.claude`, `~/.codex`, `~/.gemini`, and `~/.cursor` JSONL and SQLite logs.**

`leakveil` is a zero-dependency, 100% offline, zero-telemetry CLI (`Node >= 22.13.0`) that stops coding agents from touching raw credentials, audits local agent transcript stores read-only (including SQLite/WAL databases), and atomically scrubs `.jsonl` logs.

Supports **Claude Code**, **OpenAI Codex CLI**, **Gemini CLI**, and **Cursor**. Interactive lab kit, slides, quiz, and deep-dive research live at **[sinaestavi.com/lab/leakveil/](https://sinaestavi.com/lab/leakveil/)**.

> **Security release (`v0.1.1`):** Fixes a `v0.1.0` schema mismatch where Codex CLI `PostToolUse` output contained non-schema keys (`redactedOutput`, `findings`), causing Codex to reject the hook payload and pass raw tool output through. `v0.1.1` emits strict `{"decision":"block","reason":"..."}`, closes Claude `PowerShell`/`PostToolUseFailure`/`onFailure` gaps, updates Cursor `preToolUse` for `failClosed: true`, and exits `2` (`INCOMPLETE`) when `audit` skips files `> 50 MB`. See [CHANGELOG.md](./CHANGELOG.md) for full details and the pre-publish live Cursor `P3-1` verification gate.

---

## Live Offline Sandbox Demo

Captured verbatim from `TMPDIR=/tmp node dist/cli.js demo` on synthetic temporary fixtures (never reads your real `~/.claude`, `~/.codex`, `~/.gemini`, or `~/.cursor` directories; cleans up automatically):

```text
======================================================================
leakveil v0.1.1 -- Offline Sandbox Demo (zero API keys, zero telemetry)
======================================================================

[1/4] Safe .env Inspection (`leakveil keys`)
leakveil keys -- Safe .env Inspector (values never displayed)
Example template: /tmp/leakveil-demo-ikacpx/demo-project/.env.example

File: /tmp/leakveil-demo-ikacpx/demo-project/.env (7 keys: 6 set, 1 empty)
  VARIABLE            STATUS  SHAPE      SIZE     NOTE
  ------------------  ------  ---------  -------  ----
  APP_PORT            set     numeric    1-8B
  DATABASE_URL        set     url        33-64B
  DEBUG_MODE          set     boolean    1-8B
  EMPTY_TOKEN         empty   empty      0B
  JWT_SIGNING_SECRET  set     key-like   33-64B   matches .env.example placeholder
  OPENAI_API_KEY      set     key-like   33-64B
  SHORT_APP_SECRET    set     string     9-16B

Comparison against example template:
  Missing or empty (1): STRIPE_WEBHOOK_SECRET
  Extra in env (3): DEBUG_MODE, EMPTY_TOKEN, SHORT_APP_SECRET

[2/4] Read-Only 4-Harness Transcript Audit (`leakveil audit`)
leakveil audit -- Read-Only Secret Transcript Inventory
Scanned: 4 file(s) (1 SQLite DBs read-only)
Findings: 6 total (4 unique fingerprints) | critical=3 high=2 medium=1

Masked Findings (raw secret values are never printed):
  [CRITICAL] openai-api-key | harness=claude | ****F1gH (sha256:841ca8fc)
    location: /tmp/leakveil-demo-ikacpx/home/.claude/projects/demo-project/session-001.jsonl :: line:2 ($.content)
  [MEDIUM] env-high-entropy | harness=claude | ****
    location: /tmp/leakveil-demo-ikacpx/home/.claude/projects/demo-project/session-001.jsonl :: line:2 ($.content)
  [CRITICAL] anthropic-api-key | harness=codex | ****W3xY (sha256:3bc0f74c)
    location: /tmp/leakveil-demo-ikacpx/home/.codex/sessions/state.sqlite :: table:tool_events row:1 col:output ($.stdout)
  [HIGH] database-uri | harness=codex | ****
    location: /tmp/leakveil-demo-ikacpx/home/.codex/sessions/state.sqlite :: table:tool_events row:1 col:output ($.stdout)
  [CRITICAL] github-token | harness=cursor | ****N4oP (sha256:d7a1dd72)
    location: /tmp/leakveil-demo-ikacpx/home/.cursor/projects/demo/agent-transcripts/chat-001.jsonl :: line:1 ($.output)
  [HIGH] google-api-key | harness=gemini | ****dF1g (sha256:79c26cad)
    location: /tmp/leakveil-demo-ikacpx/home/.gemini/tmp/demo/chats/session-demo.json :: $.messages[1].text

Provider Key-Rotation Checklist:
  - Anthropic (anthropic-api-key): 1 unique fingerprint(s), 1 occurrence(s) -> https://console.anthropic.com/settings/keys
  - Database (database-uri): 1 occurrence(s) -> https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password
  - Generic Secret (env-high-entropy): 1 occurrence(s) -> https://owasp.org/www-project-cheat-sheets/cheatsheets/Secrets_Management_Cheat_Sheet.html
  - GitHub (github-token): 1 unique fingerprint(s), 1 occurrence(s) -> https://github.com/settings/tokens
  - Google Cloud / Gemini (google-api-key): 1 unique fingerprint(s), 1 occurrence(s) -> https://aistudio.google.com/apikey
  - OpenAI (openai-api-key): 1 unique fingerprint(s), 1 occurrence(s) -> https://platform.openai.com/api-keys

[3/4] Cross-Harness Hook Protection (`leakveil hook-filter`)
  PreToolUse (cat .env) -> action=block, exitCode=2
    reason: Blocked by leakveil: accessing secret target (.env) directly would expose raw credentials in agent transcripts. Run `leakveil keys` instead to inspect variable names, presence, and shapes safely without printing secret values.
  PostToolUse (Claude redaction) -> action=redact, findings=2
    updatedToolOutput: {"stdout":"Loaded token: [REDACTED:openai-api-key:****F1gH:sha256:841ca8fc] and SHORT_APP_SECRET=[REDACTED:env-high-entropy:short]","stderr":"","exitCode":0,"interrupted":false}

[4/4] Opt-In JSONL Scrubber (`leakveil scrub` dry-run & SQLite safety)
leakveil scrub -- DRY-RUN (no files modified)
Target: /tmp/leakveil-demo-ikacpx/home/.claude/projects/demo-project/session-001.jsonl
Summary: 3 total line(s), 1 affected line(s), 2 redaction(s)

Affected lines:
  line:2 | rules=openai-api-key,env-high-entropy | masked=****F1gH,**** | fingerprints=sha256:841ca8fc,****

Note: Dry-run only: no files were modified. Close the active coding-agent session before running with --apply to create a 0600 backup and scrub atomically.

  SQLite protection check: Refusing to mutate SQLite/WAL file (/tmp/leakveil-demo-ikacpx/home/.codex/sessions/state.sqlite). Active SQLite and WAL databases stay strictly read-only in leakveil v0.1 to prevent database corruption. Use `leakveil audit` to inventory secrets and rotate exposed credentials with your provider.

Demo completed offline in 20ms. Temporary sandbox cleaned up.
```

---

## Why leakveil

When an agent debugs an environment error by running `cat .env`, `grep KEY .dev.vars`, or reading a key file, the raw secret doesn't stay ephemeral — it gets persisted to local JSONL files and SQLite databases (`~/.claude`, `~/.codex`, `~/.gemini`, `~/.cursor`) and sent into model context.

`leakveil` closes all three layers offline:

1. **Prevent (`keys` + `guard` + `hook-filter`):** `leakveil keys` lets agents check `.env` variable names, presence, value shapes, coarse size buckets, and `.env.example` parity without ever printing a single secret byte. `leakveil guard` + `leakveil hook-filter` block raw secret-file reads across all four harnesses and apply each harness's native post-tool protection.
2. **Audit (`audit`):** Scans local transcripts across Claude Code, Codex CLI, Gemini CLI, and Cursor — opening Codex/Cursor SQLite stores via Node's built-in `node:sqlite` in strict `{ readOnly: true }` mode — and prints a masked inventory with official provider key-rotation URLs.
3. **Scrub (`scrub`, opt-in):** Losslessly redacts `.jsonl` transcripts (dry-run by default, `0600` backup, 60-second active-session guard, pre-rename concurrent-change check, JSON & line-count parity verification, `fsync` + atomic `rename`, explicit refusal on SQLite/WAL files).

---

## Installation & Quick Start

### Requirements

- Node.js `>= 22.13.0` (uses built-in `node:sqlite`, `node:crypto`, `node:util`)
- `0` runtime npm dependencies
- `0` network calls, `0` telemetry

### Run from source (available now)

```bash
git clone https://github.com/SinaEstavi/leakveil.git
cd leakveil
npm ci && npm run build
node dist/cli.js demo
```

To place `leakveil` on your `PATH` from your local checkout (recommended when configuring harness hooks):

```bash
npm link
leakveil keys
leakveil audit
```

### Post-publish `npx` quickstart (pending `v0.1.1` npm release)

`leakveil` is not yet published on the npm registry. Once `v0.1.1` is tagged and published via OIDC Trusted Publishing, you will be able to run without cloning:

```bash
# Post-publish (available once leakveil@0.1.1 is live on npm)
npx leakveil demo
npx leakveil keys
npx leakveil audit
npx leakveil guard all --write
```

---

## 4-Harness Capability Matrix

Generated configs are dated (`lastVerified: "2026-12-25"`) and merge non-destructively into existing project settings with `leakveil guard <harness|all> --write`.

| Harness | Target Config | Pre-Tool Blocking | Post-Tool Capability & Honest Limits |
| --- | --- | --- | --- |
| **Claude Code** (`>= v2.1.121` / `>= v2.1.295` for `PreToolUse` `onFailure`) | `.claude/settings.json` | `permissions.deny` (`Read`/`Edit`/`MultiEdit`/`Write`) + `PreToolUse` (`Read`/`Edit`/`MultiEdit`/`Write`/`Bash`/`PowerShell`/`Grep`/`Glob`) exit-2 + `"onFailure": "block"` | **Inline rewrite on success + warning on failure:** `PostToolUse` (`Bash`/`PowerShell`/`Read`/`Grep`/`WebFetch`/`mcp__.*`) emits native-shape `hookSpecificOutput.updatedToolOutput` (`>= v2.1.121`; a crashing `PostToolUse` hook leaves raw output visible). Failed commands fire `PostToolUseFailure`, emitting a masked rotation warning via `additionalContext` only (cannot replace raw error output). |
| **Codex CLI** | `.codex/hooks.json` | `PreToolUse` exit-2 (requires trusting hooks via `/hooks`; hook-failure blocking is opt-in in Codex) | **Block + result replacement (`v0.1.1` fix):** `PostToolUse` emits strict `{"decision":"block","reason":"..."}` with zero unknown fields so Codex replaces the tool result with the redacted reason. |
| **Gemini CLI** | `.gemini/settings.json` | `BeforeTool` exit-2 | **Deny / exit-2 replacement:** `AfterTool` exits with code `2` and emits `{"decision":"deny","reason":"..."}` to replace tool output with the redacted reason. |
| **Cursor** | `.cursor/hooks.json` | `preToolUse` with `"failClosed": true` (emits `{"permission":"allow"}` when allowed; see `P3-1` live verification note in [CHANGELOG.md](./CHANGELOG.md)) | **Observational warning only (standard tools):** `postToolUse` detects leaks and returns strictly `{"additional_context":"..."}` warning text for immediate key rotation, but cannot rewrite standard tool output before it enters model context (hard prevention relies on `preToolUse` with `"failClosed": true`; MCP `updated_mcp_tool_output` is not emitted in `v0.1.1`). |

> **Honest boundary note:** Pre-tool blocking (`leakveil guard` + `leakveil hook-filter`) and value-free inspection (`leakveil keys`) are the primary defenses across all four harnesses. Claude Code `permissions.deny` `.env.*`/`.env*` globs may also match `.env.example` — use `leakveil keys` to inspect templates safely. See [SECURITY.md](./SECURITY.md) for the complete trust boundary.

---

## Architecture Comparison: `leakveil` vs `gitleaks` & `trufflehog`

`leakveil` is **complementary** to repository secret scanners like `gitleaks` and `trufflehog`, not a replacement for Git history or cloud/SaaS auditing:

| Capability | `leakveil` | `gitleaks` | `trufflehog` |
| --- | --- | --- | --- |
| **Primary scope** | Local coding-agent runtime (`.env` firewall, harness hooks) + `~/.claude`, `~/.codex`, `~/.gemini`, `~/.cursor` transcripts | Git repositories, commit history, directories, stdin | Git repositories, cloud/SaaS stores, filesystems, CI pipelines |
| **Value-free agent `.env` inspector (`keys`)** | Built-in (names, shapes, size buckets, `.env.example` diff; zero values) | No | No |
| **Coding-agent Pre/Post hook generator & filter** | Built-in for Claude Code, Codex CLI, Gemini CLI, Cursor | Git pre-commit hooks only | Git pre-commit hooks only |
| **Read-only agent SQLite/WAL transcript scan** | Built-in via `node:sqlite` `{ readOnly: true }` (skips locked WAL safely) | No native agent SQLite table scanner | No native agent SQLite table scanner |
| **Lossless atomic `.jsonl` transcript scrubber** | Built-in (dry-run default, `0600` backup, `fsync` + `rename`, refuses SQLite) | No (detection only) | No (detection only) |
| **Network / live credential verification** | Strictly `100%` offline (`0` runtime deps, no HTTP/fetch in `src/`) | Offline by default | Optional live verification against providers (`--no-verification` for offline) |
| **Git history & enterprise SaaS connectors** | Out of scope — pair with `gitleaks` or `trufflehog` | Extensive Git & CI support | Extensive Git, S3, Slack, Jira, SaaS & 800+ detectors |

---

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
- Suspicious variable-name guard: if a malformed `.env` line parses a pasted secret or base64 token as a variable name (such as a bare base64 string ending in `==`), `leakveil keys` replaces it with `<suspicious-name #N>` and emits a warning.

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

### `leakveil hook-filter`

Executable stdin hook handler invoked by generated guard configs:

```bash
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat .env"}}' \
  | leakveil hook-filter --harness claude --stage pre
```

- Blocks direct file reads and shell commands (`cat`, `grep`, `rg`, `sed`, `awk`, `Get-Content`, `printenv`, `bash -c`, etc., including Windows backslash paths like `deploy\.env`) targeting `.env*`, `.dev.vars`, `*.pem`, `*.key`, and similar secret files, while allowing safe templates such as `.env.example`.
- Exits with code `2` and instructs the agent to run `leakveil keys` instead.
- Scans and redacts detected secret values in post-tool outputs using each harness's native protocol.

### `leakveil scrub <file.jsonl> [--apply] [--force] [--backup-dir <dir>]`

Safe opt-in redactor for line-delimited JSON (`.jsonl`) transcript files. **Close the active coding-agent session before running `scrub --apply`.**

```bash
# Dry-run (default, never touches disk)
leakveil scrub session.jsonl

# Apply atomically with a 0600 backup (after closing the active agent session)
leakveil scrub session.jsonl --apply --backup-dir ./scrub-backups

# Override the 60-second active-session mtime guard only when no session is writing
leakveil scrub session.jsonl --apply --force
```

Safety invariants:
- Dry-run by default; disk is never touched without `--apply`.
- Active-session data-loss guard: refuses `--apply` on any `.jsonl` file modified within the last 60 seconds unless `--force` is passed, and re-`stat`s (`size`, `mtimeMs`, `ino`) immediately before atomic `rename` to abort cleanly if the file changed concurrently.
- Explicitly refuses to mutate SQLite or WAL files (checked by extension and magic header bytes) and symbolic links.
- Lossless in-place JSON string patching: unchanged lines stay byte-identical, and redacted lines preserve non-string tokens (including integers `> Number.MAX_SAFE_INTEGER`) and `"__proto__"` keys verbatim.
- Verifies every line parses as valid JSON before and after redaction, enforces strict line-count parity, and re-scans redacted lines before committing.
- Writes a `0600`-permissioned backup with a `.jsonl.leakveil-backup` suffix (ignored by harnesses and `leakveil audit`) and commits changes via same-directory temp file `fsync` + atomic `rename`. Delete the backup securely after verification and key rotation.

---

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

---

## Architecture Blueprint & Companion Research

![The Inference Credential Leak Surface — Defense-in-Depth Blueprint](./docs/architecture-blueprint.webp)

- **Interactive Lab Kit (Video, 15-Slide PDF, 12-Question Quiz, 18 Flashcards):** [sinaestavi.com/lab/leakveil/](https://sinaestavi.com/lab/leakveil/)
- **Canonical Systems Monograph:** [*The Inference Credential Leak Surface*](https://sinaestavi.com/lab/research/inference-credential-leak-surface/)
- **31-Minute Architectural Deep Dive Podcast:** [sinaestavi.com/podcast/inference-credential-leak-surface-deep-dive/](https://sinaestavi.com/podcast/inference-credential-leak-surface-deep-dive/)
- **Offline Study Guide & Vector Diagram:** [`docs/architecture-study-guide.md`](./docs/architecture-study-guide.md) · [`docs/architecture-blueprint.svg`](./docs/architecture-blueprint.svg)
- **Agent Discovery & Skill Metadata:** [`SKILL.md`](./SKILL.md) (hosted: [sinaestavi.com/lab/skills/leakveil.md](https://sinaestavi.com/lab/skills/leakveil.md)) · [`agents.json`](./agents.json) · [`llms.txt`](./llms.txt)

## Development, Security & Governance

```bash
npm ci
npm run typecheck
npm test
npm run demo
```

- **Security Policy & Vulnerability Disclosure:** [SECURITY.md](./SECURITY.md)
- **Contributing Guide:** [CONTRIBUTING.md](./CONTRIBUTING.md)
- **Code of Conduct:** [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)
- **Citation Metadata:** [CITATION.cff](./CITATION.cff)
- **Changelog:** [CHANGELOG.md](./CHANGELOG.md)

## License

MIT License. Copyright (c) 2026 Sina Estavi. See [LICENSE](./LICENSE).
