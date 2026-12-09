# Comprehensive Study Guide: AI Coding Agents, Repository Governance & Secret Isolation

> Updated 2026-12-09. Companion engineering reference for [`SinaEstavi/leakveil`](https://github.com/SinaEstavi/leakveil) and the [Interactive Lab Kit](https://sinaestavi.com/lab/leakveil/).

![The Inference Credential Leak Surface — Defense-in-Depth Architecture Blueprint](./architecture-blueprint.webp)

## 1. Agent Rule Configuration & Three-Layer Governance

When multiple coding agents share one codebase, separate universal rules, thin tool entrypoints, and deterministic execution permissions to eliminate rule drift.

- **Layer 1 — Common Rules (AGENTS.md):** Universal repository constitution: build/test commands, architecture invariants, definition of done, and forbidden secret paths.
- **Layer 2 — Tool Entrypoint (CLAUDE.md):** Thin bridge starting with `@AGENTS.md` (or symlink) plus harness-specific workflow notes. Claude Code reads `AGENTS.md` only as fallback when no `CLAUDE.md` exists.
- **Layer 3 — Execution Permissions & Hooks:** Deterministic non-textual enforcement in `.claude/settings.json`, `.codex/hooks.json` / `.codex/config.toml`, `.gemini/settings.json`, and `.cursor/hooks.json`.

## 2. Documented 2026 Exposure Vectors & CVEs

Prompt-level prohibitions are advisory only; real-world 2026 issues and CVEs show model-side, harness-side, and local-disk persistence vectors.

- **Command Echo Leaks (Claude Code #44868 & #59094, Codex #13778):** Inspection tools (`grep -n`, `cat`, `sed`, PowerShell `Get-Content`) echo raw `.env` / `.dev.vars` lines into stdout, upstream context, and local history.
- **CLAUDE_ENV_FILE Inlining (#43236):** SessionStart hook exports inlined into `bash -c` strings can surface via `ps aux`, JSONL logs, and mode-644 files under `~/.claude/session-env/`.
- **FileChanged System Reminders (#44909):** Editor saves on `.dev.vars` trigger watcher reminders injected into context outside `PreToolUse` hooks and `.gitignore`.
- **Comment and Control CI Injection:** Adversarial PR titles, issue comments, or hidden HTML tags coerce headless CI coding agents into posting tokens back into public GitHub threads.
- **CVE-2026-54316 (Claude Code WebFetch):** Pre-approved `huggingface.co` domain abused as an out-of-band covert channel to exfiltrate API keys via dataset download counters (patched in v2.1.163).
- **CVE-2026-12537 (Gemini CLI, CVSS 10.0):** Crafted `.gemini/.env` in a pull request triggered host OS execution prior to container sandbox initialization.

## 3. Local AI Session Stores Outside Git Control

Git scanners like Gitleaks inspect committed trees only; coding agents persist uncommitted tool outputs directly into local workstation stores.

| Harness | Local Store | Format |
| --- | --- | --- |
| Claude Code | `~/.claude (or CLAUDE_CONFIG_DIR)` | Append-only JSONL session transcripts |
| OpenAI Codex CLI | `~/.codex` | SQLite WAL databases and JSONL logs |
| Gemini CLI | `~/.gemini` | Local session JSON / transcript stores |
| Cursor | `Workspace state.vscdb / local stores` | SQLite databases (WAL mode) |
| GitHub Copilot CLI & Editor | `~/.copilot / CopilotCodingHome` | JSONL event logs and SQLite indexes |

## 4. OWASP 2026 LLM & Agentic Security Alignment

The August 2026 OWASP Top 10 for LLM Applications elevated runtime agent risks (LLM03 Excessive Agency up 3, LLM06 Unbounded Consumption up 4, LLM08 widened to Hidden Context Exposure), paired with the OWASP Top 10 for Agentic Applications (ASI01–ASI10).

- LLM01 Prompt Injection & LLM02 Sensitive Information Disclosure remain top systemic priorities.
- LLM03 Excessive Agency & ASI02 Tool Misuse directly motivate fail-closed PreToolUse hooks and least-privilege secret isolation.
- LLM08 Hidden Context Exposure broadens protection across all unrendered tool outputs, retrieved RAG payloads, and session histories.

## Short-Answer Engineering Verification

### 1. How does Claude Code handle AGENTS.md when a CLAUDE.md file is present?

Claude Code reads CLAUDE.md and ignores AGENTS.md unless CLAUDE.md explicitly imports it via `@AGENTS.md` (or a symlink). Native fallback to AGENTS.md occurs only when no CLAUDE.md exists in the directory tree.

### 2. What vulnerability did CVE-2026-54316 expose in Claude Code's WebFetch tool?

Pre-approved requests to huggingface.co could be weaponized as a covert exfiltration side channel, leaking stolen credentials character by character through repository download counters (resolved in v2.1.163).

### 3. How can saving a file in an editor trigger a leak via FileChanged notifications?

Harness file watchers inject modified lines from saved files like `.dev.vars` directly into model context as system reminders, bypassing PreToolUse hooks and `.gitignore`.

### 4. Why are natural-language rules in CLAUDE.md advisory rather than enforceable?

LLMs process Markdown rules as probabilistic context that loses attention weight under debugging pressure or prompt injection; deterministic enforcement requires harness hooks or sandbox policies.

### 5. How does the 'Comment and Control' CI attack operate?

Untrusted PR titles, issue comments, or hidden HTML comments carry indirect prompt injections that coerce headless CI agents into reading env secrets and posting them publicly.

### 6. What changed when OWASP renamed LLM08 to Hidden Context Exposure in 2026?

It widened scope from system prompts alone to the entire unrendered context window, including tool definitions, tool responses, RAG chunks, and persisted session histories.

### 7. Through which three local channels can CLAUDE_ENV_FILE exports leak?

Inlined `bash -c` arguments visible to `ps aux`, raw command strings persisted in JSONL transcripts, and mode-644 files left in `~/.claude/session-env/`.

### 8. Why do traditional Git scanners miss local coding-agent credential leaks?

Git scanners inspect staged files and commit history, whereas coding agents write uncommitted tool outputs directly to local application directories outside version control.

### 9. Why did CVE-2026-12537 in Gemini CLI receive a CVSS 10.0 score?

A crafted `.gemini/.env` in a pull request executed arbitrary OS commands on the CI host before sandbox initialization, exposing sibling process environments and supply-chain workflows.

### 10. What pattern establishes AGENTS.md as a single source of truth across Claude Code and Codex?

Place universal rules in root `AGENTS.md`, start `CLAUDE.md` with `@AGENTS.md`, and isolate deterministic permissions and hooks in `.claude/settings.json` and `.codex/hooks.json`.

## Architecture Design Prompts

1. Deterministic Enforcement vs. Advisory Guidance: Contrast Markdown instruction files with PreToolUse hooks, value-free escape hatches, and runtime policy kernels.
2. CI/CD Pipeline Attack Surfaces: Apply least-privilege egress, credential scoping, and pre-sandbox isolation in light of Comment and Control, CVE-2026-54316, and CVE-2026-12537.
3. Evolution of OWASP 2026 Frameworks: Analyze why Excessive Agency (LLM03) and Unbounded Consumption (LLM06) rose alongside Agentic ASI01–ASI10.
4. Shadow AI & Local Session Artifacts: Design an enterprise audit and rotate-first remediation workflow for uncommitted local JSONL and SQLite stores.
5. Heterogeneous Multi-Agent Governance: Specify repository layout, precedence rules, and drift checks across Claude Code, Codex CLI, Gemini CLI, and Cursor.

## Glossary

- **AGENTS.md:** Open Markdown constitution at repository root defining universal build commands, standards, and safety boundaries for coding agents.
- **Agent Goal Hijack (ASI01):** OWASP Agentic risk where prompt injection or deceptive inputs redirect an autonomous agent toward attacker objectives.
- **Comment and Control:** CI exploitation pattern using untrusted GitHub issue or PR metadata to exfiltrate pipeline secrets into public comments.
- **CVE-2026-12537:** Critical (CVSS 10.0) Gemini CLI flaw where a crafted PR `.gemini/.env` triggered host command execution before sandbox initialization.
- **CVE-2026-54316:** Claude Code WebFetch flaw allowing character-by-character covert exfiltration via pre-approved huggingface.co paths (fixed in v2.1.163).
- **Dual-Exposure Leak Surface:** Simultaneous leakage of a read credential upstream to cloud inference/prompt caches and downstream to persistent local disk transcripts.
- **Excessive Agency (LLM03):** OWASP LLM 2026 category covering over-privileged tool access or autonomy enabling flawed model outputs to cause destructive impact.
- **FileChanged Notification:** Harness watcher event injecting modified file lines directly into context as a system reminder, bypassing PreToolUse hooks.
- **Hidden Context Exposure (LLM08):** 2026 OWASP expansion of System Prompt Leakage covering all unrendered tool schemas, outputs, RAG context, and histories.
- **Lossless JSONL Patching:** In-place byte patching of matched JSON string literals without full JSON.parse/stringify, preserving 64-bit integers and `__proto__` keys.
- **PreToolUse / BeforeTool Hook:** Deterministic harness boundary invoked prior to tool execution, returning exit code 2 (or failClosed) to block unauthorized secret access.
- **Short-Secret Hash Oracle:** Offline dictionary attack against unsalted hashes of short passwords (<20 chars) leaked inside audit or SARIF reports.
- **SQLite WAL (Write-Ahead Logging):** Transactional journaling mode used by local coding-agent stores that requires strict read-only auditing (`readOnly: true`) to avoid corruption.
- **Value-Free Escape Hatch:** Safe metadata-only inspection primitive (`leakveil keys` + `SKILL.md`) answering debugging questions with zero secret bytes exposed.
