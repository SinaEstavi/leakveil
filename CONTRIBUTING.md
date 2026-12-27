# Contributing to `leakveil`

Thank you for helping keep coding-agent workflows and local transcript stores safe.

> **Security issues:** Do NOT open a public issue or PR for security vulnerabilities. Follow [SECURITY.md](./SECURITY.md) instead.

## Core Design Invariants

Every pull request must preserve these project invariants (enforced by automated tests):

1. **Zero runtime dependencies** (`dependencies` stays omitted in `package.json`).
2. **100% offline & zero telemetry** (no `node:http`, `node:https`, `fetch()`, or outbound calls anywhere in `src/`).
3. **Node.js `>= 22.13.0` compatibility** using built-in Node modules (`node:sqlite`, `node:crypto`, `node:fs`, `node:util`, `node:test`).
4. **Never echo raw secrets** in stdout, stderr, JSON, SARIF, or error messages.
5. **Synthetic test fixtures only** — never commit real API keys, private `.env` files, or personal agent transcripts (`~/.claude`, `~/.codex`, `~/.gemini`, `~/.cursor`).

## Development Setup

```bash
git clone https://github.com/SinaEstavi/leakveil.git
cd leakveil
npm ci
npm run typecheck
npm test
npm run demo
```

Check package contents and tarball cleanliness before opening a PR:

```bash
npm pack --dry-run --ignore-scripts --json
```

Published tarballs must stay compact (`< 120 KB`) and must never bundle binary documentation assets (`.webp`, `.png`, `.jpg`, `.gif`).

## High-Value Contributions

- **New provider secret detectors:** Add the rule and official key-rotation URL in `src/detectors.ts`, plus positive and false-positive regression tests using clearly synthetic tokens in `tests/mask-and-detectors.test.mjs`.
- **Harness hook accuracy:** If Claude Code, Codex CLI, Gemini CLI, or Cursor changes its hook schema or matcher semantics, include the exact harness version tested, the schema documentation reference, and unit tests in `tests/guard-and-hook-filter.test.mjs`.
- **Edge-case hardening:** False negatives or parser edge cases in `.env` inspection, JSONL lossless patching, or read-only SQLite scanning with minimal synthetic repros.

## Pull Request Checklist

- [ ] `npm run typecheck` passes with 0 errors.
- [ ] `npm test` passes with 0 failures and includes regression tests for your change.
- [ ] `node dist/cli.js demo` succeeds offline cleanly.
- [ ] Documentation (`README.md`, `CHANGELOG.md`, `SKILL.md`, `agents.json`, `llms.txt`) is updated if CLI flags, exit codes, or harness behavior changed.
- [ ] Commit contains zero real secrets or personal paths.

## Code of Conduct

All participants are expected to follow [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md).
