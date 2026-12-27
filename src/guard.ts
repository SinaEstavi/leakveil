import fs from "node:fs";
import path from "node:path";
import type { GuardPlanItem, GuardResult, SupportedHarness } from "./types.js";

export const GUARD_LAST_VERIFIED = "2026-12-25";

const ALL_HARNESSES: readonly SupportedHarness[] = [
  "claude",
  "codex",
  "gemini",
  "cursor",
];

const CLAUDE_DENY_RULES = [
  "Read(.env)",
  "Read(.env.*)",
  "Read(**/.env)",
  "Read(**/.env.*)",
  "Read(.dev.vars)",
  "Read(**/.dev.vars)",
  "Read(*.pem)",
  "Read(**/*.pem)",
  "Read(*.key)",
  "Read(**/*.key)",
  "Edit(.env*)",
  "Edit(**/.env*)",
  "Edit(.dev.vars)",
  "Edit(**/.dev.vars)",
  "MultiEdit(.env*)",
  "MultiEdit(**/.env*)",
  "MultiEdit(.dev.vars)",
  "MultiEdit(**/.dev.vars)",
  "Write(.env*)",
  "Write(**/.env*)",
  "Write(.dev.vars)",
  "Write(**/.dev.vars)",
];

function buildClaudeConfig(): GuardPlanItem {
  return {
    harness: "claude",
    targetPath: path.join(".claude", "settings.json"),
    lastVerified: GUARD_LAST_VERIFIED,
    config: {
      $comment: `leakveil guard config (lastVerified: ${GUARD_LAST_VERIFIED})`,
      permissions: {
        deny: [...CLAUDE_DENY_RULES],
      },
      hooks: {
        PreToolUse: [
          {
            matcher: "Read|Edit|MultiEdit|Write|Bash|PowerShell|Grep|Glob",
            hooks: [
              {
                type: "command",
                command: "leakveil hook-filter --harness claude --stage pre",
                onFailure: "block",
              },
            ],
          },
        ],
        PostToolUse: [
          {
            matcher: "Bash|PowerShell|Read|Grep|WebFetch|mcp__.*",
            hooks: [
              {
                type: "command",
                command: "leakveil hook-filter --harness claude --stage post",
              },
            ],
          },
        ],
        PostToolUseFailure: [
          {
            matcher: "Bash|PowerShell|Read|Grep|WebFetch|mcp__.*",
            hooks: [
              {
                type: "command",
                command: "leakveil hook-filter --harness claude --stage post",
              },
            ],
          },
        ],
      },
    },
    notes: [
      "Denies direct Read, Edit, MultiEdit, and Write access to .env* and .dev.vars, plus Read access to *.pem and *.key (note: .env.* / .env* globs may also match .env.example; use `leakveil keys` safely).",
      "PreToolUse matches Read, Edit, MultiEdit, Write, Bash, PowerShell, Grep, and Glob, exits with code 2 on secret file access/shell dumps, and sets `\"onFailure\": \"block\"` so PreToolUse crashes fail closed (requires Claude Code >= v2.1.295).",
      "PostToolUse returns `hookSpecificOutput.updatedToolOutput` preserving the native `tool_response` shape (object, array, or string) on successful tool calls (supported universally in Claude Code >= v2.1.121). A failing PostToolUse hook shows stderr and leaves raw output visible because the tool already ran.",
      "PostToolUseFailure scans failing command/tool `error` text and emits a masked rotation warning in `additionalContext` (cannot replace raw error output already produced by the failed tool).",
    ],
  };
}

function buildCodexConfig(): GuardPlanItem {
  return {
    harness: "codex",
    targetPath: path.join(".codex", "hooks.json"),
    lastVerified: GUARD_LAST_VERIFIED,
    config: {
      lastVerified: GUARD_LAST_VERIFIED,
      hooks: {
        PreToolUse: [
          {
            matcher: "Bash|shell|shell_command|exec_command|read_file",
            hooks: [
              {
                type: "command",
                command: "leakveil hook-filter --harness codex --stage pre",
              },
            ],
          },
        ],
        PostToolUse: [
          {
            matcher: "Bash|shell|shell_command|exec_command|read_file",
            hooks: [
              {
                type: "command",
                command: "leakveil hook-filter --harness codex --stage post",
              },
            ],
          },
        ],
      },
    },
    notes: [
      "Trust new or changed hooks in Codex CLI with `/hooks` before they execute.",
      "PreToolUse exits with code 2 to block raw .env/.dev.vars reads and shell secret dumps.",
      "PostToolUse emits strict `{\"decision\":\"block\",\"reason\":\"...\"}` (no unknown fields) so Codex accepts the response and replaces the tool result with the redacted feedback.",
      "Note: blocking on hook execution failure in Codex is opt-in; a missing or crashing hook fails open unless configured otherwise in Codex.",
    ],
  };
}

function buildGeminiConfig(): GuardPlanItem {
  return {
    harness: "gemini",
    targetPath: path.join(".gemini", "settings.json"),
    lastVerified: GUARD_LAST_VERIFIED,
    config: {
      $comment: `leakveil guard config (lastVerified: ${GUARD_LAST_VERIFIED})`,
      hooks: {
        BeforeTool: [
          {
            matcher: "run_shell_command|read_file|grep_search|search_file_content",
            hooks: [
              {
                type: "command",
                name: "leakveil-before-tool",
                command: "leakveil hook-filter --harness gemini --stage pre",
              },
            ],
          },
        ],
        AfterTool: [
          {
            matcher: "run_shell_command|read_file|grep_search|search_file_content",
            hooks: [
              {
                type: "command",
                name: "leakveil-after-tool",
                command: "leakveil hook-filter --harness gemini --stage post",
              },
            ],
          },
        ],
      },
    },
    notes: [
      "BeforeTool blocks secret file reads and shell commands targeting .env/.dev.vars with exit code 2.",
      "AfterTool emits `{\"decision\":\"deny\",\"reason\":\"...\"}` and exit code 2 for inline redacted replacement.",
    ],
  };
}

function buildCursorConfig(): GuardPlanItem {
  return {
    harness: "cursor",
    targetPath: path.join(".cursor", "hooks.json"),
    lastVerified: GUARD_LAST_VERIFIED,
    config: {
      version: 1,
      lastVerified: GUARD_LAST_VERIFIED,
      _note:
        "Cursor postToolUse hooks are observational only and cannot rewrite tool output before it enters model context. Hard prevention relies on preToolUse with failClosed: true.",
      hooks: {
        preToolUse: [
          {
            command: "leakveil hook-filter --harness cursor --stage pre",
            failClosed: true,
          },
        ],
        postToolUse: [
          {
            command: "leakveil hook-filter --harness cursor --stage post",
          },
        ],
      },
    },
    notes: [
      "preToolUse runs with `failClosed: true` for hard blocking of raw .env/.dev.vars reads.",
      "IMPORTANT: Cursor `postToolUse` emits strictly `additional_context` and remains observational only for standard tools; it alerts on leaked secrets for immediate rotation and cannot rewrite standard tool output already returned to the agent (MCP `updated_mcp_tool_output` is not emitted in v0.1.1).",
    ],
  };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isLeakveilHookObject(entry: unknown): boolean {
  return (
    isPlainObject(entry) &&
    typeof entry["command"] === "string" &&
    entry["command"].includes("leakveil hook-filter")
  );
}

function stripLeakveilHooks(entry: unknown): unknown | null {
  if (isLeakveilHookObject(entry)) {
    return null;
  }
  if (isPlainObject(entry) && Array.isArray(entry["hooks"])) {
    const remaining = entry["hooks"].filter((h) => !isLeakveilHookObject(h));
    if (remaining.length === 0) {
      return null;
    }
    if (remaining.length !== entry["hooks"].length) {
      return { ...entry, hooks: remaining };
    }
  }
  return entry;
}

/**
 * Safely merge generated leakveil guard settings into an existing harness JSON config
 * without overwriting unrelated keys, permissions, or third-party hooks.
 */
export function mergeHarnessConfig(
  existing: Record<string, unknown>,
  incoming: Record<string, unknown>
): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...existing };

  for (const [key, value] of Object.entries(incoming)) {
    if (key === "permissions" && isPlainObject(value)) {
      const prevPerms = isPlainObject(merged["permissions"]) ? { ...merged["permissions"] } : {};
      const prevDeny = Array.isArray(prevPerms["deny"])
        ? prevPerms["deny"].filter((x): x is string => typeof x === "string")
        : [];
      const nextDeny = Array.isArray(value["deny"])
        ? value["deny"].filter((x): x is string => typeof x === "string")
        : [];
      const combinedDeny = [...prevDeny];
      for (const rule of nextDeny) {
        if (!combinedDeny.includes(rule)) {
          combinedDeny.push(rule);
        }
      }
      merged["permissions"] = { ...prevPerms, deny: combinedDeny };
      continue;
    }

    if (key === "hooks" && isPlainObject(value)) {
      const prevHooks = isPlainObject(merged["hooks"]) ? { ...merged["hooks"] } : {};
      for (const [eventName, incomingList] of Object.entries(value)) {
        if (!Array.isArray(incomingList)) continue;
        const existingList = Array.isArray(prevHooks[eventName]) ? prevHooks[eventName] : [];
        const preserved: unknown[] = [];
        for (const item of existingList) {
          const cleaned = stripLeakveilHooks(item);
          if (cleaned !== null) {
            preserved.push(cleaned);
          }
        }
        prevHooks[eventName] = [...preserved, ...incomingList];
      }
      merged["hooks"] = prevHooks;
      continue;
    }

    // Preserve existing unrelated keys; update leakveil metadata without clobbering user comments.
    if (!(key in merged)) {
      merged[key] = value;
    } else if (key === "lastVerified" || key === "_note") {
      merged[key] = value;
    } else if (
      key === "$comment" &&
      typeof merged[key] === "string" &&
      merged[key].startsWith("leakveil guard config")
    ) {
      merged[key] = value;
    }
  }

  return merged;
}

export interface GuardOptions {
  dir?: string;
  write?: boolean;
}

export function runGuard(
  target: SupportedHarness | "all",
  options: GuardOptions = {}
): GuardResult {
  const projectDir = path.resolve(options.dir ?? process.cwd());
  const harnesses: readonly SupportedHarness[] =
    target === "all" ? ALL_HARNESSES : [target];

  const builders: Record<SupportedHarness, () => GuardPlanItem> = {
    claude: buildClaudeConfig,
    codex: buildCodexConfig,
    gemini: buildGeminiConfig,
    cursor: buildCursorConfig,
  };

  const items: GuardPlanItem[] = [];

  for (const h of harnesses) {
    const item = builders[h]();
    const fullPath = path.join(projectDir, item.targetPath);
    let finalConfig = item.config;

    if (options.write) {
      fs.mkdirSync(path.dirname(fullPath), { recursive: true });
      if (fs.existsSync(fullPath)) {
        const raw = fs.readFileSync(fullPath, "utf8").trim();
        if (raw.length > 0) {
          let parsed: unknown;
          try {
            parsed = JSON.parse(raw);
          } catch (err) {
            throw new Error(
              `Refusing to overwrite invalid JSON in ${fullPath}: ${
                err instanceof Error ? err.message : String(err)
              }`
            );
          }
          if (!isPlainObject(parsed)) {
            throw new Error(`Refusing to overwrite non-object JSON in ${fullPath}`);
          }
          finalConfig = mergeHarnessConfig(parsed, item.config);
        }
      }
      fs.writeFileSync(fullPath, JSON.stringify(finalConfig, null, 2) + "\n", "utf8");
    }

    items.push({
      ...item,
      targetPath: fullPath,
      config: finalConfig,
    });
  }

  return {
    lastVerified: GUARD_LAST_VERIFIED,
    written: Boolean(options.write),
    items,
  };
}

export function formatGuardText(result: GuardResult): string {
  const lines: string[] = [];
  lines.push(
    `leakveil guard (lastVerified: ${result.lastVerified}) -- ${
      result.written ? "WRITTEN" : "PREVIEW (pass --write to apply)"
    }`
  );

  for (const item of result.items) {
    lines.push("");
    lines.push(`=== ${item.harness.toUpperCase()} :: ${item.targetPath} ===`);
    for (const note of item.notes) {
      lines.push(`  * ${note}`);
    }
    lines.push(JSON.stringify(item.config, null, 2));
  }

  return lines.join("\n");
}
