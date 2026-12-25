import path from "node:path";
import {
  loadExamplePlaceholders,
  redactKeyValue,
  redactText,
  type ScanOptions,
} from "./detectors.js";
import type { HookFilterDecision, SupportedHarness, TextMatch } from "./types.js";

const SAFE_TEMPLATE_BASENAMES = new Set([
  ".env.example",
  ".env.sample",
  ".env.template",
  ".env.dist",
  ".env.schema",
  ".dev.vars.example",
  ".dev.vars.sample",
  ".dev.vars.template",
]);

const PROTECTED_EXACT_BASENAMES = new Set([
  ".env",
  ".dev.vars",
  "id_rsa",
  "id_ed25519",
  "id_ecdsa",
  "id_dsa",
  ".npmrc",
  ".netrc",
  ".pypirc",
  "credentials.json",
  "secrets.yaml",
  "secrets.yml",
]);

const CONTENT_READER_COMMANDS = new Set([
  "cat",
  "head",
  "tail",
  "less",
  "more",
  "nl",
  "sed",
  "awk",
  "gawk",
  "mawk",
  "grep",
  "egrep",
  "fgrep",
  "rg",
  "ag",
  "ack",
  "cut",
  "sort",
  "uniq",
  "strings",
  "xxd",
  "hexdump",
  "od",
  "base64",
  "tr",
  "bat",
  "batcat",
  "dd",
  "tee",
  "cp",
  "scp",
  "curl",
  "wget",
  "source",
  ".",
  "eval",
  "xargs",
  "python",
  "python3",
  "node",
  "bun",
  "deno",
  "perl",
  "ruby",
  "php",
  "jq",
  "yq",
  "get-content",
  "gc",
  "type",
  "select-string",
  "sls",
  "powershell",
  "pwsh",
  "cmd",
  "cmd.exe",
  "bash",
  "sh",
  "zsh",
]);

const METADATA_ONLY_COMMANDS = new Set([
  "ls",
  "dir",
  "stat",
  "test",
  "[",
  "chmod",
  "chown",
  "rm",
  "mv",
  "touch",
  "mkdir",
  "wc",
]);

const DIRECT_FILE_TOOLS = new Set([
  "read",
  "read_file",
  "view_file",
  "grep",
  "grep_search",
  "search_file_content",
  "glob",
  "find_by_name",
  "edit",
  "multiedit",
  "write",
  "write_file",
  "open_file",
]);

const SHELL_TOOLS = new Set([
  "bash",
  "powershell",
  "shell",
  "shell_command",
  "exec_command",
  "run_shell_command",
  "run_command",
  "execute_command",
  "terminal",
  "exec",
]);

/**
 * Normalize a raw path token (handling quotes, Windows backslashes, leading `<` redirections)
 * and test whether it targets a protected secret file (excluding safe `.env.example` templates).
 */
export function isProtectedSecretFile(rawToken: string): boolean {
  let cleaned = rawToken.trim();
  if (!cleaned) return false;

  // Strip surrounding quotes and common shell wrappers
  cleaned = cleaned.replace(/^<+/, "");
  cleaned = cleaned.replace(/^["'`(]+/, "").replace(/["'`),;]+$/, "");
  if (!cleaned) return false;

  // Normalize Windows backslashes to POSIX slashes
  const normalized = cleaned.replaceAll("\\", "/").replace(/\/+/g, "/");
  const base = path.posix.basename(normalized).toLowerCase();

  if (!base || base === "." || base === "..") return false;
  if (SAFE_TEMPLATE_BASENAMES.has(base)) return false;

  if (PROTECTED_EXACT_BASENAMES.has(base)) return true;
  if (
    base.startsWith(".env.") ||
    base.startsWith(".env*") ||
    base.startsWith(".env?") ||
    base.startsWith(".env{") ||
    base.startsWith(".env[")
  ) {
    return true;
  }
  if (
    base.startsWith(".dev.vars.") ||
    base.startsWith(".dev.vars*") ||
    base.startsWith(".dev.vars{") ||
    base.startsWith(".dev.vars[")
  ) {
    return true;
  }
  if (
    base.endsWith(".pem") ||
    base.endsWith(".key") ||
    base.endsWith(".p12") ||
    base.endsWith(".pfx") ||
    base.endsWith(".sops.yaml") ||
    base.endsWith(".sops.yml")
  ) {
    return true;
  }

  // Also check explicit glob patterns referencing .env or .dev.vars
  if (/(?:^|\/)\.env(?:\*|\?|\.[^/]+)?$/i.test(normalized)) {
    return !SAFE_TEMPLATE_BASENAMES.has(base);
  }
  if (/(?:^|\/)\.dev\.vars(?:\*|\?|\.[^/]+)?$/i.test(normalized)) {
    return !SAFE_TEMPLATE_BASENAMES.has(base);
  }

  return false;
}

function extractBalancedSubshells(command: string): string[] {
  const results: string[] = [];
  let quote: "'" | '"' | null = null;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;
    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      if (ch === "\\" && i + 1 < command.length) {
        i++;
        continue;
      }
      if (ch === '"') {
        quote = null;
        continue;
      }
      // Subshells inside double quotes ARE evaluated by POSIX shells!
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }

    if (ch === "$" && command[i + 1] === "(") {
      let depth = 1;
      let j = i + 2;
      let innerQuote: "'" | '"' | null = null;
      while (j < command.length && depth > 0) {
        const c = command[j]!;
        if (innerQuote === "'") {
          if (c === "'") innerQuote = null;
        } else if (innerQuote === '"') {
          if (c === "\\" && j + 1 < command.length) {
            j += 2;
            continue;
          }
          if (c === '"') innerQuote = null;
        } else {
          if (c === "'" || c === '"') innerQuote = c;
          else if (c === "(") depth++;
          else if (c === ")") depth--;
        }
        j++;
      }
      if (depth === 0) {
        const inner = command.slice(i + 2, j - 1).trim();
        if (inner.length > 0) results.push(inner);
      }
    } else if (ch === "`") {
      let j = i + 1;
      while (j < command.length && command[j] !== "`") {
        if (command[j] === "\\" && j + 1 < command.length) {
          j += 2;
          continue;
        }
        j++;
      }
      if (j < command.length) {
        const inner = command.slice(i + 1, j).trim();
        if (inner.length > 0) results.push(inner);
        i = j;
      }
    }
  }

  return results;
}

function splitShellSegments(command: string, depth = 0): string[] {
  const segments: string[] = [];

  // Extract balanced $(...) and `...` subshell contents recursively (catches nested subshells)
  if (depth < 8) {
    for (const inner of extractBalancedSubshells(command)) {
      segments.push(...splitShellSegments(inner, depth + 1));
    }
  }

  // Split top-level command by &&, ||, ;, |, or newline while respecting quotes
  let current = "";
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;
    if (quote) {
      current += ch;
      if (ch === quote && (quote === "'" || command[i - 1] !== "\\")) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
      continue;
    }
    const two = command.slice(i, i + 2);
    if (two === "&&" || two === "||") {
      if (current.trim()) segments.push(current.trim());
      current = "";
      i++;
      continue;
    }
    if (ch === ";" || ch === "|" || ch === "\n") {
      if (current.trim()) segments.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim()) segments.push(current.trim());

  return segments;
}

function tokenizeSegment(segment: string): string[] {
  const tokens: string[] = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(segment)) !== null) {
    const tok = m[1] ?? m[2] ?? m[3] ?? "";
    if (tok.length > 0) tokens.push(tok);
  }
  return tokens;
}

const SUDO_ARG_FLAGS = new Set(["-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U"]);
const ENV_ARG_FLAGS = new Set(["-u", "--unset", "-C", "--chdir", "-S"]);

/**
 * Inspect a shell command string and return the matched secret target if the command
 * attempts to read, search, or dump secret files or sensitive environment variables.
 */
export function detectBlockedShellTarget(command: string): string | null {
  const segments = splitShellSegments(command);

  for (const segment of segments) {
    // Input redirection `< .env` or `< "my dir/.env"` works with ANY command
    const redirMatches = segment.matchAll(/<\s*(?:"([^"]+)"|'([^']+)'|([^\s;|&]+))/g);
    for (const rm of redirMatches) {
      const target = rm[1] ?? rm[2] ?? rm[3];
      if (target && isProtectedSecretFile(target)) {
        return target;
      }
    }

    const tokens = tokenizeSegment(segment);
    if (tokens.length === 0) continue;

    // Unwrap leading env assignments (FOO=bar) and wrapper commands (sudo, env, command, time, nice, nohup)
    let idx = 0;
    while (idx < tokens.length) {
      const tok = tokens[idx]!;
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
        idx++;
        continue;
      }
      const base = path.posix.basename(tok.replaceAll("\\", "/")).toLowerCase();
      if (base === "sudo") {
        idx++;
        while (idx < tokens.length && tokens[idx]!.startsWith("-")) {
          const flag = tokens[idx]!;
          idx++;
          if (SUDO_ARG_FLAGS.has(flag) && idx < tokens.length) idx++;
        }
        continue;
      }
      if (base === "command" || base === "time" || base === "nice" || base === "nohup") {
        idx++;
        while (idx < tokens.length && tokens[idx]!.startsWith("-")) idx++;
        continue;
      }
      if (base === "env") {
        idx++;
        while (idx < tokens.length) {
          const next = tokens[idx]!;
          if (next === "--") {
            idx++;
            break;
          }
          if (next.startsWith("-")) {
            idx++;
            if (ENV_ARG_FLAGS.has(next) && idx < tokens.length) idx++;
            continue;
          }
          if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(next)) {
            idx++;
            continue;
          }
          break;
        }
        if (idx >= tokens.length) {
          return "env";
        }
        continue;
      }
      break;
    }

    if (idx >= tokens.length) continue;

    const cmd = path.posix.basename(tokens[idx]!.replaceAll("\\", "/")).toLowerCase();

    // Explicitly allow leakveil's own safe inspection commands
    if (cmd === "leakveil") {
      continue;
    }
    if (cmd === "npx" && tokens[idx + 1]?.toLowerCase() === "leakveil") {
      continue;
    }

    // Check `printenv` (dumping process environment)
    if (cmd === "printenv") {
      return "printenv";
    }

    // Check `echo` / `printf` dumping sensitive env vars directly (e.g., echo $OPENAI_API_KEY);
    // otherwise allow (echo/printf do not open files, so `echo .env` is safe).
    if (cmd === "echo" || cmd === "printf") {
      const secretVarMatch =
        /\$\{?[A-Za-z0-9_]*(?:SECRET|TOKEN|API_KEY|PASSWORD|PASSWD|PRIVATE_KEY|CREDENTIAL|ACCESS_KEY)[A-Za-z0-9_]*\}?/i.exec(
          segment
        );
      if (secretVarMatch) {
        return secretVarMatch[0];
      }
      continue;
    }

    if (METADATA_ONLY_COMMANDS.has(cmd)) {
      continue;
    }
    if (cmd === "git") {
      const sub = tokens[idx + 1]?.toLowerCase() ?? "";
      if (
        sub === "status" ||
        sub === "check-ignore" ||
        sub === "rm" ||
        sub === "add" ||
        sub === "ls-files"
      ) {
        continue;
      }
    }

    // Recursively inspect sub-commands passed to shells (bash -c "...", powershell -Command "...", cmd /c "...")
    if (
      cmd === "bash" ||
      cmd === "sh" ||
      cmd === "zsh" ||
      cmd === "powershell" ||
      cmd === "pwsh" ||
      cmd === "cmd" ||
      cmd === "cmd.exe"
    ) {
      for (let t = idx + 1; t < tokens.length - 1; t++) {
        const flag = tokens[t]!.toLowerCase();
        if (flag === "-c" || flag === "/c" || flag === "-command" || flag === "-lc") {
          const nested = detectBlockedShellTarget(tokens[t + 1]!);
          if (nested) return nested;
        }
      }
    }

    const isGitReader =
      cmd === "git" &&
      ["show", "grep", "diff", "log", "cat-file"].includes(tokens[idx + 1]?.toLowerCase() ?? "");
    const isReader = CONTENT_READER_COMMANDS.has(cmd) || isGitReader;

    // Inspect all argument tokens + sub-tokens (e.g. --file=.env, HEAD:id_rsa, open('.env'))
    for (let t = idx + 1; t < tokens.length; t++) {
      const token = tokens[t]!;
      if (isProtectedSecretFile(token)) {
        return token;
      }
      // Handle git revision:path specs such as HEAD:.env or HEAD:id_rsa (excluding Windows drive letters C:\...)
      if (isGitReader) {
        const revPath = /^[^:/\\]{2,}:(.+)$/.exec(token);
        if (revPath?.[1] && isProtectedSecretFile(revPath[1])) {
          return revPath[1];
        }
      }
      const eqPos = token.indexOf("=");
      if (eqPos > 0) {
        const rhs = token.slice(eqPos + 1);
        if (isProtectedSecretFile(rhs)) {
          return rhs;
        }
      }
      // Inspect quoted filenames inside inline python/node/ruby/awk scripts
      if (isReader) {
        const innerMatches = token.matchAll(/["'`]([^"'`\s]+)["'`]/g);
        for (const im of innerMatches) {
          if (im[1] && isProtectedSecretFile(im[1])) {
            return im[1];
          }
        }
        // Also inspect bare filename tokens inside expressions like open(.env) or fs.readFileSync('.dev.vars')
        const pathLikeMatches = token.matchAll(
          /(?:[A-Za-z0-9_./\\-]*\.(?:env(?:\.[A-Za-z0-9_-]+)?|dev\.vars|pem|key))\b/gi
        );
        for (const pm of pathLikeMatches) {
          if (pm[0] && isProtectedSecretFile(pm[0])) {
            return pm[0];
          }
        }
      }
    }
  }

  return null;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function collectStringsFromKeys(
  obj: Record<string, unknown>,
  keys: readonly string[]
): string[] {
  const out: string[] = [];
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === "string" && val.trim().length > 0) {
      out.push(val);
    } else if (Array.isArray(val)) {
      for (const item of val) {
        if (typeof item === "string" && item.trim().length > 0) {
          out.push(item);
        }
      }
    }
  }
  return out;
}

function shellQuoteArg(arg: string): string {
  if (!/[\s"'`$&|;<>()\\]/.test(arg)) {
    return arg;
  }
  if (!arg.includes("'")) {
    return `'${arg}'`;
  }
  if (!arg.includes('"')) {
    return `"${arg}"`;
  }
  return `'${arg.replaceAll("'", "'\\''")}'`;
}

function collectCommandStrings(
  obj: Record<string, unknown>,
  keys: readonly string[]
): string[] {
  const out: string[] = [];
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === "string" && val.trim().length > 0) {
      out.push(val);
    } else if (Array.isArray(val)) {
      const parts = val.filter((item): item is string => typeof item === "string" && item.length > 0);
      if (parts.length > 0) {
        out.push(parts.map(shellQuoteArg).join(" "));
        const head = path.posix.basename(parts[0]!.replaceAll("\\", "/")).toLowerCase();
        if (
          head === "bash" ||
          head === "sh" ||
          head === "zsh" ||
          head === "powershell" ||
          head === "pwsh" ||
          head === "cmd" ||
          head === "cmd.exe"
        ) {
          for (let i = 1; i < parts.length - 1; i++) {
            const flag = parts[i]!.toLowerCase();
            if (flag === "-c" || flag === "/c" || flag === "-command" || flag === "-lc") {
              out.push(parts[i + 1]!);
            }
          }
        }
      }
    }
  }
  return out;
}

function resolveHarness(
  explicit: SupportedHarness | "auto",
  payload: Record<string, unknown>
): SupportedHarness {
  if (explicit !== "auto") return explicit;
  const event = String(payload["hook_event_name"] ?? payload["event"] ?? "");
  if (event === "BeforeTool" || event === "AfterTool") return "gemini";
  if (event === "preToolUse" || event === "postToolUse") return "cursor";
  if (typeof payload["harness"] === "string") {
    const h = payload["harness"].toLowerCase();
    if (h === "claude" || h === "codex" || h === "gemini" || h === "cursor") {
      return h;
    }
  }
  return "claude";
}

function resolveStage(
  explicit: "pre" | "post" | "auto",
  payload: Record<string, unknown>
): "pre" | "post" {
  if (explicit !== "auto") return explicit;
  const event = String(payload["hook_event_name"] ?? payload["event"] ?? "").toLowerCase();
  if (event.includes("post") || event.includes("after")) return "post";
  if (event.includes("pre") || event.includes("before")) return "pre";
  if (
    "tool_response" in payload ||
    "tool_output" in payload ||
    "output" in payload ||
    "response" in payload
  ) {
    return "post";
  }
  return "pre";
}

function extractToolInput(payload: Record<string, unknown>): Record<string, unknown> {
  for (const key of ["tool_input", "toolInput", "input", "arguments", "args"]) {
    const candidate = payload[key];
    if (isPlainObject(candidate)) return candidate;
    if (typeof candidate === "string") {
      try {
        const parsed: unknown = JSON.parse(candidate);
        if (isPlainObject(parsed)) return parsed;
      } catch {
        return { raw: candidate };
      }
    }
  }
  return payload;
}

function extractPostToolValue(payload: Record<string, unknown>): unknown {
  for (const key of [
    "tool_response",
    "tool_output",
    "toolOutput",
    "output",
    "response",
    "result",
    "error",
  ]) {
    const val = payload[key];
    if (val !== undefined && val !== null) {
      return val;
    }
  }
  return "";
}

function defineSafeProperty(
  target: Record<string, unknown>,
  rawKey: string,
  value: unknown
): void {
  let key = rawKey;
  if (Object.prototype.hasOwnProperty.call(target, key)) {
    let suffix = 2;
    while (Object.prototype.hasOwnProperty.call(target, `${rawKey}#${suffix}`)) {
      suffix++;
    }
    key = `${rawKey}#${suffix}`;
  }
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

function redactUnknownValue(
  root: unknown,
  scanOpts: ScanOptions,
  matches: TextMatch[]
): unknown {
  const redactString = (str: string, parentKey?: string): string => {
    const res = parentKey
      ? redactKeyValue(parentKey, str, scanOpts)
      : redactText(str, scanOpts);
    if (res.matches.length > 0) {
      matches.push(...res.matches);
      return res.redacted;
    }
    return str;
  };

  if (typeof root === "string") {
    return redactString(root);
  }
  if (!Array.isArray(root) && !isPlainObject(root)) {
    return root;
  }

  type Frame =
    | {
        kind: "array";
        source: unknown[];
        target: unknown[];
        index: number;
        parentKey?: string;
      }
    | {
        kind: "object";
        source: Record<string, unknown>;
        target: Record<string, unknown>;
        entries: Array<[string, unknown]>;
        index: number;
      };

  const activeAncestors = new WeakSet<object>();
  activeAncestors.add(root);

  const rootTarget: unknown[] | Record<string, unknown> = Array.isArray(root) ? [] : {};
  const stack: Frame[] = Array.isArray(root)
    ? [{ kind: "array", source: root, target: rootTarget as unknown[], index: 0 }]
    : [
        {
          kind: "object",
          source: root,
          target: rootTarget as Record<string, unknown>,
          entries: Object.entries(root),
          index: 0,
        },
      ];

  while (stack.length > 0) {
    const frame = stack[stack.length - 1]!;

    if (frame.kind === "array") {
      if (frame.index >= frame.source.length) {
        activeAncestors.delete(frame.source);
        stack.pop();
        continue;
      }
      const item = frame.source[frame.index++];
      if (typeof item === "string") {
        frame.target.push(redactString(item, frame.parentKey));
      } else if (Array.isArray(item)) {
        if (activeAncestors.has(item)) {
          frame.target.push("[Circular]");
        } else {
          const child: unknown[] = [];
          frame.target.push(child);
          activeAncestors.add(item);
          stack.push({
            kind: "array",
            source: item,
            target: child,
            index: 0,
            parentKey: frame.parentKey,
          });
        }
      } else if (isPlainObject(item)) {
        if (activeAncestors.has(item)) {
          frame.target.push("[Circular]");
        } else {
          const child: Record<string, unknown> = {};
          frame.target.push(child);
          activeAncestors.add(item);
          stack.push({
            kind: "object",
            source: item,
            target: child,
            entries: Object.entries(item),
            index: 0,
          });
        }
      } else {
        frame.target.push(item);
      }
      continue;
    }

    if (frame.index >= frame.entries.length) {
      activeAncestors.delete(frame.source);
      stack.pop();
      continue;
    }
    const [k, v] = frame.entries[frame.index++]!;
    const keyRes = redactText(k, scanOpts);
    if (keyRes.matches.length > 0) {
      matches.push(...keyRes.matches);
    }

    if (typeof v === "string") {
      defineSafeProperty(frame.target, keyRes.redacted, redactString(v, k));
    } else if (Array.isArray(v)) {
      if (activeAncestors.has(v)) {
        defineSafeProperty(frame.target, keyRes.redacted, "[Circular]");
      } else {
        const child: unknown[] = [];
        defineSafeProperty(frame.target, keyRes.redacted, child);
        activeAncestors.add(v);
        stack.push({
          kind: "array",
          source: v,
          target: child,
          index: 0,
          parentKey: k,
        });
      }
    } else if (isPlainObject(v)) {
      if (activeAncestors.has(v)) {
        defineSafeProperty(frame.target, keyRes.redacted, "[Circular]");
      } else {
        const child: Record<string, unknown> = {};
        defineSafeProperty(frame.target, keyRes.redacted, child);
        activeAncestors.add(v);
        stack.push({
          kind: "object",
          source: v,
          target: child,
          entries: Object.entries(v),
          index: 0,
        });
      }
    } else {
      defineSafeProperty(frame.target, keyRes.redacted, v);
    }
  }

  return rootTarget;
}

export interface HookFilterOptions {
  harness?: SupportedHarness | "auto";
  stage?: "pre" | "post" | "auto";
  cwd?: string;
  exampleFiles?: readonly string[];
}

/**
 * Evaluate a hook JSON payload (pre-tool blocking or post-tool redaction)
 * across Claude Code, Codex CLI, Gemini CLI, and Cursor.
 */
export function evaluateHookPayload(
  payload: Record<string, unknown>,
  options: HookFilterOptions = {}
): HookFilterDecision {
  const harness = resolveHarness(options.harness ?? "auto", payload);
  const stage = resolveStage(options.stage ?? "auto", payload);

  if (stage === "pre") {
    const toolName = String(
      payload["tool_name"] ?? payload["toolName"] ?? payload["tool"] ?? ""
    ).toLowerCase();
    const input = extractToolInput(payload);

    let blockedTarget: string | null = null;

    // 1. Check direct path fields (Read, Grep, Glob, read_file, etc.)
    const pathCandidates = collectStringsFromKeys(input, [
      "file_path",
      "filePath",
      "path",
      "paths",
      "target_file",
      "targetFile",
      "AbsolutePath",
      "SearchPath",
      "file",
      "glob",
      "pattern",
    ]);

    if (DIRECT_FILE_TOOLS.has(toolName) || pathCandidates.length > 0) {
      for (const candidate of pathCandidates) {
        if (isProtectedSecretFile(candidate)) {
          blockedTarget = candidate;
          break;
        }
      }
    }

    // 2. Check shell commands (Bash, shell, run_shell_command, etc.)
    if (!blockedTarget) {
      const cmdCandidates = collectCommandStrings(input, [
        "command",
        "cmd",
        "CommandLine",
        "script",
      ]);
      if (SHELL_TOOLS.has(toolName) || cmdCandidates.length > 0) {
        for (const cmd of cmdCandidates) {
          const hit = detectBlockedShellTarget(cmd);
          if (hit) {
            blockedTarget = hit;
            break;
          }
        }
      }
    }

    if (!blockedTarget) {
      return {
        harness,
        stage: "pre",
        action: "allow",
        exitCode: 0,
        ...(harness === "cursor" ? { stdoutJson: { permission: "allow" } } : {}),
        findings: [],
      };
    }

    const reason =
      `Blocked by leakveil: accessing secret target (${blockedTarget}) directly would expose raw credentials in agent transcripts. ` +
      `Run \`leakveil keys\` instead to inspect variable names, presence, and shapes safely without printing secret values.`;

    const stdoutJson: Record<string, unknown> =
      harness === "cursor"
        ? {
            permission: "deny",
            user_message: reason,
            agent_message: reason,
          }
        : {
            decision: "deny",
            reason,
          };

    return {
      harness,
      stage: "pre",
      action: "block",
      exitCode: 2,
      reason,
      stdoutJson,
      stderrMessage: reason,
      findings: [],
    };
  }

  // Post-tool stage: scan and redact tool output while preserving native shape
  // (object, array, or string) so escaped \n never hides secrets and Claude Code
  // receives a schema-matching `hookSpecificOutput.updatedToolOutput`.
  const rawPostVal = extractPostToolValue(payload);
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const exampleValues = loadExamplePlaceholders([cwd], options.exampleFiles ?? []);
  const scanOpts: ScanOptions = { exampleValues };

  const matches: TextMatch[] = [];
  const redactedVal = redactUnknownValue(rawPostVal, scanOpts, matches);
  if (matches.length === 0) {
    return {
      harness,
      stage: "post",
      action: "allow",
      exitCode: 0,
      findings: [],
    };
  }

  const maskedFindings = matches.map((m) => ({
    ruleId: m.ruleId,
    severity: m.severity,
    masked: m.masked,
    fingerprint: m.fingerprint,
    rotationUrl: m.rotationUrl,
  }));

  if (harness === "claude") {
    const eventName = String(payload["hook_event_name"] ?? payload["event"] ?? "");
    if (eventName === "PostToolUseFailure") {
      const warning =
        `leakveil observed ${matches.length} leaked secret(s) in Claude Code PostToolUseFailure output ` +
        `(${maskedFindings.map((f) => `${f.ruleId}:${f.fingerprint}`).join(", ")}). ` +
        `PostToolUseFailure cannot replace raw error output; rotate exposed credentials immediately.`;
      return {
        harness,
        stage: "post",
        action: "observe",
        exitCode: 0,
        reason: warning,
        stdoutJson: {
          hookSpecificOutput: {
            hookEventName: "PostToolUseFailure",
            additionalContext: warning,
          },
        },
        stderrMessage: warning,
        findings: maskedFindings,
      };
    }
    return {
      harness,
      stage: "post",
      action: "redact",
      exitCode: 0,
      stdoutJson: {
        hookSpecificOutput: {
          hookEventName: "PostToolUse",
          updatedToolOutput: redactedVal,
        },
      },
      findings: maskedFindings,
    };
  }

  const redacted = typeof redactedVal === "string" ? redactedVal : JSON.stringify(redactedVal);

  if (harness === "codex") {
    const reason =
      `leakveil detected and redacted ${matches.length} secret(s) in tool output. ` +
      `Rotate exposed credentials immediately. Redacted output:\n${redacted}`;
    // Codex PostToolUse schema enforces additionalProperties: false (`#[serde(deny_unknown_fields)]`).
    // Any extra field marks the hook Failed and exposes raw tool output to the model.
    return {
      harness,
      stage: "post",
      action: "redact",
      exitCode: 0,
      reason,
      stdoutJson: {
        decision: "block",
        reason,
      },
      findings: maskedFindings,
    };
  }

  if (harness === "gemini") {
    const reason =
      `leakveil redacted ${matches.length} secret(s) from tool output:\n${redacted}`;
    return {
      harness,
      stage: "post",
      action: "redact",
      exitCode: 2,
      reason,
      stdoutJson: {
        decision: "deny",
        reason,
        redactedOutput: redacted,
        findings: maskedFindings,
      },
      stderrMessage: `leakveil redacted ${matches.length} secret(s) in AfterTool output (${maskedFindings
        .map((f) => `${f.ruleId}:${f.fingerprint}`)
        .join(", ")}).`,
      findings: maskedFindings,
    };
  }

  // Cursor postToolUse is observational only for standard tools
  const warning =
    `leakveil observed ${matches.length} leaked secret(s) in Cursor postToolUse output ` +
    `(${maskedFindings.map((f) => `${f.ruleId}:${f.fingerprint}`).join(", ")}). ` +
    `Cursor postToolUse cannot rewrite standard tool output; rotate exposed credentials immediately.`;

  return {
    harness: "cursor",
    stage: "post",
    action: "observe",
    exitCode: 0,
    reason: warning,
    stdoutJson: {
      additional_context: warning,
    },
    stderrMessage: warning,
    findings: maskedFindings,
  };
}
