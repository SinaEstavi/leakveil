import fs from "node:fs";
import path from "node:path";
import { scanText, shannonEntropy } from "./detectors.js";
import type { EnvFileReport, EnvKeyInfo, KeysReport, ValueShape } from "./types.js";

const PACKAGE_VERSION = "0.1.0";

const DEFAULT_ENV_CANDIDATES = [
  ".env",
  ".env.local",
  ".env.development",
  ".env.production",
  ".env.test",
  ".dev.vars",
];

const EXAMPLE_CANDIDATES = [
  ".env.example",
  ".env.sample",
  ".env.template",
  ".dev.vars.example",
];

/**
 * Parse a .env-style file into key -> value entries.
 * Values remain strictly internal and are NEVER exposed by leakveil keys.
 */
export function parseEnvContent(content: string): Map<string, string> {
  const result = new Map<string, string>();
  const text = content.charCodeAt(0) === 0xfeff ? content.slice(1) : content;
  const len = text.length;
  let i = 0;

  while (i < len) {
    // Skip leading whitespace and blank lines
    while (i < len && (text[i] === " " || text[i] === "\t" || text[i] === "\r" || text[i] === "\n")) {
      i++;
    }
    if (i >= len) break;

    // Skip comment lines
    if (text[i] === "#") {
      while (i < len && text[i] !== "\n") i++;
      continue;
    }

    // Optional leading `export `
    if (text.startsWith("export", i) && (text[i + 6] === " " || text[i + 6] === "\t")) {
      i += 6;
      while (i < len && (text[i] === " " || text[i] === "\t")) i++;
    }

    // Read key until `=` or newline
    const keyStart = i;
    while (i < len && text[i] !== "=" && text[i] !== "\n" && text[i] !== "\r") {
      i++;
    }
    if (i >= len || text[i] !== "=") {
      // Line without `=`: skip to next line
      while (i < len && text[i] !== "\n") i++;
      continue;
    }

    const key = text.slice(keyStart, i).trim();
    i++; // consume `=`

    // Skip horizontal spaces before value
    while (i < len && (text[i] === " " || text[i] === "\t")) i++;

    let value = "";
    if (i < len && (text[i] === '"' || text[i] === "'")) {
      const quote = text[i]!;
      i++; // consume opening quote
      const chars: string[] = [];
      while (i < len && text[i] !== quote) {
        if (quote === '"' && text[i] === "\\" && i + 1 < len) {
          const next = text[i + 1]!;
          if (next === "n") chars.push("\n");
          else if (next === "r") chars.push("\r");
          else if (next === "t") chars.push("\t");
          else chars.push(next);
          i += 2;
        } else {
          chars.push(text[i]!);
          i++;
        }
      }
      if (i < len && text[i] === quote) i++; // consume closing quote
      value = chars.join("");
      // Skip remainder of line (trailing spaces/comment)
      while (i < len && text[i] !== "\n") i++;
    } else {
      const valStart = i;
      while (i < len && text[i] !== "\n" && text[i] !== "\r") {
        i++;
      }
      let rawVal = text.slice(valStart, i);
      // Strip inline comments preceded by whitespace
      const commentMatch = /\s+#/.exec(rawVal);
      if (commentMatch && commentMatch.index >= 0) {
        rawVal = rawVal.slice(0, commentMatch.index);
      }
      value = rawVal.trim();
    }

    if (key.length > 0 && /^[A-Za-z_][A-Za-z0-9_.-]*$/.test(key)) {
      result.set(key, value);
    }
  }

  return result;
}

const KNOWN_KEY_PREFIX_RE =
  /^(?:sk-proj-|sk-ant-|sk-svcacct-|sk-admin-|sk_live_|rk_live_|sk_test_|pk_live_|pk_test_|AIza|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|AKIA|ASIA|xox[baprs]-|v1\.0-)/;

function countClasses(value: string): number {
  let c = 0;
  if (/[a-z]/.test(value)) c++;
  if (/[A-Z]/.test(value)) c++;
  if (/[0-9]/.test(value)) c++;
  if (/[^A-Za-z0-9]/.test(value)) c++;
  return c;
}

function countAlphaNumClasses(value: string): number {
  let c = 0;
  if (/[a-z]/.test(value)) c++;
  if (/[A-Z]/.test(value)) c++;
  if (/[0-9]/.test(value)) c++;
  return c;
}

function isPlainIdentifierCase(value: string): boolean {
  return (
    /^[a-z]+(?:[A-Z][a-z]+)+$/.test(value) ||
    /^[A-Z][a-z]+(?:[A-Z][a-z]+)+$/.test(value)
  );
}

function charClass(ch: string): "l" | "u" | "d" | "s" {
  if (ch >= "a" && ch <= "z") return "l";
  if (ch >= "A" && ch <= "Z") return "u";
  if (ch >= "0" && ch <= "9") return "d";
  return "s";
}

function transitionCount(value: string): number {
  let transitions = 0;
  for (let i = 1; i < value.length; i++) {
    if (charClass(value[i]!) !== charClass(value[i - 1]!)) {
      transitions++;
    }
  }
  return transitions;
}

/**
 * Detect whether a parsed .env variable name actually resembles a pasted secret or
 * base64 token (e.g. `Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA==` parsed as name + `=`),
 * so `leakveil keys` NEVER prints raw secret material as a variable name.
 */
export function isSuspiciousVariableName(name: string, rawValue: string): boolean {
  if (scanText(name).length > 0) return true;
  if (KNOWN_KEY_PREFIX_RE.test(name)) return true;
  if (/^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/.test(name)) return true;

  const isBareEqualsValue = /^=+$/.test(rawValue);
  const isEmptyValue = rawValue.length === 0;
  const hasMixedCase = /[a-z]/.test(name) && /[A-Z]/.test(name);
  const hasDigits = /[0-9]/.test(name);
  const alphaNumClasses = countAlphaNumClasses(name);
  const entropy = shannonEntropy(name);
  const hasSeparator = /[_.-]/.test(name);
  const transRatio = name.length > 0 ? transitionCount(name) / name.length : 0;
  const dToLower = (name.match(/[0-9][a-z]/g) ?? []).length;
  const ulPairs = (name.match(/[A-Z][0-9]|[0-9][A-Z]/g) ?? []).length;
  const upperRuns = (name.match(/[A-Z]{2,}/g) ?? []).length;
  const plainCamel = isPlainIdentifierCase(name);
  const isHexToken =
    (/^[0-9a-f]{16,}$/.test(name) || /^[0-9A-F]{16,}$/.test(name)) &&
    alphaNumClasses === 2 &&
    entropy >= 2.8;

  // Bare `=` / `==` value (e.g. pasted base64 string ending in `==` or `===`)
  if (isBareEqualsValue) {
    if (name.length >= 4 && (hasMixedCase || hasDigits)) return true;
    if (name.length >= 10 && !hasSeparator && entropy >= 2.8) return true;
  }

  // Empty value (e.g. pasted base64 string ending in single `=` or hex/token + `=`)
  if (isEmptyValue) {
    if (isHexToken) return true;
    if (
      name.length >= 10 &&
      hasMixedCase &&
      !plainCamel &&
      !name.includes(".") &&
      transRatio >= 0.52 &&
      entropy >= 2.9
    ) {
      return true;
    }
    if (
      name.length >= 11 &&
      name.length % 4 === 3 &&
      hasMixedCase &&
      !plainCamel &&
      !name.includes(".") &&
      entropy >= 3.0 &&
      ((dToLower >= 1 && (/[A-Z]{2,}/.test(name) || ulPairs >= 1)) ||
        ulPairs >= 3 ||
        (upperRuns >= 2 && transRatio >= 0.42) ||
        (/[a-z][A-Z]{2,}[a-z]/.test(name) && transRatio >= 0.44))
    ) {
      return true;
    }
    if (
      name.length >= 16 &&
      !hasSeparator &&
      hasMixedCase &&
      !plainCamel &&
      entropy >= 3.6 &&
      ((transRatio >= 0.42 && (dToLower >= 1 || ulPairs >= 3 || entropy >= 4.1)) ||
        (dToLower >= 1 && ulPairs >= 2) ||
        ulPairs >= 4)
    ) {
      return true;
    }
    if (
      name.length >= 20 &&
      !hasSeparator &&
      alphaNumClasses >= 2 &&
      !hasMixedCase &&
      entropy >= 3.4
    ) {
      return true;
    }
    if (name.length >= 24 && alphaNumClasses >= 3 && transRatio >= 0.52 && entropy >= 3.8) {
      return true;
    }
  }

  // Non-empty non-`=` value: only flag unmistakable high-entropy raw tokens (avoid camelCase FPs)
  if (
    name.length >= 24 &&
    !hasSeparator &&
    alphaNumClasses >= 3 &&
    !plainCamel &&
    entropy >= 4.0 &&
    (transRatio >= 0.52 || dToLower >= 2)
  ) {
    return true;
  }

  return false;
}

/**
 * Classify value shape without revealing any character of the underlying value.
 */
export function classifyValueShape(value: string): ValueShape {
  if (value.length === 0) return "empty";

  const trimmed = value.trim();
  if (trimmed.length === 0) return "string";

  if (/-----BEGIN [A-Z0-9 ]*KEY-----/.test(trimmed)) {
    return "pem";
  }

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    return "url";
  }

  if (/^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$/.test(trimmed)) {
    return "jwt";
  }

  if (/^(?:true|false|yes|no|on|off)$/i.test(trimmed)) {
    return "boolean";
  }

  if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) {
    return "numeric";
  }

  if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
    try {
      JSON.parse(trimmed);
      return "json";
    } catch {
      // Not valid JSON; continue classification
    }
  }

  if (KNOWN_KEY_PREFIX_RE.test(trimmed)) {
    return "key-like";
  }

  if (
    trimmed.length >= 16 &&
    !/\s/.test(trimmed) &&
    countClasses(trimmed) >= 2 &&
    shannonEntropy(trimmed) >= 3.0
  ) {
    return "key-like";
  }

  return "string";
}

/**
 * Coarse byte-length bucket so exact secret length is never disclosed.
 */
export function byteLengthBucket(value: string): string {
  const bytes = Buffer.byteLength(value, "utf8");
  if (bytes === 0) return "0B";
  if (bytes <= 8) return "1-8B";
  if (bytes <= 16) return "9-16B";
  if (bytes <= 32) return "17-32B";
  if (bytes <= 64) return "33-64B";
  if (bytes <= 128) return "65-128B";
  return "129B+";
}

export interface InspectKeysOptions {
  cwd?: string;
  exampleFile?: string;
}

function findAutoExampleFile(searchDirs: readonly string[]): string | null {
  for (const dir of searchDirs) {
    for (const candidate of EXAMPLE_CANDIDATES) {
      const full = path.join(dir, candidate);
      try {
        if (fs.statSync(full).isFile()) {
          return full;
        }
      } catch {
        // continue
      }
    }
  }
  return null;
}

/**
 * Safely inspect one or more .env files without ever exposing any value, prefix, or suffix.
 */
export function inspectEnvFiles(
  envFiles: readonly string[],
  options: InspectKeysOptions = {}
): KeysReport {
  const cwd = path.resolve(options.cwd ?? process.cwd());

  const targetFiles: string[] = [];
  if (envFiles.length > 0) {
    for (const f of envFiles) {
      const resolved = path.resolve(cwd, f);
      if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
        throw new Error(`Env file not found: ${f}`);
      }
      targetFiles.push(resolved);
    }
  } else {
    for (const candidate of DEFAULT_ENV_CANDIDATES) {
      const resolved = path.join(cwd, candidate);
      try {
        if (fs.statSync(resolved).isFile()) {
          targetFiles.push(resolved);
        }
      } catch {
        // skip missing defaults
      }
    }
  }

  let examplePath: string | null = null;
  if (options.exampleFile) {
    const resolved = path.resolve(cwd, options.exampleFile);
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
      throw new Error(`Example env file not found: ${options.exampleFile}`);
    }
    examplePath = resolved;
  } else {
    const searchDirs: string[] = [];
    if (targetFiles[0]) {
      searchDirs.push(path.dirname(targetFiles[0]));
    }
    if (!searchDirs.includes(cwd)) {
      searchDirs.push(cwd);
    }
    examplePath = findAutoExampleFile(searchDirs);
  }

  const exampleEntries = examplePath
    ? parseEnvContent(fs.readFileSync(examplePath, "utf8"))
    : new Map<string, string>();

  const files: EnvFileReport[] = [];
  const allEnvKeys = new Set<string>();
  const allSetKeys = new Set<string>();
  const warnings: string[] = [];
  let suspiciousCounter = 0;

  for (const filePath of targetFiles) {
    const entries = parseEnvContent(fs.readFileSync(filePath, "utf8"));
    const keys: EnvKeyInfo[] = [];
    let setKeys = 0;
    let emptyKeys = 0;

    for (const [rawName, rawValue] of entries.entries()) {
      const suspicious = isSuspiciousVariableName(rawName, rawValue);
      const displayName = suspicious ? `<suspicious-name #${++suspiciousCounter}>` : rawName;

      if (suspicious) {
        warnings.push(
          `File ${filePath}: redacted suspicious variable name as ${displayName} (resembles a pasted secret or base64 token; inspect for malformed lines missing a KEY= prefix).`
        );
      }

      if (!suspicious) {
        allEnvKeys.add(displayName);
      }
      const isSet = rawValue.length > 0;
      if (isSet) {
        setKeys++;
        if (!suspicious) {
          allSetKeys.add(displayName);
        }
      } else {
        emptyKeys++;
      }

      const exampleVal = suspicious ? undefined : exampleEntries.get(rawName);
      const matchesExample =
        exampleVal !== undefined && exampleVal.length > 0 && rawValue === exampleVal;

      keys.push({
        name: displayName,
        status: isSet ? "set" : "empty",
        shape: classifyValueShape(rawValue),
        lengthBucket: byteLengthBucket(rawValue),
        matchesExample,
        ...(suspicious ? { suspiciousName: true } : {}),
      });
    }

    keys.sort((a, b) => a.name.localeCompare(b.name));

    files.push({
      file: filePath,
      totalKeys: keys.length,
      setKeys,
      emptyKeys,
      keys,
    });
  }

  const missingFromEnv: string[] = [];
  for (const exampleKey of exampleEntries.keys()) {
    if (!allSetKeys.has(exampleKey)) {
      missingFromEnv.push(exampleKey);
    }
  }
  missingFromEnv.sort();

  const extraInEnv: string[] = [];
  if (exampleEntries.size > 0) {
    for (const envKey of allEnvKeys) {
      if (!exampleEntries.has(envKey)) {
        extraInEnv.push(envKey);
      }
    }
    extraInEnv.sort();
  }

  return {
    version: PACKAGE_VERSION,
    exampleFile: examplePath,
    files,
    comparison: {
      missingFromEnv,
      extraInEnv,
    },
    warnings,
  };
}

export function formatKeysText(report: KeysReport): string {
  const lines: string[] = [];
  lines.push("leakveil keys -- Safe .env Inspector (values never displayed)");
  if (report.exampleFile) {
    lines.push(`Example template: ${report.exampleFile}`);
  }

  if (report.files.length === 0) {
    lines.push("No .env files found in target directory.");
    if (!report.exampleFile) {
      return lines.join("\n");
    }
  }

  for (const fileReport of report.files) {
    lines.push("");
    lines.push(
      `File: ${fileReport.file} (${fileReport.totalKeys} keys: ${fileReport.setKeys} set, ${fileReport.emptyKeys} empty)`
    );
    if (fileReport.keys.length === 0) {
      lines.push("  (no variables defined)");
      continue;
    }

    const nameWidth = Math.max(8, ...fileReport.keys.map((k) => k.name.length));
    lines.push(
      `  ${"VARIABLE".padEnd(nameWidth)}  ${"STATUS".padEnd(6)}  ${"SHAPE".padEnd(9)}  ${"SIZE".padEnd(7)}  NOTE`
    );
    lines.push(
      `  ${"-".repeat(nameWidth)}  ------  ---------  -------  ----`
    );
    for (const item of fileReport.keys) {
      const note = item.suspiciousName
        ? "suspicious variable name redacted (possible pasted secret)"
        : item.matchesExample
          ? "matches .env.example placeholder"
          : "";
      lines.push(
        `  ${item.name.padEnd(nameWidth)}  ${item.status.padEnd(6)}  ${item.shape.padEnd(9)}  ${item.lengthBucket.padEnd(7)}  ${note}`.trimEnd()
      );
    }
  }

  if (report.exampleFile) {
    lines.push("");
    lines.push("Comparison against example template:");
    lines.push(
      `  Missing or empty (${report.comparison.missingFromEnv.length}): ${
        report.comparison.missingFromEnv.length > 0
          ? report.comparison.missingFromEnv.join(", ")
          : "none"
      }`
    );
    lines.push(
      `  Extra in env (${report.comparison.extraInEnv.length}): ${
        report.comparison.extraInEnv.length > 0
          ? report.comparison.extraInEnv.join(", ")
          : "none"
      }`
    );
  }

  if (report.warnings.length > 0) {
    lines.push("");
    lines.push("Warnings:");
    for (const warning of report.warnings) {
      lines.push(`  - ${warning}`);
    }
  }

  return lines.join("\n");
}
