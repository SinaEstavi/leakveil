import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import type { DatabaseSync as DatabaseSyncType } from "node:sqlite";
import { pathToFileURL } from "node:url";
import {
  loadExamplePlaceholders,
  RULE_CATALOG,
  scanKeyValue,
  scanText,
  type ScanOptions,
} from "./detectors.js";
import type {
  AuditReport,
  Finding,
  HarnessId,
  RotationItem,
  Severity,
  SupportedHarness,
} from "./types.js";

const PACKAGE_VERSION = "0.1.1";
const OVERSIZED_SKIP_PREFIX = "Skipped file exceeding 50 MB limit";
const MAX_SCAN_FILE_BYTES = 50 * 1024 * 1024; // 50 MB safety cap
const MAX_BLOB_BYTES = 4 * 1024 * 1024; // 4 MB safety cap per SQLite BLOB
const MAX_JSON_DEPTH = 64;
const SQLITE_MAGIC = Buffer.from("SQLite format 3\0", "ascii");

const SKIP_DIR_NAMES = new Set([
  "node_modules",
  ".git",
  "Cache",
  "cache",
  "GPUCache",
  "Code Cache",
  "CachedData",
  "blob_storage",
  "Service Worker",
  "extensions",
  "DawnCache",
  "DawnWebGPUCache",
]);

const SQLITE_EXTS = new Set([".sqlite", ".sqlite3", ".db", ".vscdb"]);
const TRANSCRIPT_TEXT_EXTS = new Set([".jsonl", ".ndjson", ".json"]);

let cachedSqliteModule: typeof import("node:sqlite") | null = null;

function loadSqliteModule(): typeof import("node:sqlite") {
  if (!cachedSqliteModule) {
    const require = createRequire(import.meta.url);
    cachedSqliteModule = require("node:sqlite") as typeof import("node:sqlite");
  }
  return cachedSqliteModule;
}

export interface AuditOptions {
  paths?: readonly string[];
  harness?: SupportedHarness | "all";
  homeDir?: string;
  cwd?: string;
  exampleFiles?: readonly string[];
  disableExampleFilter?: boolean;
}

interface ScanTarget {
  filePath: string;
  harness: HarnessId;
  kind: "sqlite" | "jsonl" | "json" | "text";
}

function inferHarnessFromPath(filePath: string): HarnessId {
  const normalized = filePath.replaceAll("\\", "/").toLowerCase();
  if (normalized.includes("/.claude/") || normalized.endsWith("/.claude")) return "claude";
  if (normalized.includes("/.codex/") || normalized.endsWith("/.codex")) return "codex";
  if (normalized.includes("/.gemini/") || normalized.endsWith("/.gemini")) return "gemini";
  if (normalized.includes("/.cursor/") || normalized.endsWith("/.cursor")) return "cursor";
  return "custom";
}

export function isSqliteFileHeader(filePath: string): boolean {
  let fd: number | undefined;
  try {
    fd = fs.openSync(filePath, "r");
    const header = Buffer.alloc(16);
    const bytesRead = fs.readSync(fd, header, 0, 16, 0);
    return bytesRead === 16 && header.equals(SQLITE_MAGIC);
  } catch {
    return false;
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

function classifyFileKind(filePath: string, allowPlainText: boolean): ScanTarget["kind"] | null {
  const lower = filePath.toLowerCase();
  // Never open WAL/SHM sidecar files directly
  if (lower.endsWith("-wal") || lower.endsWith("-shm") || lower.endsWith("-journal")) {
    return null;
  }
  const ext = path.extname(lower);
  if (SQLITE_EXTS.has(ext)) {
    return isSqliteFileHeader(filePath) ? "sqlite" : null;
  }
  if (ext === ".jsonl" || ext === ".ndjson") return "jsonl";
  if (ext === ".json") return "json";
  if (allowPlainText) {
    if (isSqliteFileHeader(filePath)) return "sqlite";
    return "text";
  }
  return null;
}

function collectFilesFromDir(
  rootDir: string,
  harnessOverride: HarnessId | null,
  allowedKinds: "harness" | "custom",
  targets: ScanTarget[],
  warnings: string[]
): void {
  const stack: string[] = [rootDir];
  const visitedDirs = new Set<string>();

  while (stack.length > 0) {
    const current = stack.pop()!;
    let lstat: fs.Stats;
    try {
      lstat = fs.lstatSync(current);
    } catch {
      continue;
    }

    if (lstat.isSymbolicLink() || !lstat.isDirectory()) continue;

    const dirKey = `${lstat.dev}:${lstat.ino}`;
    if (visitedDirs.has(dirKey)) continue;
    visitedDirs.add(dirKey);

    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      warnings.push(`Skipped unreadable directory: ${current}`);
      continue;
    }

    for (const entry of entries) {
      const fullPath = path.join(current, entry.name);
      if (entry.isSymbolicLink()) continue;

      if (entry.isDirectory()) {
        if (SKIP_DIR_NAMES.has(entry.name)) continue;
        stack.push(fullPath);
        continue;
      }

      if (!entry.isFile()) continue;

      const ext = path.extname(entry.name).toLowerCase();
      const shouldInspect =
        TRANSCRIPT_TEXT_EXTS.has(ext) ||
        SQLITE_EXTS.has(ext) ||
        (allowedKinds === "custom" && (ext === ".log" || ext === ".txt"));

      if (!shouldInspect) continue;

      let fileStat: fs.Stats;
      try {
        fileStat = fs.statSync(fullPath);
      } catch {
        continue;
      }
      if (fileStat.size === 0) continue;

      const kind = classifyFileKind(fullPath, allowedKinds === "custom");
      if (!kind) continue;

      // Filter per harness conventions if in default harness scan
      const harness = harnessOverride ?? inferHarnessFromPath(fullPath);
      if (allowedKinds === "harness" && harness === "claude" && kind !== "jsonl") {
        continue;
      }
      if (allowedKinds === "harness" && harness === "codex" && kind !== "jsonl" && kind !== "sqlite") {
        continue;
      }
      if (allowedKinds === "harness" && harness === "gemini" && kind !== "json" && kind !== "jsonl") {
        continue;
      }

      if (fileStat.size > MAX_SCAN_FILE_BYTES) {
        warnings.push(
          `${OVERSIZED_SKIP_PREFIX} (${Math.round(fileStat.size / (1024 * 1024))} MB): ${fullPath}`
        );
        continue;
      }

      targets.push({ filePath: fullPath, harness, kind });
    }
  }
}

function discoverTargets(options: AuditOptions, warnings: string[]): ScanTarget[] {
  const targets: ScanTarget[] = [];
  const cwd = path.resolve(options.cwd ?? process.cwd());

  if (options.paths && options.paths.length > 0) {
    for (const inputPath of options.paths) {
      const resolved = path.resolve(cwd, inputPath);
      let stat: fs.Stats;
      try {
        stat = fs.lstatSync(resolved);
      } catch {
        throw new Error(`Path not found: ${inputPath}`);
      }
      if (stat.isSymbolicLink()) {
        warnings.push(`Skipped symbolic link: ${resolved}`);
        continue;
      }
      if (stat.isFile()) {
        if (stat.size > MAX_SCAN_FILE_BYTES) {
          warnings.push(
            `${OVERSIZED_SKIP_PREFIX} (${Math.round(stat.size / (1024 * 1024))} MB): ${resolved}`
          );
          continue;
        }
        const kind = classifyFileKind(resolved, true);
        if (kind) {
          targets.push({
            filePath: resolved,
            harness: inferHarnessFromPath(resolved),
            kind,
          });
        }
      } else if (stat.isDirectory()) {
        collectFilesFromDir(resolved, null, "custom", targets, warnings);
      }
    }
    return targets;
  }

  const homeDir = path.resolve(options.homeDir ?? os.homedir());
  const selected = options.harness ?? "all";
  const harnesses: SupportedHarness[] =
    selected === "all" ? ["claude", "codex", "gemini", "cursor"] : [selected];

  const rootsByHarness: Record<SupportedHarness, string[]> = {
    claude: [path.join(homeDir, ".claude", "projects")],
    codex: [path.join(homeDir, ".codex")],
    gemini: [path.join(homeDir, ".gemini")],
    cursor: [path.join(homeDir, ".cursor")],
  };

  for (const harness of harnesses) {
    for (const root of rootsByHarness[harness]) {
      if (fs.existsSync(root)) {
        collectFilesFromDir(root, harness, "harness", targets, warnings);
      }
    }
  }

  return targets;
}

function walkJsonStrings(
  value: unknown,
  jsonPath: string,
  depth: number,
  scanOpts: ScanOptions,
  visitor: (str: string, pathLabel: string, parentKey?: string) => void,
  parentKey?: string
): void {
  if (depth > MAX_JSON_DEPTH || value === null || value === undefined) return;
  if (typeof value === "string") {
    if (value.length >= 8) {
      visitor(value, jsonPath, parentKey);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let idx = 0; idx < value.length; idx++) {
      walkJsonStrings(value[idx], `${jsonPath}[${idx}]`, depth + 1, scanOpts, visitor);
    }
    return;
  }
  if (typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const keyHasSecret = k.length >= 8 && scanText(k, scanOpts).length > 0;
      const safeKey = keyHasSecret ? "<redacted-key>" : k;
      if (keyHasSecret) {
        visitor(k, `${jsonPath}.<key>`);
      }
      walkJsonStrings(v, `${jsonPath}.${safeKey}`, depth + 1, scanOpts, visitor, k);
    }
  }
}

function computeLineNumber(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function addFindingsFromText(
  text: string,
  file: string,
  harness: HarnessId,
  location: string,
  scanOpts: ScanOptions,
  out: Finding[],
  seenKeys: Set<string>,
  computeLines = false,
  parentKey?: string
): void {
  const matches = parentKey ? scanKeyValue(parentKey, text, scanOpts) : scanText(text, scanOpts);
  for (const match of matches) {
    const loc = computeLines ? `line:${computeLineNumber(text, match.start)}` : location;
    const dedupeToken = match.fingerprint.startsWith("sha256:")
      ? match.fingerprint
      : `${match.start}:${match.end}`;
    const dedupeKey = `${file}|${loc}|${match.ruleId}|${dedupeToken}`;
    if (seenKeys.has(dedupeKey)) continue;
    seenKeys.add(dedupeKey);

    out.push({
      ruleId: match.ruleId,
      ruleName: match.ruleName,
      provider: match.provider,
      severity: match.severity,
      harness,
      file,
      location: loc,
      masked: match.masked,
      fingerprint: match.fingerprint,
      rotationUrl: match.rotationUrl,
    });
  }
}

function scanJsonlFile(
  target: ScanTarget,
  scanOpts: ScanOptions,
  findings: Finding[],
  seenKeys: Set<string>,
  warnings: string[]
): boolean {
  let content: string;
  try {
    content = fs.readFileSync(target.filePath, "utf8");
  } catch (err) {
    warnings.push(
      `Failed to read JSONL file ${target.filePath}: ${err instanceof Error ? err.message : String(err)}`
    );
    return false;
  }

  const normalized = content.charCodeAt(0) === 0xfeff ? content.slice(1) : content;
  const lines = normalized.split(/\r?\n/);
  for (let idx = 0; idx < lines.length; idx++) {
    const rawLine = lines[idx]!;
    if (rawLine.trim().length === 0) continue;
    const lineNum = idx + 1;

    try {
      const parsed: unknown = JSON.parse(rawLine);
      walkJsonStrings(parsed, "$", 0, scanOpts, (str, jsonPath, parentKey) => {
        const location = jsonPath === "$" ? `line:${lineNum}` : `line:${lineNum} (${jsonPath})`;
        addFindingsFromText(
          str,
          target.filePath,
          target.harness,
          location,
          scanOpts,
          findings,
          seenKeys,
          false,
          parentKey
        );
      });
    } catch {
      // Malformed JSONL line: still scan raw text read-only so leaks are not missed.
      addFindingsFromText(
        rawLine,
        target.filePath,
        target.harness,
        `line:${lineNum}`,
        scanOpts,
        findings,
        seenKeys
      );
    }
  }
  return true;
}

function scanJsonFile(
  target: ScanTarget,
  scanOpts: ScanOptions,
  findings: Finding[],
  seenKeys: Set<string>,
  warnings: string[]
): boolean {
  let content: string;
  try {
    content = fs.readFileSync(target.filePath, "utf8");
  } catch (err) {
    warnings.push(
      `Failed to read JSON file ${target.filePath}: ${err instanceof Error ? err.message : String(err)}`
    );
    return false;
  }

  const normalized = content.charCodeAt(0) === 0xfeff ? content.slice(1) : content;
  try {
    const parsed: unknown = JSON.parse(normalized);
    walkJsonStrings(parsed, "$", 0, scanOpts, (str, jsonPath, parentKey) => {
      addFindingsFromText(
        str,
        target.filePath,
        target.harness,
        jsonPath,
        scanOpts,
        findings,
        seenKeys,
        false,
        parentKey
      );
    });
  } catch {
    // Fallback for JSONC / malformed JSON files
    addFindingsFromText(normalized, target.filePath, target.harness, "line:1", scanOpts, findings, seenKeys, true);
  }
  return true;
}

function scanPlainTextFile(
  target: ScanTarget,
  scanOpts: ScanOptions,
  findings: Finding[],
  seenKeys: Set<string>,
  warnings: string[]
): boolean {
  let content: string;
  try {
    content = fs.readFileSync(target.filePath, "utf8");
  } catch (err) {
    warnings.push(
      `Failed to read file ${target.filePath}: ${err instanceof Error ? err.message : String(err)}`
    );
    return false;
  }

  addFindingsFromText(content, target.filePath, target.harness, "line:1", scanOpts, findings, seenKeys, true);
  return true;
}

function decodePrintableUtf8Blob(blob: Uint8Array): string | null {
  if (blob.byteLength === 0 || blob.byteLength > MAX_BLOB_BYTES) return null;
  // Quick binary check on first 512 bytes: reject blobs containing NUL bytes.
  const sampleLen = Math.min(blob.byteLength, 512);
  for (let i = 0; i < sampleLen; i++) {
    if (blob[i] === 0) return null;
  }
  return Buffer.from(blob.buffer, blob.byteOffset, blob.byteLength).toString("utf8");
}

function quoteSqlIdent(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

function scanSqliteValue(
  text: string,
  target: ScanTarget,
  baseLocation: string,
  scanOpts: ScanOptions,
  findings: Finding[],
  seenKeys: Set<string>,
  columnName?: string
): void {
  const trimmed = text.trim();
  if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      walkJsonStrings(parsed, "$", 0, scanOpts, (str, jsonPath, parentKey) => {
        const loc = `${baseLocation} (${jsonPath})`;
        addFindingsFromText(
          str,
          target.filePath,
          target.harness,
          loc,
          scanOpts,
          findings,
          seenKeys,
          false,
          parentKey
        );
      });
      return;
    } catch {
      // Fall through to raw string scan
    }
  }
  addFindingsFromText(
    text,
    target.filePath,
    target.harness,
    baseLocation,
    scanOpts,
    findings,
    seenKeys,
    false,
    columnName
  );
}

/**
 * Strictly READ-ONLY SQLite audit using Node's built-in node:sqlite DatabaseSync.
 * Lazily loads node:sqlite so non-SQLite commands never trigger Node 22 ExperimentalWarning.
 * Never creates or mutates databases; safely records a warning if WAL/DB is locked.
 */
function scanSqliteFile(
  target: ScanTarget,
  scanOpts: ScanOptions,
  findings: Finding[],
  seenKeys: Set<string>,
  warnings: string[]
): boolean {
  let db: DatabaseSyncType | null = null;
  try {
    const { DatabaseSync } = loadSqliteModule();
    db = new DatabaseSync(target.filePath, { readOnly: true });
    const tableRows = db
      .prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
      )
      .all() as Array<{ name?: unknown }>;

    for (const tableRow of tableRows) {
      if (typeof tableRow.name !== "string" || tableRow.name.length === 0) continue;
      const tableName = tableRow.name;
      const quoted = quoteSqlIdent(tableName);

      let hasRowId = true;
      let stmt;
      try {
        stmt = db.prepare(`SELECT rowid AS __lv_rowid, * FROM ${quoted}`);
      } catch {
        hasRowId = false;
        try {
          stmt = db.prepare(`SELECT * FROM ${quoted}`);
        } catch (err) {
          warnings.push(
            `Skipped unreadable SQLite table ${tableName} in ${target.filePath}: ${
              err instanceof Error ? err.message : String(err)
            }`
          );
          continue;
        }
      }

      try {
        let rowIndex = 0;
        for (const row of stmt.iterate()) {
          rowIndex++;
          const rowLabel =
            hasRowId && row["__lv_rowid"] !== undefined && row["__lv_rowid"] !== null
              ? String(row["__lv_rowid"])
              : String(rowIndex);

          for (const [col, val] of Object.entries(row)) {
            if (col === "__lv_rowid" || val === null || val === undefined) continue;
            const baseLoc = `table:${tableName} row:${rowLabel} col:${col}`;
            if (typeof val === "string") {
              if (val.length >= 8) {
                scanSqliteValue(val, target, baseLoc, scanOpts, findings, seenKeys, col);
              }
            } else if (val instanceof Uint8Array) {
              const decoded = decodePrintableUtf8Blob(val);
              if (decoded && decoded.length >= 8) {
                scanSqliteValue(decoded, target, baseLoc, scanOpts, findings, seenKeys, col);
              }
            }
          }
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const code =
          typeof err === "object" && err !== null && "errcode" in err
            ? Number((err as { errcode?: unknown }).errcode)
            : undefined;
        if (code === 5 || code === 6 || /locked|busy/i.test(msg)) {
          throw err;
        }
        warnings.push(
          `Skipped unreadable SQLite table ${tableName} in ${target.filePath}: ${msg}`
        );
      }
    }
    return true;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const code =
      typeof err === "object" && err !== null && "errcode" in err
        ? Number((err as { errcode?: unknown }).errcode)
        : undefined;
    if (code === 5 || code === 6 || /locked|busy/i.test(msg)) {
      warnings.push(
        `SQLite database is locked (active session/WAL); skipped read-only scan safely: ${target.filePath}`
      );
    } else if (code === 14 || code === 8 || /unable to open|readonly/i.test(msg)) {
      warnings.push(
        `SQLite database could not be opened in strict read-only mode (possible WAL/permission restriction); skipped safely: ${target.filePath}`
      );
    } else {
      warnings.push(`Skipped SQLite database ${target.filePath}: ${msg}`);
    }
    return false;
  } finally {
    if (db) {
      try {
        db.close();
      } catch {
        // ignore close error
      }
    }
  }
}

function buildRotationChecklist(findings: readonly Finding[]): RotationItem[] {
  const byKey = new Map<
    string,
    { provider: string; ruleId: string; rotationUrl: string; count: number; fps: Set<string> }
  >();

  for (const f of findings) {
    const key = `${f.provider}|${f.ruleId}`;
    let entry = byKey.get(key);
    if (!entry) {
      entry = {
        provider: f.provider,
        ruleId: f.ruleId,
        rotationUrl: f.rotationUrl,
        count: 0,
        fps: new Set<string>(),
      };
      byKey.set(key, entry);
    }
    entry.count++;
    if (f.fingerprint.startsWith("sha256:")) {
      entry.fps.add(f.fingerprint);
    }
  }

  return [...byKey.values()]
    .map((e) => ({
      provider: e.provider,
      ruleId: e.ruleId,
      count: e.count,
      uniqueFingerprints: e.fps.size,
      rotationUrl: e.rotationUrl,
    }))
    .sort((a, b) => b.count - a.count || a.provider.localeCompare(b.provider));
}

/**
 * Audit local coding-agent transcript stores or explicit custom paths in 100% read-only mode.
 */
export function runAudit(options: AuditOptions = {}): AuditReport {
  const warnings: string[] = [];
  const cwd = path.resolve(options.cwd ?? process.cwd());

  const exampleDirs: string[] = [cwd];
  if (options.paths) {
    for (const p of options.paths) {
      const resolved = path.resolve(cwd, p);
      try {
        const st = fs.statSync(resolved);
        exampleDirs.push(st.isDirectory() ? resolved : path.dirname(resolved));
      } catch {
        // ignore
      }
    }
  }

  const exampleValues = options.disableExampleFilter
    ? new Set<string>()
    : loadExamplePlaceholders(exampleDirs, options.exampleFiles ?? []);

  const scanOpts: ScanOptions = { exampleValues };
  const targets = discoverTargets(options, warnings);
  targets.sort((a, b) => a.filePath.localeCompare(b.filePath));

  const findings: Finding[] = [];
  const seenKeys = new Set<string>();
  let filesScanned = 0;
  let sqliteDatabasesScanned = 0;

  for (const target of targets) {
    if (target.kind === "sqlite") {
      const scanned = scanSqliteFile(target, scanOpts, findings, seenKeys, warnings);
      if (scanned) {
        sqliteDatabasesScanned++;
        filesScanned++;
      }
    } else if (target.kind === "jsonl") {
      if (scanJsonlFile(target, scanOpts, findings, seenKeys, warnings)) {
        filesScanned++;
      }
    } else if (target.kind === "json") {
      if (scanJsonFile(target, scanOpts, findings, seenKeys, warnings)) {
        filesScanned++;
      }
    } else {
      if (scanPlainTextFile(target, scanOpts, findings, seenKeys, warnings)) {
        filesScanned++;
      }
    }
  }

  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
  };
  const byHarness: Record<string, number> = {};
  const uniqueFps = new Set<string>();

  for (const f of findings) {
    bySeverity[f.severity]++;
    byHarness[f.harness] = (byHarness[f.harness] ?? 0) + 1;
    if (f.fingerprint.startsWith("sha256:")) {
      uniqueFps.add(f.fingerprint);
    }
  }

  return {
    version: PACKAGE_VERSION,
    scannedAt: new Date().toISOString(),
    summary: {
      filesScanned,
      sqliteDatabasesScanned,
      totalFindings: findings.length,
      uniqueFingerprints: uniqueFps.size,
      bySeverity,
      byHarness,
    },
    findings,
    rotationChecklist: buildRotationChecklist(findings),
    warnings,
  };
}

export function hasSkippedLargeFiles(report: AuditReport): boolean {
  return report.warnings.some((w) => w.startsWith(OVERSIZED_SKIP_PREFIX));
}

export function formatAuditText(report: AuditReport): string {
  const lines: string[] = [];
  lines.push("leakveil audit -- Read-Only Secret Transcript Inventory");
  lines.push(
    `Scanned: ${report.summary.filesScanned} file(s) (${report.summary.sqliteDatabasesScanned} SQLite DBs read-only)`
  );
  lines.push(
    `Findings: ${report.summary.totalFindings} total (${report.summary.uniqueFingerprints} unique fingerprints) | critical=${report.summary.bySeverity.critical} high=${report.summary.bySeverity.high} medium=${report.summary.bySeverity.medium}`
  );

  if (report.findings.length === 0) {
    lines.push(
      hasSkippedLargeFiles(report)
        ? "Status: INCOMPLETE (no leaked secrets detected in scanned files, but one or more files exceeded the 50 MB limit and were skipped)"
        : "Status: CLEAN (no leaked secrets detected)"
    );
  } else {
    lines.push("");
    lines.push("Masked Findings (raw secret values are never printed):");
    for (const f of report.findings) {
      const fpSuffix = f.fingerprint.startsWith("sha256:") ? ` (${f.fingerprint})` : "";
      lines.push(
        `  [${f.severity.toUpperCase()}] ${f.ruleId} | harness=${f.harness} | ${f.masked}${fpSuffix}`
      );
      lines.push(`    location: ${f.file} :: ${f.location}`);
    }

    lines.push("");
    lines.push("Provider Key-Rotation Checklist:");
    for (const item of report.rotationChecklist) {
      const uniqueLabel =
        item.uniqueFingerprints > 0
          ? `${item.uniqueFingerprints} unique fingerprint(s), `
          : "";
      lines.push(
        `  - ${item.provider} (${item.ruleId}): ${uniqueLabel}${item.count} occurrence(s) -> ${item.rotationUrl}`
      );
    }
  }

  if (report.warnings.length > 0) {
    lines.push("");
    lines.push("Warnings:");
    for (const w of report.warnings) {
      lines.push(`  - ${w}`);
    }
  }

  return lines.join("\n");
}

function severityToSarifLevel(severity: Severity): "error" | "warning" {
  return severity === "medium" ? "warning" : "error";
}

function toFileUri(filePath: string): string {
  return pathToFileURL(path.resolve(filePath)).href;
}

export function formatAuditSarif(report: AuditReport): string {
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "leakveil",
            version: report.version,
            informationUri: "https://github.com/SinaEstavi/leakveil",
            rules: RULE_CATALOG.map((rule) => ({
              id: rule.id,
              name: rule.name,
              shortDescription: { text: rule.name },
              fullDescription: { text: rule.description },
              helpUri: rule.rotationUrl,
              defaultConfiguration: {
                level: severityToSarifLevel(rule.severity),
              },
            })),
          },
        },
        results: report.findings.map((f) => {
          const lineMatch = /^line:(\d+)/.exec(f.location);
          const startLine = lineMatch?.[1] ? Number(lineMatch[1]) : 1;
          const hasFp = f.fingerprint.startsWith("sha256:");
          const detail = hasFp ? `${f.masked}, ${f.fingerprint}` : f.masked;
          return {
            ruleId: f.ruleId,
            level: severityToSarifLevel(f.severity),
            message: {
              text: `${f.ruleName} detected in ${f.harness} transcript (${detail}). Rotate at ${f.rotationUrl}`,
            },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: {
                    uri: toFileUri(f.file),
                  },
                  region: {
                    startLine,
                  },
                },
              },
            ],
            ...(hasFp
              ? {
                  partialFingerprints: {
                    secretSha256Prefix8: f.fingerprint,
                  },
                }
              : {}),
            properties: {
              harness: f.harness,
              location: f.location,
              masked: f.masked,
              provider: f.provider,
              rotationUrl: f.rotationUrl,
            },
          };
        }),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}
