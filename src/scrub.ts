import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { isSqliteFileHeader } from "./audit.js";
import {
  loadExamplePlaceholders,
  redactKeyValue,
  redactText,
  scanText,
  type ScanOptions,
} from "./detectors.js";
import type { ScrubFindingLine, ScrubResult, TextMatch } from "./types.js";

const SQLITE_WAL_MAGIC_LE = Buffer.from([0x37, 0x7f, 0x06, 0x82]);
const SQLITE_WAL_MAGIC_BE = Buffer.from([0x37, 0x7f, 0x06, 0x83]);

const SQLITE_OR_WAL_SUFFIXES = [
  ".sqlite",
  ".sqlite3",
  ".db",
  ".vscdb",
  "-wal",
  "-shm",
  "-journal",
  ".wal",
  ".shm",
];

function isSqliteWalHeader(filePath: string): boolean {
  let fd: number | undefined;
  try {
    fd = fs.openSync(filePath, "r");
    const header = Buffer.alloc(4);
    const bytesRead = fs.readSync(fd, header, 0, 4, 0);
    return (
      bytesRead === 4 &&
      (header.equals(SQLITE_WAL_MAGIC_LE) || header.equals(SQLITE_WAL_MAGIC_BE))
    );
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

export function isRefusedSqliteOrWalFile(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  if (SQLITE_OR_WAL_SUFFIXES.some((suffix) => lower.endsWith(suffix))) {
    return true;
  }
  return isSqliteFileHeader(filePath) || isSqliteWalHeader(filePath);
}

export const ACTIVE_SESSION_WINDOW_MS = 60_000;

interface RawSpanEdit {
  start: number;
  end: number;
  replacement: string;
}

type JsonContainerFrame =
  | { kind: "array" }
  | { kind: "object"; expect: "key" | "colon" | "value"; currentKey?: string };

/**
 * Patch secret-bearing JSON string tokens in place inside an already-validated JSON line.
 * Untouched tokens—including integers > Number.MAX_SAFE_INTEGER, "__proto__" keys,
 * formatting, and unrelated strings—remain byte-for-byte identical.
 */
function patchJsonLineInPlace(
  rawLine: string,
  scanOpts: ScanOptions
): { patchedLine: string; matches: TextMatch[]; changed: boolean } {
  const stack: JsonContainerFrame[] = [];
  const edits: RawSpanEdit[] = [];
  const matches: TextMatch[] = [];

  let i = 0;
  const len = rawLine.length;

  while (i < len) {
    const ch = rawLine[i]!;
    if (ch === "{") {
      stack.push({ kind: "object", expect: "key" });
      i++;
      continue;
    }
    if (ch === "}") {
      stack.pop();
      i++;
      continue;
    }
    if (ch === "[") {
      stack.push({ kind: "array" });
      i++;
      continue;
    }
    if (ch === "]") {
      stack.pop();
      i++;
      continue;
    }
    if (ch === ":") {
      const top = stack[stack.length - 1];
      if (top?.kind === "object") {
        top.expect = "value";
      }
      i++;
      continue;
    }
    if (ch === ",") {
      const top = stack[stack.length - 1];
      if (top?.kind === "object") {
        top.expect = "key";
        top.currentKey = undefined;
      }
      i++;
      continue;
    }
    if (ch === '"') {
      const strStart = i;
      let j = i + 1;
      while (j < len) {
        const c = rawLine[j]!;
        if (c === "\\") {
          j += 2;
          continue;
        }
        if (c === '"') {
          j++;
          break;
        }
        j++;
      }
      const strEnd = j;
      const rawToken = rawLine.slice(strStart, strEnd);
      const decoded = JSON.parse(rawToken) as string;

      const top = stack[stack.length - 1];
      if (top?.kind === "object" && top.expect === "key") {
        top.currentKey = decoded;
        top.expect = "colon";
        const keyRes = redactText(decoded, scanOpts);
        if (keyRes.matches.length > 0) {
          matches.push(...keyRes.matches);
          edits.push({
            start: strStart,
            end: strEnd,
            replacement: JSON.stringify(keyRes.redacted),
          });
        }
      } else {
        const parentKey =
          top?.kind === "object" && top.expect === "value" ? top.currentKey : undefined;
        const valRes =
          parentKey !== undefined
            ? redactKeyValue(parentKey, decoded, scanOpts)
            : redactText(decoded, scanOpts);
        if (valRes.matches.length > 0) {
          matches.push(...valRes.matches);
          edits.push({
            start: strStart,
            end: strEnd,
            replacement: JSON.stringify(valRes.redacted),
          });
        }
      }

      i = strEnd;
      continue;
    }

    i++;
  }

  if (edits.length === 0) {
    return { patchedLine: rawLine, matches, changed: false };
  }

  let cursor = 0;
  const parts: string[] = [];
  for (const edit of edits) {
    parts.push(rawLine.slice(cursor, edit.start));
    parts.push(edit.replacement);
    cursor = edit.end;
  }
  parts.push(rawLine.slice(cursor));

  return {
    patchedLine: parts.join(""),
    matches,
    changed: true,
  };
}

export interface ScrubOptions {
  apply?: boolean;
  force?: boolean;
  backupDir?: string;
  cwd?: string;
  exampleFiles?: readonly string[];
}

function assertTargetUnchanged(
  resolved: string,
  expected: Pick<fs.Stats, "size" | "mtimeMs" | "ino">
): void {
  let current: fs.Stats;
  try {
    current = fs.lstatSync(resolved);
  } catch {
    throw new Error(
      `Aborting scrub: target file disappeared or became inaccessible during scrub (${resolved}).`
    );
  }
  if (
    current.isSymbolicLink() ||
    !current.isFile() ||
    current.size !== expected.size ||
    current.mtimeMs !== expected.mtimeMs ||
    current.ino !== expected.ino
  ) {
    throw new Error(
      `Aborting scrub: target file was modified concurrently during scrub (${resolved}). ` +
        `Close the active coding-agent session before running \`scrub --apply\`.`
    );
  }
}

interface LineRecord {
  text: string;
  eol: string;
}

function splitLinesPreservingEol(content: string): LineRecord[] {
  if (content.length === 0) return [];
  const records: LineRecord[] = [];
  let start = 0;
  for (let i = 0; i < content.length; i++) {
    if (content.charCodeAt(i) === 10) {
      const hasCr = i > start && content.charCodeAt(i - 1) === 13;
      records.push({
        text: content.slice(start, hasCr ? i - 1 : i),
        eol: hasCr ? "\r\n" : "\n",
      });
      start = i + 1;
    }
  }
  if (start < content.length) {
    records.push({ text: content.slice(start), eol: "" });
  }
  return records;
}

function writeFileWithFsync(
  filePath: string,
  content: string | Buffer,
  mode: number,
  exclusive: boolean
): void {
  const flags = exclusive ? "wx" : "w";
  const fd = fs.openSync(filePath, flags, mode);
  let succeeded = false;
  try {
    // Enforce permissions on the open descriptor before closing (avoids TOCTOU and umask widening)
    if (process.platform !== "win32") {
      fs.fchmodSync(fd, mode);
    }
    if (typeof content === "string") {
      fs.writeFileSync(fd, content, "utf8");
    } else {
      fs.writeFileSync(fd, content);
    }
    fs.fsyncSync(fd);
    succeeded = true;
  } finally {
    fs.closeSync(fd);
    if (!succeeded && exclusive) {
      try {
        fs.unlinkSync(filePath);
      } catch {
        // ignore cleanup failure
      }
    }
  }
}

/**
 * Safely scrub secrets from a JSONL transcript file.
 * - Strictly dry-run by default (no disk writes without apply: true).
 * - Explicitly refuses to mutate SQLite / WAL files.
 * - Refuses `--apply` on files modified within the last 60s unless `force: true`.
 * - Preserves large integers and `"__proto__"` keys via lossless in-place JSON string patching.
 * - With apply: true, writes a 0600 `.jsonl.leakveil-backup`, validates JSON & line-count parity,
 *   re-stats target (`size`, `mtimeMs`, `ino`) right before commit, and commits via temp-file fsync + atomic rename.
 */
export function scrubJsonlFile(filePath: string, options: ScrubOptions = {}): ScrubResult {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const resolved = path.resolve(cwd, filePath);

  if (!fs.existsSync(resolved)) {
    throw new Error(`Target file not found: ${filePath}`);
  }

  const lstat = fs.lstatSync(resolved);
  if (lstat.isSymbolicLink()) {
    throw new Error(`Refusing to scrub symbolic link: ${resolved}`);
  }
  if (!lstat.isFile()) {
    throw new Error(`Target path is not a regular file: ${resolved}`);
  }

  if (isRefusedSqliteOrWalFile(resolved)) {
    throw new Error(
      `Refusing to mutate SQLite/WAL file (${resolved}). ` +
        `Active SQLite and WAL databases stay strictly read-only in leakveil v0.1 to prevent database corruption. ` +
        `Use \`leakveil audit\` to inventory secrets and rotate exposed credentials with your provider.`
    );
  }

  if (!resolved.toLowerCase().endsWith(".jsonl")) {
    throw new Error(
      `Refusing to scrub non-JSONL file (${resolved}). ` +
        `leakveil scrub v0.1 only supports line-delimited JSON (.jsonl) transcript files.`
    );
  }

  if (options.apply && !options.force) {
    const ageMs = Date.now() - lstat.mtimeMs;
    if (ageMs < ACTIVE_SESSION_WINDOW_MS) {
      const detail =
        ageMs < 0 ? "modified in the future" : `modified ${Math.floor(ageMs / 1000)}s ago`;
      throw new Error(
        `Refusing to --apply scrub on recently modified file (${resolved}; ${detail}, within the 60s active-session guard). ` +
          `Close the active coding-agent session before running \`scrub --apply\`, or pass --force to override.`
      );
    }
  }

  // Read via single descriptor (O_NOFOLLOW on POSIX) and record stat snapshot for concurrent-modification detection
  let rawBuffer: Buffer;
  let initialStat: fs.Stats;
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  let readFd: number;
  try {
    readFd = fs.openSync(resolved, openFlags);
  } catch (err) {
    const code = typeof err === "object" && err !== null && "code" in err ? (err as { code?: string }).code : undefined;
    if (code === "ELOOP") {
      throw new Error(`Refusing to scrub symbolic link: ${resolved}`);
    }
    throw err;
  }
  try {
    initialStat = fs.fstatSync(readFd);
    if (
      initialStat.ino !== lstat.ino ||
      initialStat.size !== lstat.size ||
      initialStat.mtimeMs !== lstat.mtimeMs
    ) {
      throw new Error(
        `Aborting scrub: target file was modified concurrently while opening (${resolved}). ` +
          `Close the active coding-agent session before running \`scrub --apply\`.`
      );
    }
    rawBuffer = fs.readFileSync(readFd);
    if (options.apply) {
      const afterReadStat = fs.fstatSync(readFd);
      if (
        rawBuffer.byteLength !== initialStat.size ||
        afterReadStat.size !== initialStat.size ||
        afterReadStat.mtimeMs !== initialStat.mtimeMs ||
        afterReadStat.ino !== initialStat.ino
      ) {
        throw new Error(
          `Aborting scrub: target file was modified concurrently while reading (${resolved}). ` +
            `Close the active coding-agent session before running \`scrub --apply\`.`
        );
      }
    }
  } finally {
    fs.closeSync(readFd);
  }

  const rawContentFull = rawBuffer.toString("utf8");
  const hasBom = rawContentFull.charCodeAt(0) === 0xfeff;
  const rawContent = hasBom ? rawContentFull.slice(1) : rawContentFull;
  const inputLines = splitLinesPreservingEol(rawContent);

  const exampleValues = loadExamplePlaceholders(
    [path.dirname(resolved), cwd],
    options.exampleFiles ?? []
  );
  const scanOpts: ScanOptions = { exampleValues };

  const outputLines: LineRecord[] = [];
  const affectedRecords: ScrubFindingLine[] = [];
  let totalRedactions = 0;

  for (let idx = 0; idx < inputLines.length; idx++) {
    const entry = inputLines[idx]!;
    const rawLine = entry.text;
    const lineNumber = idx + 1;

    if (rawLine.trim().length === 0) {
      outputLines.push(entry);
      continue;
    }

    try {
      JSON.parse(rawLine);
    } catch (err) {
      throw new Error(
        `Refusing to scrub ${resolved}: line ${lineNumber} is not valid JSON (${
          err instanceof Error ? err.message : String(err)
        }).`
      );
    }

    const { patchedLine, matches: lineMatches, changed } = patchJsonLineInPlace(rawLine, scanOpts);

    if (!changed) {
      outputLines.push(entry);
      continue;
    }

    outputLines.push({ text: patchedLine, eol: entry.eol });
    totalRedactions += lineMatches.length;

    affectedRecords.push({
      lineNumber,
      ruleIds: [...new Set(lineMatches.map((m) => m.ruleId))],
      fingerprints: [...new Set(lineMatches.map((m) => m.fingerprint))],
      maskedValues: [...new Set(lineMatches.map((m) => m.masked))],
    });
  }

  // Verification before touching disk: line count parity, valid JSON, and 0 remaining secrets
  if (outputLines.length !== inputLines.length) {
    throw new Error(
      `Internal verification failed: line count mismatch (${inputLines.length} -> ${outputLines.length}).`
    );
  }
  const affectedLineSet = new Set(affectedRecords.map((r) => r.lineNumber));
  for (let idx = 0; idx < outputLines.length; idx++) {
    const line = outputLines[idx]!.text;
    if (line.trim().length === 0) continue;
    try {
      JSON.parse(line);
    } catch {
      throw new Error(`Post-redaction JSON verification failed on line ${idx + 1}.`);
    }
    if (affectedLineSet.has(idx + 1)) {
      const remainingRaw = scanText(line, scanOpts);
      const remainingJson = patchJsonLineInPlace(line, scanOpts);
      if (remainingRaw.length > 0 || remainingJson.matches.length > 0) {
        throw new Error(
          `Post-redaction verification detected remaining secret(s) on line ${idx + 1}.`
        );
      }
    }
  }

  const notes: string[] = [];

  if (!options.apply) {
    notes.push(
      totalRedactions > 0
        ? "Dry-run only: no files were modified. Close the active coding-agent session before running with --apply to create a 0600 backup and scrub atomically."
        : "Dry-run complete: no secrets found; file is already clean."
    );
    return {
      file: resolved,
      applied: false,
      totalLines: inputLines.length,
      affectedLines: affectedRecords.length,
      totalRedactions,
      backupPath: null,
      backupMode: null,
      lines: affectedRecords,
      notes,
    };
  }

  if (totalRedactions === 0) {
    notes.push("No secrets detected; file left untouched and no backup was created.");
    return {
      file: resolved,
      applied: false,
      totalLines: inputLines.length,
      affectedLines: 0,
      totalRedactions: 0,
      backupPath: null,
      backupMode: null,
      lines: [],
      notes,
    };
  }

  // Create 0600 backup copy using a non-.jsonl suffix so harnesses and `leakveil audit` ignore it
  const backupRoot = options.backupDir
    ? path.resolve(cwd, options.backupDir)
    : path.dirname(resolved);

  const stamp = new Date().toISOString().replaceAll(/[:.]/g, "-");
  const nonce = randomBytes(4).toString("hex");
  const baseName = path.basename(resolved).replace(/\.jsonl$/i, "");
  const backupPath = path.join(backupRoot, `${baseName}.${stamp}.${nonce}.jsonl.leakveil-backup`);

  // Atomic commit: temp file in same directory + fsync + re-stat guard + atomic rename
  const scrubbedContent =
    (hasBom ? "\uFEFF" : "") + outputLines.map((r) => r.text + r.eol).join("");
  const tempPath = path.join(
    path.dirname(resolved),
    `.leakveil-scrub-${process.pid}-${nonce}.tmp`
  );
  const targetMode = initialStat.mode & 0o777;

  let tempCreated = false;
  let backupCreated = false;
  try {
    writeFileWithFsync(tempPath, scrubbedContent, targetMode || 0o600, true);
    tempCreated = true;
    assertTargetUnchanged(resolved, initialStat);
    fs.mkdirSync(backupRoot, { recursive: true });
    writeFileWithFsync(backupPath, rawBuffer, 0o600, true);
    backupCreated = true;
    // Re-stat immediately before rename to prevent clobbering concurrent writes
    assertTargetUnchanged(resolved, initialStat);
    fs.renameSync(tempPath, resolved);
  } catch (err) {
    if (tempCreated) {
      try {
        if (fs.existsSync(tempPath)) fs.unlinkSync(tempPath);
      } catch {
        // ignore cleanup failure
      }
    }
    if (backupCreated) {
      try {
        if (fs.existsSync(backupPath)) fs.unlinkSync(backupPath);
      } catch {
        // ignore cleanup failure
      }
    }
    throw err;
  }

  notes.push(
    `Backup created with mode 0600 at: ${backupPath}`
  );
  notes.push(
    "SECURITY REMINDER: The backup contains unredacted secrets. Verify the scrubbed transcript, rotate compromised keys with your providers, and securely delete the backup within 24 hours."
  );

  return {
    file: resolved,
    applied: true,
    totalLines: inputLines.length,
    affectedLines: affectedRecords.length,
    totalRedactions,
    backupPath,
    backupMode: "0600",
    lines: affectedRecords,
    notes,
  };
}

export function formatScrubText(result: ScrubResult): string {
  const lines: string[] = [];
  lines.push(
    `leakveil scrub -- ${result.applied ? "APPLIED (atomic)" : "DRY-RUN (no files modified)"}`
  );
  lines.push(`Target: ${result.file}`);
  lines.push(
    `Summary: ${result.totalLines} total line(s), ${result.affectedLines} affected line(s), ${result.totalRedactions} redaction(s)`
  );

  if (result.lines.length > 0) {
    lines.push("");
    lines.push("Affected lines:");
    for (const item of result.lines) {
      lines.push(
        `  line:${item.lineNumber} | rules=${item.ruleIds.join(",")} | masked=${item.maskedValues.join(",")} | fingerprints=${item.fingerprints.join(",")}`
      );
    }
  }

  if (result.backupPath) {
    lines.push("");
    lines.push(`Backup: ${result.backupPath} (mode ${result.backupMode})`);
  }

  if (result.notes.length > 0) {
    lines.push("");
    for (const note of result.notes) {
      lines.push(`Note: ${note}`);
    }
  }

  return lines.join("\n");
}
