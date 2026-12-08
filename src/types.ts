export type Severity = "critical" | "high" | "medium";

export type HarnessId = "claude" | "codex" | "gemini" | "cursor" | "custom";

export type SupportedHarness = "claude" | "codex" | "gemini" | "cursor";

export type AuditFormat = "text" | "json" | "sarif";

export type KeysFormat = "text" | "json";

export type ValueShape =
  | "empty"
  | "url"
  | "jwt"
  | "pem"
  | "boolean"
  | "numeric"
  | "json"
  | "key-like"
  | "string";

export interface MaskedSecret {
  ruleId: string;
  masked: string;
  fingerprint: string;
  redactionTag: string;
  suffixRevealed: boolean;
}

export interface DetectorRuleMeta {
  id: string;
  name: string;
  provider: string;
  severity: Severity;
  rotationUrl: string;
  description: string;
}

export interface TextMatch {
  ruleId: string;
  ruleName: string;
  provider: string;
  severity: Severity;
  rotationUrl: string;
  start: number;
  end: number;
  masked: string;
  fingerprint: string;
  redactionTag: string;
  suffixRevealed: boolean;
}

export interface Finding {
  ruleId: string;
  ruleName: string;
  provider: string;
  severity: Severity;
  harness: HarnessId;
  file: string;
  location: string;
  masked: string;
  fingerprint: string;
  rotationUrl: string;
}

export interface RotationItem {
  provider: string;
  ruleId: string;
  count: number;
  uniqueFingerprints: number;
  rotationUrl: string;
}

export interface AuditReport {
  version: string;
  scannedAt: string;
  summary: {
    filesScanned: number;
    sqliteDatabasesScanned: number;
    totalFindings: number;
    uniqueFingerprints: number;
    bySeverity: Record<Severity, number>;
    byHarness: Record<string, number>;
  };
  findings: Finding[];
  rotationChecklist: RotationItem[];
  warnings: string[];
}

export interface EnvKeyInfo {
  name: string;
  status: "set" | "empty";
  shape: ValueShape;
  lengthBucket: string;
  matchesExample: boolean;
  suspiciousName?: boolean;
}

export interface EnvFileReport {
  file: string;
  totalKeys: number;
  setKeys: number;
  emptyKeys: number;
  keys: EnvKeyInfo[];
}

export interface KeysReport {
  version: string;
  exampleFile: string | null;
  files: EnvFileReport[];
  comparison: {
    missingFromEnv: string[];
    extraInEnv: string[];
  };
  warnings: string[];
}

export interface GuardPlanItem {
  harness: SupportedHarness;
  targetPath: string;
  lastVerified: string;
  config: Record<string, unknown>;
  notes: string[];
}

export interface GuardResult {
  lastVerified: string;
  written: boolean;
  items: GuardPlanItem[];
}

export interface ScrubFindingLine {
  lineNumber: number;
  ruleIds: string[];
  fingerprints: string[];
  maskedValues: string[];
}

export interface ScrubResult {
  file: string;
  applied: boolean;
  totalLines: number;
  affectedLines: number;
  totalRedactions: number;
  backupPath: string | null;
  backupMode: string | null;
  lines: ScrubFindingLine[];
  notes: string[];
}

export interface HookFilterDecision {
  harness: SupportedHarness;
  stage: "pre" | "post";
  action: "allow" | "block" | "redact" | "observe";
  exitCode: number;
  reason?: string;
  stdoutJson?: Record<string, unknown>;
  stderrMessage?: string;
  findings: Array<{
    ruleId: string;
    severity: Severity;
    masked: string;
    fingerprint: string;
    rotationUrl: string;
  }>;
}
