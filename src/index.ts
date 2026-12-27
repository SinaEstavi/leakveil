export {
  formatAuditSarif,
  formatAuditText,
  hasSkippedLargeFiles,
  isSqliteFileHeader,
  runAudit,
  type AuditOptions,
} from "./audit.js";
export { runDemo } from "./demo.js";
export {
  getRuleMeta,
  loadExamplePlaceholders,
  parseExampleValuesFromContent,
  redactKeyValue,
  redactText,
  RULE_CATALOG,
  scanKeyValue,
  scanText,
  shannonEntropy,
  type ScanOptions,
} from "./detectors.js";
export {
  byteLengthBucket,
  classifyValueShape,
  formatKeysText,
  inspectEnvFiles,
  isSuspiciousVariableName,
  parseEnvContent,
  type InspectKeysOptions,
} from "./env-parser.js";
export {
  formatGuardText,
  GUARD_LAST_VERIFIED,
  mergeHarnessConfig,
  runGuard,
  type GuardOptions,
} from "./guard.js";
export {
  detectBlockedShellTarget,
  evaluateHookPayload,
  isProtectedSecretFile,
  type HookFilterOptions,
} from "./hook-filter.js";
export { fingerprintSecret, maskSecret, MIN_SUFFIX_LENGTH } from "./mask.js";
export {
  ACTIVE_SESSION_WINDOW_MS,
  formatScrubText,
  isRefusedSqliteOrWalFile,
  scrubJsonlFile,
  type ScrubOptions,
} from "./scrub.js";
export type * from "./types.js";
