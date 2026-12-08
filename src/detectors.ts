import fs from "node:fs";
import path from "node:path";
import { maskSecret } from "./mask.js";
import type { DetectorRuleMeta, TextMatch } from "./types.js";

export interface ScanOptions {
  exampleValues?: ReadonlySet<string>;
}

interface InternalRule extends DetectorRuleMeta {
  regex: RegExp;
  /** Which capture group holds the secret value itself (0 = whole match). */
  secretGroup: number;
  /** Optional custom predicate for filtering false positives. */
  validate?: (
    secretValue: string,
    fullMatch: string,
    options: ScanOptions,
    match: RegExpExecArray
  ) => boolean;
}

export const RULE_CATALOG: readonly DetectorRuleMeta[] = [
  {
    id: "openai-api-key",
    name: "OpenAI API Key",
    provider: "OpenAI",
    severity: "critical",
    rotationUrl: "https://platform.openai.com/api-keys",
    description: "OpenAI project, service account, admin, or legacy API secret key.",
  },
  {
    id: "anthropic-api-key",
    name: "Anthropic API Key",
    provider: "Anthropic",
    severity: "critical",
    rotationUrl: "https://console.anthropic.com/settings/keys",
    description: "Anthropic Claude API key (sk-ant-*).",
  },
  {
    id: "google-api-key",
    name: "Google / Gemini API Key",
    provider: "Google Cloud / Gemini",
    severity: "high",
    rotationUrl: "https://aistudio.google.com/apikey",
    description: "Google AI Studio or Google Cloud API key (AIza*).",
  },
  {
    id: "github-token",
    name: "GitHub Token",
    provider: "GitHub",
    severity: "critical",
    rotationUrl: "https://github.com/settings/tokens",
    description: "GitHub personal access token, OAuth token, or fine-grained PAT.",
  },
  {
    id: "aws-access-key",
    name: "AWS Access Key ID",
    provider: "AWS",
    severity: "critical",
    rotationUrl: "https://console.aws.amazon.com/iam/home#/security_credentials",
    description: "AWS IAM or STS access key identifier (AKIA* / ASIA*).",
  },
  {
    id: "aws-secret-access-key",
    name: "AWS Secret Access Key",
    provider: "AWS",
    severity: "critical",
    rotationUrl: "https://console.aws.amazon.com/iam/home#/security_credentials",
    description: "AWS secret access key in explicit configuration assignment.",
  },
  {
    id: "cloudflare-api-token",
    name: "Cloudflare API Token",
    provider: "Cloudflare",
    severity: "high",
    rotationUrl: "https://dash.cloudflare.com/profile/api-tokens",
    description: "Cloudflare API token or Origin CA key.",
  },
  {
    id: "stripe-live-key",
    name: "Stripe Live Key",
    provider: "Stripe",
    severity: "critical",
    rotationUrl: "https://dashboard.stripe.com/apikeys",
    description: "Stripe live secret or restricted API key (sk_live_* / rk_live_*).",
  },
  {
    id: "slack-token",
    name: "Slack Token",
    provider: "Slack",
    severity: "high",
    rotationUrl: "https://api.slack.com/apps",
    description: "Slack bot, user, app, or refresh token (xox*).",
  },
  {
    id: "private-key-pem",
    name: "Private Key PEM",
    provider: "Private Key / PKI",
    severity: "critical",
    rotationUrl: "https://docs.github.com/en/authentication/connecting-to-github-with-ssh",
    description: "PEM-encoded private key block (RSA, EC, DSA, OpenSSH, PKCS8).",
  },
  {
    id: "database-uri",
    name: "Database URI Password",
    provider: "Database",
    severity: "high",
    rotationUrl: "https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password",
    description: "Database connection URI containing an embedded password.",
  },
  {
    id: "env-high-entropy",
    name: "High-Entropy Secret Assignment",
    provider: "Generic Secret",
    severity: "medium",
    rotationUrl: "https://owasp.org/www-project-cheat-sheets/cheatsheets/Secrets_Management_Cheat_Sheet.html",
    description: "High-entropy secret value assigned to a sensitive environment or config key.",
  },
];

const CATALOG_BY_ID = new Map<string, DetectorRuleMeta>(
  RULE_CATALOG.map((rule) => [rule.id, rule])
);

export function getRuleMeta(ruleId: string): DetectorRuleMeta {
  const found = CATALOG_BY_ID.get(ruleId);
  if (!found) {
    throw new Error(`Unknown rule ID: ${ruleId}`);
  }
  return found;
}

export function shannonEntropy(input: string): number {
  if (input.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function countCharClasses(input: string): number {
  let classes = 0;
  if (/[a-z]/.test(input)) classes++;
  if (/[A-Z]/.test(input)) classes++;
  if (/[0-9]/.test(input)) classes++;
  if (/[^A-Za-z0-9]/.test(input)) classes++;
  return classes;
}

const OBVIOUS_DB_PLACEHOLDERS = new Set([
  "pass",
  "password",
  "passwd",
  "secret",
  "changeme",
  "example",
  "postgres",
  "postgresql",
  "mysql",
  "mariadb",
  "mongo",
  "mongodb",
  "redis",
  "root",
  "admin",
  "test",
  "dev",
  "local",
  "localhost",
  "your_password",
  "your-password",
  "mysecretpassword",
  "placeholder",
]);

function isObviouslyPlaceholder(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length === 0) return true;
  if (trimmed.startsWith("[REDACTED:")) return true;
  if (/^\$\{[A-Za-z_][A-Za-z0-9_.:-]*\}?$/.test(trimmed)) return true;
  if (/^\$[A-Z_][A-Z0-9_]*$/.test(trimmed)) return true;
  if (/^<[^>]+>$/.test(trimmed)) return true;
  if (/^\{\{[^}]+\}\}?$/.test(trimmed)) return true;
  if (/^[*xX0#-]{4,}$/.test(trimmed)) return true;

  const lower = trimmed.toLowerCase();
  if (
    lower === "changeme" ||
    lower === "replace_me" ||
    lower === "replace-me" ||
    lower === "placeholder" ||
    lower === "todo" ||
    lower === "fixme" ||
    lower === "none" ||
    lower === "null" ||
    lower === "undefined" ||
    lower === "true" ||
    lower === "false" ||
    lower.startsWith("your_") ||
    lower.startsWith("your-") ||
    lower.startsWith("replace_") ||
    lower.startsWith("replace-") ||
    lower.startsWith("put_your_") ||
    lower.startsWith("insert_") ||
    lower.endsWith("_here") ||
    lower.endsWith("-here")
  ) {
    return true;
  }
  return false;
}

function isRepeatedCharacterNoise(value: string): boolean {
  if (value.length < 4) return true;
  const unique = new Set(value);
  return unique.size <= 2;
}

const INTERNAL_RULES: readonly InternalRule[] = [
  {
    ...getRuleMeta("anthropic-api-key"),
    regex: /(?<![A-Za-z0-9_])sk-ant-(?:api\d{2}-|admin\d{2}-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/gd,
    secretGroup: 0,
    validate: (val, _full, opts) => !opts.exampleValues?.has(val) && !isRepeatedCharacterNoise(val),
  },
  {
    ...getRuleMeta("openai-api-key"),
    regex:
      /(?<![A-Za-z0-9_])sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])|(?!ant-|live_|test_|proj-|svcacct-|admin-)(?:[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}|[A-Za-z0-9]{32,})(?![A-Za-z0-9_]))/gd,
    secretGroup: 0,
    validate: (val, _full, opts) => !opts.exampleValues?.has(val) && !isRepeatedCharacterNoise(val),
  },
  {
    ...getRuleMeta("google-api-key"),
    regex: /(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/gd,
    secretGroup: 0,
    validate: (val, _full, opts) => !opts.exampleValues?.has(val) && !isRepeatedCharacterNoise(val),
  },
  {
    ...getRuleMeta("github-token"),
    regex:
      /(?<![A-Za-z0-9_])(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})(?![A-Za-z0-9_])/gd,
    secretGroup: 0,
    validate: (val, _full, opts) => !opts.exampleValues?.has(val) && !isRepeatedCharacterNoise(val),
  },
  {
    ...getRuleMeta("aws-access-key"),
    regex: /(?<![A-Za-z0-9_])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9_])/gd,
    secretGroup: 0,
    validate: (val, _full, opts) => !opts.exampleValues?.has(val) && !isRepeatedCharacterNoise(val),
  },
  {
    ...getRuleMeta("aws-secret-access-key"),
    regex:
      /(?<![A-Za-z0-9_])["']?AWS_SECRET_ACCESS_KEY["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?(?![A-Za-z0-9/+=])/gd,
    secretGroup: 1,
    validate: (val, _full, opts) =>
      !opts.exampleValues?.has(val) &&
      !isObviouslyPlaceholder(val) &&
      shannonEntropy(val) >= 3.2,
  },
  {
    ...getRuleMeta("cloudflare-api-token"),
    regex: /(?<![A-Za-z0-9_])v1\.0-[a-f0-9]{24}-[a-f0-9]{146}(?![A-Za-z0-9_-])/gd,
    secretGroup: 0,
    validate: (val, _full, opts) => !opts.exampleValues?.has(val),
  },
  {
    ...getRuleMeta("cloudflare-api-token"),
    regex:
      /(?<![A-Za-z0-9_])["']?(?:CLOUDFLARE|CF)_(?:API_)?(?:TOKEN|KEY|SECRET)["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{32,64})["']?(?![A-Za-z0-9_-])/gid,
    secretGroup: 1,
    validate: (val, _full, opts) =>
      !opts.exampleValues?.has(val) &&
      !isObviouslyPlaceholder(val) &&
      countCharClasses(val) >= 2 &&
      shannonEntropy(val) >= 3.0,
  },
  {
    ...getRuleMeta("cloudflare-api-token"),
    regex:
      /"cloudflare(?:Api)?(?:Token|Key|Secret)"\s*:\s*"([A-Za-z0-9_-]{32,64})"/gid,
    secretGroup: 1,
    validate: (val, _full, opts) =>
      !opts.exampleValues?.has(val) &&
      !isObviouslyPlaceholder(val) &&
      countCharClasses(val) >= 2 &&
      shannonEntropy(val) >= 3.0,
  },
  {
    ...getRuleMeta("stripe-live-key"),
    regex: /(?<![A-Za-z0-9_])(?:sk|rk)_live_[0-9A-Za-z]{20,}(?![A-Za-z0-9_])/gd,
    secretGroup: 0,
    validate: (val, _full, opts) => !opts.exampleValues?.has(val) && !isRepeatedCharacterNoise(val),
  },
  {
    ...getRuleMeta("slack-token"),
    regex: /(?<![A-Za-z0-9_])xox(?:b|p|a|r|s)-[0-9A-Za-z-]{20,}(?![A-Za-z0-9_-])/gd,
    secretGroup: 0,
    validate: (val, _full, opts) => !opts.exampleValues?.has(val) && !isRepeatedCharacterNoise(val),
  },
  {
    ...getRuleMeta("private-key-pem"),
    regex:
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----(?:(?:\\r\\n|\\n|\r?\n)[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----|(?:(?:\\r\\n|\\n|\r?\n)[A-Za-z0-9+/=]{16,})+)?/gd,
    secretGroup: 0,
    validate: (val, _full, opts) => !opts.exampleValues?.has(val),
  },
  {
    ...getRuleMeta("database-uri"),
    regex:
      /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver):\/\/([^:\s/"'@`\\]*):([^\s/?#"'`\\]+)@([A-Za-z0-9._[\]-]+(?::\d+)?(?:\/[^\s"'`\\]*)?)/gid,
    secretGroup: 2,
    validate: (val, _full, opts) => {
      if (opts.exampleValues?.has(val)) return false;
      if (isObviouslyPlaceholder(val)) return false;
      if (OBVIOUS_DB_PLACEHOLDERS.has(val.toLowerCase())) return false;
      return val.length >= 4;
    },
  },
  {
    ...getRuleMeta("env-high-entropy"),
    regex:
      /(?<=^|[\s,{[;(])(?:export\s+)?["']?([A-Za-z0-9_]{0,64}(?:SECRET|TOKEN|API_KEY|APIKEY|PASSWORD|PASSWD|PRIVATE_KEY|AUTH_KEY|AUTH_TOKEN|CREDENTIAL|SIGNING_KEY|ACCESS_KEY|CLIENT_SECRET|WEBHOOK_SECRET|JWT_SECRET|ENCRYPTION_KEY|MASTER_KEY|SESSION_SECRET)[A-Za-z0-9_]{0,64})["']?\s*(?:=|:)\s*(?:"([^"\s\r\n\\]{8,256})"|'([^'\s\r\n]{8,256})'|([^\s"'`,;}\]()\\]{8,256})(?![(]))/gid,
    secretGroup: 2, // handled dynamically across groups 2/3/4 below
    validate: (val, _full, opts, match) => {
      const keyName = match[1] ?? "";
      if (isNonSecretMetadataKey(keyName)) return false;
      return isValidGenericSecretValue(val, opts);
    },
  },
];

function isNonSecretMetadataKey(key: string): boolean {
  const lower = key.toLowerCase();
  if (/tokeniz/.test(lower)) return true;
  if (/^(?:is|has|can|should|use|get|set|check|validate|parse|format|mask|redact)[A-Z]/.test(key)) {
    return true;
  }
  if (/(?:^|_)(?:page|next_page|nextpage|continuation|cursor)_?token$/.test(lower)) return true;
  if (
    /(?:_|^)(?:paths?|files?|dirs?|urls?|uris?|hosts?|ports?|names?|types?|counts?|limits?|sizes?|len|lengths?|formats?|labels?|fields?|headers?|schemes?|prefix(?:es)?|suffix(?:es)?|versions?|modes?|enabled|disabled|ttl|expiry|expires|timeouts?|algos?|algorithms?|encodings?|issuers?|audiences?|scopes?|regions?|envs?|vars?)$/i.test(
      lower
    )
  ) {
    return true;
  }
  if (
    /(?:Paths?|Files?|Dirs?|Urls?|Uris?|Hosts?|Ports?|Names?|Types?|Counts?|Limits?|Sizes?|Lengths?|Formats?|Labels?|Fields?|Headers?|Schemes?|Prefix(?:es)?|Suffix(?:es)?|Versions?|Modes?|Enabled|Disabled|Ttl|Expiry|Expires|Timeouts?|Algorithms?|Encodings?|Issuers?|Audiences?|Scopes?|Regions?)$/.test(
      key
    )
  ) {
    return true;
  }
  return false;
}

const DATABASE_URI_SCHEME_RE =
  /^(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver):\/\//i;
const HAS_REDACTED_TAG_RE = /\[REDACTED:[a-z0-9-]+:/;
const REDACTED_TAG_RE = /\[REDACTED:[a-z0-9-]+:[^\]]*\]?/g;

function isValidGenericSecretValue(val: string, opts: ScanOptions): boolean {
  if (opts.exampleValues?.has(val)) return false;
  if (isObviouslyPlaceholder(val)) return false;
  if (isRepeatedCharacterNoise(val)) return false;
  if (/^https?:\/\//i.test(val)) return false;
  if (DATABASE_URI_SCHEME_RE.test(val)) return false;
  if (HAS_REDACTED_TAG_RE.test(val)) return false;
  if (/^\/[A-Za-z0-9._/-]+$/.test(val)) return false; // filesystem path
  if (/^[A-Za-z_]+(?:\.[A-Za-z_]+)+$/.test(val)) return false; // dotted code identifier (e.g. obj.prop)
  if (/^[a-z]+(?:[A-Z][a-z]+)+$/.test(val) || /^[A-Z][a-z]+(?:[A-Z][a-z]+)+$/.test(val)) {
    return false; // camelCase / PascalCase identifier with no digits or symbols
  }
  const classes = countCharClasses(val);
  const entropy = shannonEntropy(val);
  if (val.length < 12) {
    return classes >= 2 && entropy >= 2.85;
  }
  return classes >= 2 && entropy >= 3.1;
}

const SENSITIVE_KEY_NAME_RE =
  /^[A-Za-z0-9_]{0,64}(?:SECRET|TOKEN|API_KEY|APIKEY|PASSWORD|PASSWD|PRIVATE_KEY|AUTH_KEY|AUTH_TOKEN|CREDENTIAL|SIGNING_KEY|ACCESS_KEY|CLIENT_SECRET|WEBHOOK_SECRET|JWT_SECRET|ENCRYPTION_KEY|MASTER_KEY|SESSION_SECRET)[A-Za-z0-9_]{0,64}$/i;

const CLOUDFLARE_KEY_NAME_RE =
  /^(?:(?:CLOUDFLARE|CF)_(?:API_)?(?:TOKEN|KEY|SECRET)|cloudflare(?:Api)?(?:Token|Key|Secret))$/i;

function extractGroupSpan(
  match: RegExpExecArray,
  rule: InternalRule
): { value: string; start: number; end: number } | null {
  if (rule.secretGroup === 0) {
    const val = match[0];
    return { value: val, start: match.index, end: match.index + val.length };
  }

  let groupIdx = rule.secretGroup;
  if (rule.id === "env-high-entropy") {
    if (match[2] !== undefined) groupIdx = 2;
    else if (match[3] !== undefined) groupIdx = 3;
    else if (match[4] !== undefined) groupIdx = 4;
    else return null;
  }

  const targetValue = match[groupIdx];
  const pair = match.indices?.[groupIdx];
  if (!targetValue || !pair) return null;

  return {
    value: targetValue,
    start: pair[0],
    end: pair[1],
  };
}

function overlapsExisting(start: number, end: number, matches: readonly TextMatch[]): boolean {
  for (const existing of matches) {
    if (start < existing.end && end > existing.start) {
      return true;
    }
  }
  return false;
}

/**
 * Scan arbitrary text and return masked findings (NEVER returns raw secret values).
 */
export function scanText(text: string, options: ScanOptions = {}): TextMatch[] {
  if (!text) return [];
  const results: TextMatch[] = [];

  for (const rule of INTERNAL_RULES) {
    const re = new RegExp(rule.regex.source, rule.regex.flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      const span = extractGroupSpan(m, rule);
      if (!span) continue;

      if (overlapsExisting(span.start, span.end, results)) {
        continue;
      }

      if (rule.validate && !rule.validate(span.value, m[0], options, m)) {
        continue;
      }

      const masked = maskSecret(span.value, rule.id);
      results.push({
        ruleId: rule.id,
        ruleName: rule.name,
        provider: rule.provider,
        severity: rule.severity,
        rotationUrl: rule.rotationUrl,
        start: span.start,
        end: span.end,
        masked: masked.masked,
        fingerprint: masked.fingerprint,
        redactionTag: masked.redactionTag,
        suffixRevealed: masked.suffixRevealed,
      });
    }
  }

  results.sort((a, b) => a.start - b.start);
  return results;
}

/**
 * Redact all detected secrets in text using leakveil redaction tags.
 * Returns both the redacted text and masked match metadata (never raw secrets).
 */
export function redactText(
  text: string,
  options: ScanOptions = {}
): { redacted: string; matches: TextMatch[] } {
  const matches = scanText(text, options);
  if (matches.length === 0) {
    return { redacted: text, matches };
  }

  let cursor = 0;
  const parts: string[] = [];
  for (const match of matches) {
    if (match.start < cursor) continue;
    parts.push(text.slice(cursor, match.start));
    parts.push(match.redactionTag);
    cursor = match.end;
  }
  parts.push(text.slice(cursor));

  return {
    redacted: parts.join(""),
    matches,
  };
}

/**
 * Scan a structured key/value pair (such as a JSON object property in a transcript).
 * Runs standalone token rules first, then key-contextual rules (AWS secret, Cloudflare
 * token, generic high-entropy secret) when the value itself has no standalone match.
 */
export function scanKeyValue(
  key: string,
  value: string,
  options: ScanOptions = {}
): TextMatch[] {
  if (!value) return [];
  const standalone = scanText(value, options);
  if (standalone.length > 0) {
    return standalone;
  }

  let matchedRuleId: string | null = null;
  if (
    key === "AWS_SECRET_ACCESS_KEY" &&
    /^[A-Za-z0-9/+=]{40}$/.test(value) &&
    !options.exampleValues?.has(value) &&
    !isObviouslyPlaceholder(value) &&
    shannonEntropy(value) >= 3.2
  ) {
    matchedRuleId = "aws-secret-access-key";
  } else if (
    CLOUDFLARE_KEY_NAME_RE.test(key) &&
    /^[A-Za-z0-9_-]{32,64}$/.test(value) &&
    !options.exampleValues?.has(value) &&
    !isObviouslyPlaceholder(value) &&
    countCharClasses(value) >= 2 &&
    shannonEntropy(value) >= 3.0
  ) {
    matchedRuleId = "cloudflare-api-token";
  } else if (
    SENSITIVE_KEY_NAME_RE.test(key) &&
    !isNonSecretMetadataKey(key) &&
    value.length >= 8 &&
    value.length <= 256 &&
    !/[\s\r\n]/.test(value) &&
    isValidGenericSecretValue(value, options)
  ) {
    matchedRuleId = "env-high-entropy";
  }

  if (!matchedRuleId) return [];

  const meta = getRuleMeta(matchedRuleId);
  const masked = maskSecret(value, meta.id);
  return [
    {
      ruleId: meta.id,
      ruleName: meta.name,
      provider: meta.provider,
      severity: meta.severity,
      rotationUrl: meta.rotationUrl,
      start: 0,
      end: value.length,
      masked: masked.masked,
      fingerprint: masked.fingerprint,
      redactionTag: masked.redactionTag,
      suffixRevealed: masked.suffixRevealed,
    },
  ];
}

/**
 * Redact a structured key/value pair (such as a JSON object property in a transcript).
 */
export function redactKeyValue(
  key: string,
  value: string,
  options: ScanOptions = {}
): { redacted: string; matches: TextMatch[] } {
  const matches = scanKeyValue(key, value, options);
  if (matches.length === 0) {
    return { redacted: value, matches };
  }
  let cursor = 0;
  const parts: string[] = [];
  for (const match of matches) {
    if (match.start < cursor) continue;
    parts.push(value.slice(cursor, match.start));
    parts.push(match.redactionTag);
    cursor = match.end;
  }
  parts.push(value.slice(cursor));
  const redacted = parts.join("");

  // If a standalone token was embedded inside a single non-whitespace secret value under a
  // sensitive key and the unredacted remainder still looks like a high-entropy secret,
  // redact the entire value so no secret prefix/suffix remains exposed.
  if (
    SENSITIVE_KEY_NAME_RE.test(key) &&
    !isNonSecretMetadataKey(key) &&
    !/[\s\r\n]/.test(value) &&
    !DATABASE_URI_SCHEME_RE.test(value) &&
    value.length >= 8 &&
    value.length <= 256 &&
    HAS_REDACTED_TAG_RE.test(redacted)
  ) {
    const residual = redacted.replace(REDACTED_TAG_RE, "").trim();
    if (residual.length >= 8 && isValidGenericSecretValue(residual, options)) {
      const wholeMask = maskSecret(value, "env-high-entropy");
      return {
        redacted: wholeMask.redactionTag,
        matches,
      };
    }
  }

  return {
    redacted,
    matches,
  };
}

/**
 * Parse values from an .env.example / .env.sample / .env.template file to suppress
 * committed dummy placeholders during secret scanning.
 */
export function parseExampleValuesFromContent(content: string): Set<string> {
  const values = new Set<string>();
  const normalized = content.charCodeAt(0) === 0xfeff ? content.slice(1) : content;
  const lines = normalized.split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const cleaned = /^export\s+/.test(line) ? line.replace(/^export\s+/, "").trim() : line;
    const eq = cleaned.indexOf("=");
    if (eq <= 0) continue;
    let val = cleaned.slice(eq + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      val = val.slice(1, -1);
    } else {
      const commentMatch = /\s+#/.exec(val);
      if (commentMatch && commentMatch.index >= 0) {
        val = val.slice(0, commentMatch.index).trim();
      }
    }
    if (val.length > 0) {
      values.add(val);
      // Also extract embedded DB URI password from .env.example if present
      const dbMatch =
        /^(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver):\/\/[^:\s/@]*:([^\s/?#"'`\\]+)@[A-Za-z0-9._[\]-]+/i.exec(
          val
        );
      if (dbMatch?.[1]) {
        values.add(dbMatch[1]);
      }
    }
  }
  return values;
}

const EXAMPLE_FILENAMES = [
  ".env.example",
  ".env.sample",
  ".env.template",
  ".dev.vars.example",
];

export function loadExamplePlaceholders(
  searchDirs: readonly string[],
  explicitExampleFiles: readonly string[] = []
): Set<string> {
  const values = new Set<string>();
  const candidateFiles = new Set<string>();

  for (const file of explicitExampleFiles) {
    candidateFiles.add(path.resolve(file));
  }
  for (const dir of searchDirs) {
    for (const name of EXAMPLE_FILENAMES) {
      candidateFiles.add(path.join(path.resolve(dir), name));
    }
  }

  for (const filePath of candidateFiles) {
    try {
      const stat = fs.statSync(filePath);
      if (!stat.isFile() || stat.size > 1024 * 1024) continue;
      const content = fs.readFileSync(filePath, "utf8");
      for (const v of parseExampleValuesFromContent(content)) {
        values.add(v);
      }
    } catch {
      // Missing or unreadable example file is normal; ignore silently.
    }
  }

  return values;
}
