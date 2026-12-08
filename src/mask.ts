import { createHash } from "node:crypto";
import type { MaskedSecret } from "./types.js";

/**
 * Minimum secret character length required before revealing the last 4 characters.
 * Any secret shorter than 20 characters MUST be fully masked as `****` with zero
 * characters of the raw value exposed.
 */
export const MIN_SUFFIX_LENGTH = 20;

/**
 * Compute an 8-hex-character SHA-256 fingerprint for correlation without exposure.
 * Only invoke for high-entropy secrets of length >= MIN_SUFFIX_LENGTH (enforced by maskSecret).
 */
export function fingerprintSecret(rawSecret: string): string {
  const hex = createHash("sha256").update(rawSecret, "utf8").digest("hex").slice(0, 8);
  return `sha256:${hex}`;
}

/**
 * Mask a detected secret strictly according to the leakveil safety contract:
 * - NEVER reveal prefix or prefix+suffix.
 * - For secrets shorter than 20 code points (or multiline / PEM blocks), emit `****`
 *   with NO unsalted SHA-256 fingerprint (preventing offline dictionary attacks against
 *   short passwords) and use `[REDACTED:<rule>:short]` as the redaction tag.
 * - For single-line secrets of length >= 20, show `****` + last 4 characters
 *   plus the 8-hex SHA-256 fingerprint (`sha256:<8hex>`).
 */
export function maskSecret(rawSecret: string, ruleId: string): MaskedSecret {
  const codePoints = [...rawSecret];
  const isMultiline = /[\r\n\u2028\u2029]/.test(rawSecret);
  const isPem = ruleId === "private-key-pem";

  if (codePoints.length < MIN_SUFFIX_LENGTH || isMultiline || isPem) {
    return {
      ruleId,
      masked: "****",
      fingerprint: "****",
      redactionTag: `[REDACTED:${ruleId}:short]`,
      suffixRevealed: false,
    };
  }

  const fingerprint = fingerprintSecret(rawSecret);
  const last4 = codePoints.slice(-4).join("");
  if (/\s/.test(last4)) {
    return {
      ruleId,
      masked: "****",
      fingerprint,
      redactionTag: `[REDACTED:${ruleId}:****:${fingerprint}]`,
      suffixRevealed: false,
    };
  }

  const masked = `****${last4}`;
  return {
    ruleId,
    masked,
    fingerprint,
    redactionTag: `[REDACTED:${ruleId}:${masked}:${fingerprint}]`,
    suffixRevealed: true,
  };
}
