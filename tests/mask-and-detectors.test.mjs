import test from "node:test";
import assert from "node:assert/strict";
import {
  maskSecret,
  fingerprintSecret,
  scanText,
  redactText,
  parseExampleValuesFromContent,
} from "../dist/index.js";

// Dynamically assemble synthetic secrets so static secret scanners never false-positive.
const synthetic = {
  openaiProj: () => ["sk", "proj", "TestSynth9xK2mP7qR4vL8nW3zB6yC5dF1gH0j"].join("-"),
  openaiLegacy: () => ["sk", "SynthLegacy20CharsAbcT3BlbkFJSynthLegacy20CharsXyz"].join("-"),
  anthropic: () => ["sk", "ant", "api03", "TestSynthAnthropic8mN4pQ7rS2tU9vW3xY"].join("-"),
  google: () => ["AIza", "SyTestSynth9K2mP7qR4vL8nW3zB6yC5dF1"].join(""),
  githubPat: () => ["ghp", "TestSynthGitHub7aB2cD4eF6gH8iJ0kL2mN4oP"].join("_"),
  githubFine: () =>
    ["github", "pat", "11A2B3C4D5E6F7G8H9I0J1", "K2L3M4N5O6P7Q8R9S0T1U2V3W4X5Y6Z7"].join("_"),
  awsKey: () => ["AKIA", "SYNTH9K2MP7QR4VL"].join(""),
  awsSecret: () => ["wJalrXUt", "nFEMI/K7MDENG/bPxRfiCY", "SYNTH9K2MP"].join(""),
  cfToken: () => ["CfSynthToken9xK2mP7qR4vL8nW3zB6yC5dF1gH0"].join(""),
  stripeLive: () => ["sk", "live", "SynthStripe9xK2mP7qR4vL8nW3zB"].join("_"),
  stripeRestricted: () => ["rk", "live", "SynthStripeRestrict9xK2mP7qR4v"].join("_"),
  slackBot: () => ["xoxb", "123456789012", "987654321098", "SynthSlackToken9xK2m"].join("-"),
  pemBlock: () =>
    [
      ["-----BEGIN", "RSA PRIVATE KEY-----"].join(" "),
      "MIIEowIBAAKCAQEAsyntheticTestPayload9xK2mP7qR4vL8nW3zB6yC5dF1gH0",
      "kLmNoPqRsTuVwXyZ0123456789+/aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
      ["-----END", "RSA PRIVATE KEY-----"].join(" "),
    ].join("\n"),
};

test("maskSecret completely hides short secrets (< 20 chars) with zero characters and no SHA-256 fingerprint", () => {
  for (const shortVal of [
    "aB3$x9K2",
    "short14#Sec!9z",
    "19CharsSecret!aB3$9",
    "18CharsSecret!aB3$🔐", // 19 code points (20 UTF-16 code units) must still count as < 20
  ]) {
    assert.ok([...shortVal].length < 20);
    const res = maskSecret(shortVal, "env-high-entropy");
    assert.equal(res.masked, "****");
    assert.equal(res.suffixRevealed, false);
    assert.equal(res.fingerprint, "****");
    assert.equal(res.redactionTag, `[REDACTED:env-high-entropy:short]`);
    assert.ok(!res.fingerprint.includes("sha256:"));
    assert.ok(!res.redactionTag.includes("sha256:"));

    // Verify NO 2-char substring of the secret appears in masked or redactionTag
    for (let i = 0; i <= shortVal.length - 2; i++) {
      const slice = shortVal.slice(i, i + 2);
      assert.ok(
        !res.masked.includes(slice),
        `masked leaked substring "${slice}" from short secret`
      );
    }
  }
});

test("maskSecret reveals ONLY last 4 chars when length >= 20 and NEVER reveals prefix", () => {
  const exact20 = ["AbCdEfGhIj", "KlMnOpQr9Z"].join("");
  assert.equal(exact20.length, 20);
  const res = maskSecret(exact20, "openai-api-key");
  assert.equal(res.masked, "****Qr9Z");
  assert.equal(res.suffixRevealed, true);
  assert.ok(!res.masked.includes("AbCd"));
  assert.ok(!res.redactionTag.includes("AbCd"));
  assert.equal(res.fingerprint, fingerprintSecret(exact20));
});

test("maskSecret never reveals suffix or SHA-256 hash for multiline or PEM keys even when length >= 20", () => {
  const pem = synthetic.pemBlock();
  assert.ok(pem.length >= 100);
  const res = maskSecret(pem, "private-key-pem");
  assert.equal(res.masked, "****");
  assert.equal(res.fingerprint, "****");
  assert.equal(res.redactionTag, "[REDACTED:private-key-pem:short]");
  assert.equal(res.suffixRevealed, false);
  assert.ok(!res.redactionTag.includes("KEY-"));
  assert.ok(!res.redactionTag.includes("sha256:"));

  const multilineLong = "LineOneSecretValue12345\nLineTwoSecretValue67890";
  const multiRes = maskSecret(multilineLong, "env-high-entropy");
  assert.equal(multiRes.masked, "****");
  assert.equal(multiRes.fingerprint, "****");
  assert.equal(multiRes.redactionTag, "[REDACTED:env-high-entropy:short]");
  assert.equal(multiRes.suffixRevealed, false);

  const unicodeSepLong = "LineOneSecretValue12345\u2028LineTwoSecretValue67890";
  const uniRes = maskSecret(unicodeSepLong, "env-high-entropy");
  assert.equal(uniRes.masked, "****");
  assert.equal(uniRes.fingerprint, "****");
  assert.equal(uniRes.redactionTag, "[REDACTED:env-high-entropy:short]");
  assert.equal(uniRes.suffixRevealed, false);
});

test("detects all required provider and structured secret rules", () => {
  const dbPass = ["DbP@ss", "8mK2qR"].join(""); // 12 chars with '@' inside password!
  const shortEnvSecret = ["z9#Km", "4!pQ7", "vR2x"].join(""); // 14 chars (< 20)

  const corpus = [
    `OPENAI_API_KEY=${synthetic.openaiProj()}`,
    `LEGACY_OAI=${synthetic.openaiLegacy()}`,
    `ANTHROPIC_API_KEY=${synthetic.anthropic()}`,
    `GEMINI_API_KEY=${synthetic.google()}`,
    `GITHUB_TOKEN=${synthetic.githubPat()}`,
    `GH_FINE=${synthetic.githubFine()}`,
    `AWS_ACCESS_KEY_ID=${synthetic.awsKey()}`,
    `AWS_SECRET_ACCESS_KEY=${synthetic.awsSecret()}`,
    `CLOUDFLARE_API_TOKEN=${synthetic.cfToken()}`,
    `STRIPE_KEY=${synthetic.stripeLive()}`,
    `STRIPE_RESTRICTED=${synthetic.stripeRestricted()}`,
    `SLACK_BOT_TOKEN=${synthetic.slackBot()}`,
    `DATABASE_URL=postgres://admin:${dbPass}@db.internal:5432/prod`,
    `SUPER_LONG_VARIABLE_NAME_SECRET=${shortEnvSecret}`,
    synthetic.pemBlock(),
  ].join("\n");

  const matches = scanText(corpus);
  const rulesFound = new Set(matches.map((m) => m.ruleId));

  for (const expectedRule of [
    "openai-api-key",
    "anthropic-api-key",
    "google-api-key",
    "github-token",
    "aws-access-key",
    "aws-secret-access-key",
    "cloudflare-api-token",
    "stripe-live-key",
    "slack-token",
    "database-uri",
    "env-high-entropy",
    "private-key-pem",
  ]) {
    assert.ok(rulesFound.has(expectedRule), `Expected rule ${expectedRule} to match`);
  }

  // Verify short secrets (dbPass=12, shortEnvSecret=14) were masked strictly as ****
  const dbMatch = matches.find((m) => m.ruleId === "database-uri");
  assert.equal(dbMatch?.masked, "****");
  assert.equal(dbMatch?.suffixRevealed, false);

  const shortMatch = matches.find((m) => m.ruleId === "env-high-entropy");
  assert.equal(shortMatch?.masked, "****");
  assert.equal(shortMatch?.suffixRevealed, false);

  // Verify no overlap duplication for OPENAI_API_KEY=sk-proj-...
  const oaiMatches = matches.filter((m) => m.ruleId === "openai-api-key");
  assert.equal(oaiMatches.length, 2);

  // Verify redactText removes 100% of raw secrets and re-scanning returns 0 matches
  const { redacted } = redactText(corpus);
  for (const raw of [
    synthetic.openaiProj(),
    synthetic.anthropic(),
    synthetic.google(),
    synthetic.githubPat(),
    synthetic.awsKey(),
    synthetic.awsSecret(),
    synthetic.cfToken(),
    synthetic.stripeLive(),
    synthetic.slackBot(),
    dbPass,
    shortEnvSecret,
    "MIIEowIBAAKCAQEA",
  ]) {
    assert.ok(!redacted.includes(raw), `Redacted text still contained raw secret fragment`);
  }
  assert.equal(scanText(redacted).length, 0);
});

test(".env.example placeholder values suppress dummy-token noise while real secrets are still caught", () => {
  const dummyToken = ["ExampleDummyHighEntropy", "9xK2mP7qR4vL8nW3"].join("_");
  const realSecret = ["RealSecretHighEntropy", "7mN4pQ8rS2tU5vW9"].join("_");
  const exampleDbUri = ["postgres://", "user", ":", "ExampleDbP4ss9xK", "@localhost:5432/dev"].join(
    ""
  );

  const exampleContent = [`JWT_SECRET=${dummyToken}`, `DATABASE_URL=${exampleDbUri}`].join("\n");

  const exampleValues = parseExampleValuesFromContent(exampleContent);
  const text = [
    `JWT_SECRET=${dummyToken}`,
    `DATABASE_URL=${exampleDbUri}`,
    `SESSION_SECRET=${realSecret}`,
  ].join("\n");

  const matches = scanText(text, { exampleValues });
  assert.equal(matches.length, 1);
  assert.equal(matches[0]?.ruleId, "env-high-entropy");
  assert.equal(matches[0]?.fingerprint, fingerprintSecret(realSecret));
});

test("does not false-positive on git SHAs, normal URLs, or placeholder passwords", () => {
  const cleanText = [
    "commit a1b2c3d4e5f678901234567890abcdef12345678",
    "DATABASE_URL=postgres://postgres:password@localhost:5432/app",
    "DATABASE_SECRET=postgres://admin:password@localhost:5432/prod",
    "REDIS_URL=redis://cache.internal:6379?email=ops@example.com",
    "API_URL=https://api.example.com/v1/health",
    "APP_SECRET=your_secret_here",
    "TOKEN_PATH=/usr/local/share/tokens/config",
    "AUTH_SECRET=${RUNTIME_SECRET}",
    '{"tokenizer":"cl100k_base","nextPageToken":"ChEK9xK2mP7qR4vL8nW3","SECRET_NAME":"prod-App-Key1"}',
  ].join("\n");

  assert.deepEqual(scanText(cleanText), []);

  // Redaction of sensitive keys holding DB URIs or embedded provider tokens must be idempotent
  const dbSecret = `DATABASE_SECRET=postgres://admin:${["RealP4ss", "9xK2"].join("")}@db.internal:5432/prod`;
  const authEmbedded = `AUTH_TOKEN=token=${synthetic.openaiProj()}`;
  for (const sample of [dbSecret, authEmbedded]) {
    const pass1 = redactText(sample);
    assert.equal(pass1.matches.length, 1);
    assert.deepEqual(scanText(pass1.redacted), []);
    assert.ok(!pass1.redacted.includes("]]"), `Redaction tag corrupted: ${pass1.redacted}`);
  }
});

test("handles trailing hyphens in provider keys, bare env keys, JSON provider keys, DB URI edge cases, and CRLF/bare PEM", () => {
  // Trailing hyphen in 39-char Google key & OpenAI key must NOT be missed or truncated
  const googleTrailingHyphen = ["AIza", "SyTestSynth9K2mP7qR4vL8nW3zB6yC5dF-"].join("");
  const openaiTrailingHyphen = ["sk", "proj", "TestSynth9xK2mP7qR4vL8nW3zB6yC5dF1-"].join("-");
  const gMatches = scanText(`key="${googleTrailingHyphen}"`);
  assert.equal(gMatches.length, 1);
  assert.equal(gMatches[0]?.end - gMatches[0]?.start, googleTrailingHyphen.length);
  assert.equal(gMatches[0]?.fingerprint, fingerprintSecret(googleTrailingHyphen));

  const oMatches = scanText(`key="${openaiTrailingHyphen}"`);
  assert.equal(oMatches.length, 1);
  assert.equal(oMatches[0]?.end - oMatches[0]?.start, openaiTrailingHyphen.length);
  assert.equal(oMatches[0]?.fingerprint, fingerprintSecret(openaiTrailingHyphen));

  // Bare sensitive env keys, JSON arrays, semicolons, and quoted JSON AWS/CF keys
  const shortVal = ["x9K!mP", "2$vL8qR5nW"].join("");
  for (const key of ["API_KEY", "SECRET", "PASSWORD", "TOKEN", "PRIVATE_KEY"]) {
    const m = scanText(`${key}=${shortVal}`);
    assert.equal(m.length, 1, `Expected bare key ${key}=... to be detected`);
    assert.equal(m[0]?.masked, "****");
  }
  assert.equal(scanText(`["API_SECRET=${shortVal}"]`).length, 1);
  assert.equal(scanText(`a=1;API_SECRET=${shortVal}`).length, 1);

  const awsJson = JSON.stringify({ AWS_SECRET_ACCESS_KEY: synthetic.awsSecret() });
  assert.equal(scanText(awsJson)[0]?.ruleId, "aws-secret-access-key");
  const cfJson = JSON.stringify({ CLOUDFLARE_API_TOKEN: synthetic.cfToken() });
  assert.equal(scanText(cfJson)[0]?.ruleId, "cloudflare-api-token");

  // Database URI: empty-username Redis, amqps, and @ inside query params
  const redisPass = ["RedP4ss", "9xK2mQ"].join("");
  const amqpPass = ["MqP4ss", "9xK2mQ"].join("");
  const pgPass = ["RealP4ss", "9xK2"].join("");
  assert.equal(scanText(`redis://:${redisPass}@cache.internal:6379/0`)[0]?.ruleId, "database-uri");
  assert.equal(scanText(`amqps://mq:${amqpPass}@broker.internal:5671/app`)[0]?.ruleId, "database-uri");
  const pgRedacted = redactText(`postgres://admin:${pgPass}@db.internal:5432?email=ops@example.com`);
  assert.equal(pgRedacted.matches.length, 1);
  assert.equal(pgRedacted.matches[0]?.masked, "****");
  assert.match(pgRedacted.redacted, /@db\.internal:5432\?email=ops@example\.com$/);
  assert.ok(!pgRedacted.redacted.includes(pgPass));

  // PEM: JSON-escaped \r\n block and bare header
  const crlfPemJson = JSON.stringify({
    k: synthetic.pemBlock().replaceAll("\n", "\r\n"),
  });
  assert.equal(scanText(crlfPemJson)[0]?.ruleId, "private-key-pem");
  const barePemHeader = ["-----BEGIN", "RSA PRIVATE KEY-----"].join(" ");
  assert.equal(scanText(barePemHeader)[0]?.ruleId, "private-key-pem");

  // BOM + tab comment + empty-username Redis in .env.example
  const exRedisPass = ["ExampleRed", "P4ss9x"].join("");
  const exVals = parseExampleValuesFromContent(
    `\uFEFFREDIS_URL=redis://:${exRedisPass}@localhost:6379/0\t# local redis\n`
  );
  assert.ok(exVals.has(exRedisPass));
});
