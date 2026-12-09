import { createHash } from "node:crypto";
import { z } from "zod";
import { verifyPrinterAgentPayloadSignature } from "./printerAgentSigningService";
import { recoveryWireBytes } from "./printRecoveryWire";

const domain = <T extends string>(name: T) => z.literal(`mscqr.print.legacy-clearance-${name}.v1` as const);
const id = z.string().uuid().regex(/^[0-9a-f-]+$/);
const text = z.string().min(1).regex(/^[^\u0000-\u001f\u007f]+$/u)
  .refine(value => value.trim() === value && Buffer.byteLength(value) <= 240);
const sha = z.string().regex(/^[a-f0-9]{64}$/);
const sourceSha = z.string().regex(/^[a-f0-9]{40}$/);
export const legacyClearanceGeneration = z.string().regex(/^(0|[1-9][0-9]{0,17})$/);
const utc = z.string().datetime({ precision: 3 })
  .refine(value => Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value);
const base64url = (size: number) => z.string().regex(/^[A-Za-z0-9_-]+$/).refine(value => {
  const bytes = Buffer.from(value, "base64url");
  return bytes.length === size && bytes.toString("base64url") === value;
});
const nonce = base64url(32);
const signature = base64url(64);
export const legacyClearanceScope = z.tuple([id, id, id, text, text, id, text, id, id]);
const device = z.tuple([text, z.literal("ZT410-300dpi"), z.literal("USB001"), text, text, z.literal("ZEBRA_LINK_OS_USB_DRIVER")]);
const spoolIdentity = z.tuple([text, text, utc]);
const attempt = z.tuple([id, id, id, sha, legacyClearanceGeneration.nullable(), utc, utc, utc, spoolIdentity.nullable(), sha]);
const count = z.number().int().min(0).max(2147483647);
const status = z.tuple([z.boolean(), count, count, count]);
const journalRow = z.tuple([id, id, z.string().regex(/^[a-f0-9]{64}\.json$/), sha, utc]);
const spoolResult = z.tuple([id, id, text, text, utc, z.enum(["CANCELLED", "ALREADY_TERMINAL"])]);

export const legacyClearanceProfile = z.tuple([domain("profile"), id, id, id, text, device, sourceSha, sha, utc, utc]);
export const legacyClearanceCapability = z.tuple([domain("capability"), id, text, text, id, id, sha, sourceSha, nonce, utc]);
export const legacyClearanceObligations = z.tuple([domain("obligations"), legacyClearanceScope, legacyClearanceGeneration, z.array(attempt).min(1).max(128)]);
export const legacyClearanceChallenge = z.tuple([domain("challenge"), id, id, legacyClearanceScope, legacyClearanceGeneration, sha, sha, nonce, utc, utc]);
const journal = z.tuple([domain("journal"), sha, z.array(journalRow).min(1).max(128)]);
const native = z.tuple([domain("native"), sha, sha, sha, sha, device, legacyClearanceGeneration, sha, utc, utc, sha, utc, utc, utc,
  z.array(spoolResult).max(128), status, status, status]);
const proof = z.tuple([domain("proof"), sha, sha, sha, sha, utc]);
const envelope = z.tuple([proof, journal, native, signature]);
export const legacyClearanceRelease = z.tuple([domain("release"), id, legacyClearanceScope, legacyClearanceGeneration, legacyClearanceGeneration, sha, sha, sha, sha, utc])
  .refine(release => BigInt(release[4]) === BigInt(release[3]) + 1n);
export const legacyClearanceActivation = z.tuple([domain("activation"), sha, id, id, id, legacyClearanceGeneration, sha, nonce, utc]);
export const legacyClearanceActivated = z.tuple([domain("activated"), sha, id, legacyClearanceGeneration]);

export const legacyClearanceDigest = (value: readonly unknown[]) =>
  createHash("sha256").update(recoveryWireBytes(value)).digest("hex");
const equal = (a: readonly unknown[], b: readonly unknown[]) => recoveryWireBytes(a).equals(recoveryWireBytes(b));
const validSignature = (statement: readonly unknown[], signed: string, publicKeyPem: string) =>
  verifyPrinterAgentPayloadSignature({ publicKeyPem, payload: recoveryWireBytes(statement).toString("utf8"), signature: signed });
const at = Date.parse;
const validSessionTime = (timestamp: string, now: Date) => {
  const age = now.getTime() - at(timestamp);
  return age >= -5000 && age <= 120_000;
};

type TrustedContext = {
  profile: z.infer<typeof legacyClearanceProfile>;
  obligations: z.infer<typeof legacyClearanceObligations>;
  challenge: z.infer<typeof legacyClearanceChallenge>;
  currentAgentSessionId: string;
  publicKeyPem: string;
  now: Date;
};

// Shape and cryptographic checks only. The transaction must independently authenticate
// the session, qualify the device/build, re-resolve the obligations, and consume the challenge.
export const verifyLegacyClearanceProof = (encoded: string, context: TrustedContext) => {
  if (encoded.length > Math.ceil(64 * 1024 * 4 / 3) || !/^[A-Za-z0-9_-]+$/.test(encoded)) throw new Error("CANONICAL_BYTES");
  const bytes = Buffer.from(encoded, "base64url");
  if (bytes.length > 64 * 1024 || bytes.toString("base64url") !== encoded) throw new Error("CANONICAL_BYTES");
  const parsed = envelope.parse(JSON.parse(bytes.toString("utf8")));
  if (!recoveryWireBytes(parsed).equals(bytes)) throw new Error("CANONICAL_BYTES");
  const [statement, coverage, evidence, signed] = parsed;
  if (!validSignature(statement, signed, context.publicKeyPem)) throw new Error("INVALID_SIGNATURE");

  const approved = legacyClearanceProfile.parse(context.profile);
  const obligations = legacyClearanceObligations.parse(context.obligations);
  const challenge = legacyClearanceChallenge.parse(context.challenge);
  const [, target, fencedGeneration, attempts] = obligations;
  const [, , sessionId, challengeScope, challengeGeneration, profileHash, obligationHash, , issuedAt, expiresAt] = challenge;
  const [, challengeHash, evidenceObligations, coverageHash, evidenceProfile, observedDevice, observedGeneration,
    , establishedAt, drainedAt, , exclusiveFrom, startedAt, observedAt, spool, before, paused, resumed] = evidence;

  if (sessionId !== context.currentAgentSessionId || !equal(target, challengeScope) ||
      challengeGeneration !== fencedGeneration || observedGeneration !== fencedGeneration ||
      approved[2] !== target[2] || approved[3] !== target[5] || approved[4] !== target[6] ||
      !equal(observedDevice, approved[5])) throw new Error("DEVICE_BINDING");
  if (profileHash !== legacyClearanceDigest(approved) || profileHash !== evidenceProfile ||
      obligationHash !== legacyClearanceDigest(obligations) || obligationHash !== evidenceObligations ||
      coverage[1] !== obligationHash || coverageHash !== legacyClearanceDigest(coverage) ||
      challengeHash !== legacyClearanceDigest(challenge) || statement[1] !== challengeHash ||
      statement[2] !== obligationHash || statement[3] !== coverageHash ||
      statement[4] !== legacyClearanceDigest(evidence) || statement[5] !== observedAt) throw new Error("DIGEST_BINDING");
  const now = context.now.getTime();
  if (!(at(approved[8]) <= at(issuedAt) && now < at(approved[9]) &&
      at(issuedAt) <= at(establishedAt) && at(establishedAt) <= at(drainedAt) &&
      at(drainedAt) <= at(startedAt) && at(exclusiveFrom) <= at(startedAt) &&
      at(startedAt) <= at(observedAt) && at(observedAt) <= now && now < at(expiresAt) &&
      at(expiresAt) - at(issuedAt) <= 120_000)) throw new Error("TIME_WINDOW");
  if (!before[0] || !equal(paused, [true, 0, 0, 0]) || !equal(resumed, [false, 0, 0, 0])) throw new Error("DEVICE_STATUS");

  const rows = coverage[2];
  if (rows.length !== attempts.length || !attempts.some(attempt => attempt[8] === null)) throw new Error("JOURNAL_COVERAGE");
  let spoolIndex = 0;
  const usedSpoolReferences = new Set<string>();
  let lastKey = "";
  const refPrefix = `winspool-id:${target[6]}:`;
  for (let index = 0; index < attempts.length; index++) {
    const [item, attemptId, , , originalGeneration, issued, dispatched, acked, ref] = attempts[index];
    const key = item + attemptId;
    const filename = legacyClearanceDigest(["v3", target[7], item, attemptId]) + ".json";
    const [journalItem, journalAttempt, journalFilename, , reserved] = rows[index];
    if (key <= lastKey || journalItem !== item || journalAttempt !== attemptId || journalFilename !== filename ||
        at(reserved) > at(dispatched) || !(at(issued) <= at(dispatched) && at(dispatched) <= at(acked)) ||
        (originalGeneration !== null && BigInt(originalGeneration) > BigInt(fencedGeneration))) throw new Error("JOURNAL_COVERAGE");
    lastKey = key;
    if (ref) {
      if (!ref[0].startsWith(refPrefix) || !/^[1-9][0-9]{0,9}$/.test(ref[0].slice(refPrefix.length)) ||
          usedSpoolReferences.has(ref[0])) throw new Error("SPOOL_COVERAGE");
      usedSpoolReferences.add(ref[0]);
      const row = spool[spoolIndex++];
      if (!row || !equal(row.slice(0, 5), [item, attemptId, ...ref])) throw new Error("SPOOL_COVERAGE");
    }
  }
  if (spool.length !== spoolIndex) throw new Error("SPOOL_COVERAGE");
  return { statement, coverage, evidence, envelopeSha256: legacyClearanceDigest(parsed) };
};

export const verifyLegacyClearanceCapability = (input: unknown, signed: string, expected: {
  profile: z.infer<typeof legacyClearanceProfile>;
  agentId: string; deviceFingerprint: string; currentAgentSessionId: string; admittedConnectorSourceSha: string;
  publicKeyPem: string; now: Date;
}) => {
  const statement = legacyClearanceCapability.parse(input);
  const profile = legacyClearanceProfile.parse(expected.profile);
  if (!equal(statement.slice(1, 8), [profile[2], expected.agentId, expected.deviceFingerprint, profile[3],
      expected.currentAgentSessionId, legacyClearanceDigest(profile), profile[6]]) ||
      profile[6] !== expected.admittedConnectorSourceSha ||
      !(at(profile[8]) <= expected.now.getTime() && expected.now.getTime() < at(profile[9])) ||
      !validSessionTime(statement[9], expected.now) ||
      !validSignature(statement, signature.parse(signed), expected.publicKeyPem)) throw new Error("CAPABILITY_BINDING");
  return statement;
};

export const verifyLegacyClearanceActivation = (input: unknown, signed: string, expected: {
  release: z.infer<typeof legacyClearanceRelease>; currentAgentSessionId: string; publicKeyPem: string; now: Date;
}) => {
  const release = legacyClearanceRelease.parse(expected.release);
  const statement = legacyClearanceActivation.parse(input);
  if (!equal(statement.slice(1, 6), [legacyClearanceDigest(release), release[2][2], release[2][5],
      expected.currentAgentSessionId, release[4]]) || at(statement[8]) < at(release[9]) ||
      !validSessionTime(statement[8], expected.now) ||
      !validSignature(statement, signature.parse(signed), expected.publicKeyPem)) throw new Error("ACTIVATION_BINDING");
  return statement;
};
