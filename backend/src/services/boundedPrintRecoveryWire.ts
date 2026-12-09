import { z } from "zod";
import {
  legacyClearanceDigest, legacyClearanceGeneration, legacyClearanceObligations, legacyClearanceProfile,
  legacyClearanceScope,
} from "./legacyPrintClearanceWire";
import { verifyPrinterAgentPayloadSignature } from "./printerAgentSigningService";
import { recoveryWireBytes } from "./printRecoveryWire";

const domain = <T extends string>(kind: T) => z.literal(`mscqr.print.bounded-recovery-${kind}.v1` as const);
const id = z.string().uuid().regex(/^[0-9a-f-]+$/);
const sha = z.string().regex(/^[a-f0-9]{64}$/);
const source = z.string().regex(/^[a-f0-9]{40}$/);
const utc = z.string().datetime({ precision: 3 }).refine(value => new Date(value).toISOString() === value);
const encodedBytes = (size: number) => z.string().regex(/^[A-Za-z0-9_-]+$/).refine(value => {
  const bytes = Buffer.from(value, "base64url");
  return bytes.length === size && bytes.toString("base64url") === value;
});
const nonce = encodedBytes(32);
const generation = legacyClearanceGeneration;
const zeros = z.tuple([z.literal(0), z.literal(0), z.literal(0)]);
const readback = z.tuple([utc, z.boolean(), zeros, z.literal(0), sha]);
const disposition = z.tuple([id, id, sha, z.enum(["HOST_TRANSFER_COMPLETED", "HOST_CANCELLATION_DRAINED"]), sha, utc]);

export const boundedRecoveryProfile = z.tuple([domain("profile"), legacyClearanceProfile]);
export const boundedRecoveryCapability = z.tuple([domain("capability"), id, z.string().min(1).max(240),
  z.string().min(1).max(240), id, id, sha, source, nonce, utc]);
export const boundedRecoveryChallenge = z.tuple([domain("challenge"), id, id, legacyClearanceScope, generation, sha, sha, nonce, utc, utc, id]);
export const boundedRecoveryRelease = z.tuple([domain("release"), id, legacyClearanceScope, generation, generation, sha, sha, sha, sha, utc])
  .refine(release => BigInt(release[4]) === BigInt(release[3]) + 1n);
export const boundedRecoveryActivation = z.tuple([domain("activation"), sha, id, id, id, generation, sha, nonce, utc, sha, readback]);
export const boundedRecoveryActivated = z.tuple([domain("activated"), sha, id, generation]);

const coverage = z.tuple([domain("journal"), sha, z.array(z.tuple([id, id, sha, utc])).min(1).max(128)]);
const evidence = z.tuple([domain("evidence"), sha, sha, sha, sha, id, generation,
  sha, utc, utc, sha, z.array(disposition).min(1).max(128), readback, readback]);
const statement = z.tuple([domain("proof"), sha, sha, sha, sha, utc]);
const envelope = z.tuple([statement, coverage, evidence, encodedBytes(64)]);
const equal = (left: readonly unknown[], right: readonly unknown[]) => recoveryWireBytes(left).equals(recoveryWireBytes(right));
const at = Date.parse;
const fresh = (value: string, now: Date) => +now - at(value) >= 0 && +now - at(value) <= 30_000;
const signatureValid = (value: readonly unknown[], signed: string, publicKeyPem: string) =>
  verifyPrinterAgentPayloadSignature({ publicKeyPem, signature: signed, payload: recoveryWireBytes(value).toString("utf8") });

type Profile = z.infer<typeof boundedRecoveryProfile>;
type Challenge = z.infer<typeof boundedRecoveryChallenge>;

export function verifyBoundedRecoveryCapability(input: unknown, signed: string, context: {
  profile: Profile; agentId: string; deviceFingerprint: string; currentAgentSessionId: string; publicKeyPem: string; now: Date;
}) {
  const message = boundedRecoveryCapability.parse(input);
  const profile = boundedRecoveryProfile.parse(context.profile);
  const [, base] = profile;
  if (!equal(message.slice(1, 8), [base[2], context.agentId, context.deviceFingerprint, base[3], context.currentAgentSessionId,
    legacyClearanceDigest(profile), base[6]]) || !fresh(message[9], context.now) ||
    !(at(base[8]) <= +context.now && +context.now < at(base[9])) ||
    !signatureValid(message, encodedBytes(64).parse(signed), context.publicKeyPem)) throw new Error("BOUNDED_CAPABILITY_BINDING");
  return message;
}

export function verifyBoundedRecoveryProof(encoded: string, context: {
  profile: Profile; obligations: z.infer<typeof legacyClearanceObligations>; challenge: Challenge;
  currentAgentSessionId: string; operatorRequestId: string; publicKeyPem: string; now: Date;
}) {
  if (encoded.length > 87_382 || !/^[A-Za-z0-9_-]+$/.test(encoded)) throw new Error("CANONICAL_BYTES");
  const bytes = Buffer.from(encoded, "base64url");
  if (bytes.length > 64 * 1024 || bytes.toString("base64url") !== encoded) throw new Error("CANONICAL_BYTES");
  const parsed = envelope.parse(JSON.parse(bytes.toString("utf8")));
  if (!recoveryWireBytes(parsed).equals(bytes)) throw new Error("CANONICAL_BYTES");
  const [proof, journal, observed, signed] = parsed;
  if (!signatureValid(proof, signed, context.publicKeyPem)) throw new Error("INVALID_SIGNATURE");
  const profile = boundedRecoveryProfile.parse(context.profile);
  const [, base] = profile;
  const obligations = legacyClearanceObligations.parse(context.obligations);
  const [, scope, fenced, attempts] = obligations;
  const challenge = boundedRecoveryChallenge.parse(context.challenge);
  const [, , session, challengeScope, challengeGeneration, profileHash, obligationHash, , issued, expires, operatorRequestId] = challenge;
  const [, challengeHash, observedObligations, journalHash, observedProfile, request, observedGeneration,
    , barrierAt, drainedAt, , rows, paused, ready] = observed;
  if (!equal(scope, challengeScope) || !equal([scope[2], scope[5], scope[6]], base.slice(2, 5)) ||
      session !== context.currentAgentSessionId || challengeGeneration !== fenced || observedGeneration !== fenced ||
      request !== operatorRequestId || request !== context.operatorRequestId) throw new Error("BOUNDED_SCOPE");
  if (challengeHash !== legacyClearanceDigest(challenge) || profileHash !== legacyClearanceDigest(profile) ||
      observedProfile !== profileHash || obligationHash !== legacyClearanceDigest(obligations) ||
      observedObligations !== obligationHash || journal[1] !== obligationHash || legacyClearanceDigest(journal) !== journalHash ||
      !equal(proof.slice(1), [challengeHash, obligationHash, journalHash, legacyClearanceDigest(observed), ready[0]]))
    throw new Error("BOUNDED_DIGESTS");
  if (!(at(base[8]) <= at(issued) && at(issued) <= at(barrierAt) &&
      at(barrierAt) <= at(drainedAt) && at(drainedAt) <= at(paused[0]) && at(paused[0]) < at(ready[0]) &&
      +context.now < at(expires) && +context.now < at(base[9]) &&
      at(expires) - at(issued) <= 120_000 && fresh(ready[0], context.now)))
    throw new Error("BOUNDED_FRESHNESS");
  const deviceHash = legacyClearanceDigest(base[5]);
  if (!paused[1] || ready[1] || paused[4] !== deviceHash || ready[4] !== deviceHash) throw new Error("BOUNDED_DEVICE_STATUS");
  if (rows.length !== attempts.length || journal[2].length !== attempts.length ||
      !attempts.some(attempt => attempt[8] === null)) throw new Error("BOUNDED_COVERAGE");
  let previous = "";
  const evidenceDigests = new Set<string>();
  for (const [index, attempt] of attempts.entries()) {
    const [item, attemptId, , payloadHash, originalGeneration, issuedAt, dispatchedAt, ackedAt] = attempt;
    const [journalItem, journalAttempt, , reservedAt] = journal[2][index];
    const [observedItem, observedAttempt, observedPayload, , evidenceHash, accountedAt] = rows[index];
    const key = item + attemptId;
    if (previous >= key || journalItem !== item || journalAttempt !== attemptId ||
        observedItem !== item || observedAttempt !== attemptId || observedPayload !== payloadHash ||
        evidenceDigests.has(evidenceHash) || at(reservedAt) > at(dispatchedAt) ||
        !(at(issuedAt) <= at(dispatchedAt) && at(dispatchedAt) <= at(ackedAt) &&
          at(dispatchedAt) <= at(accountedAt) && at(accountedAt) <= at(paused[0])) ||
        (originalGeneration !== null && BigInt(originalGeneration) > BigInt(fenced)))
      throw new Error("BOUNDED_COVERAGE");
    previous = key;
    evidenceDigests.add(evidenceHash);
  }
  return { coverage: journal, evidence: observed, envelopeSha256: legacyClearanceDigest(parsed) };
}

export function verifyBoundedRecoveryActivation(input: unknown, signed: string, context: {
  release: z.infer<typeof boundedRecoveryRelease>; currentAgentSessionId: string;
  fenceSha256: string; deviceSha256: string; publicKeyPem: string; now: Date;
}) {
  const release = boundedRecoveryRelease.parse(context.release);
  const message = boundedRecoveryActivation.parse(input);
  if (!equal(message.slice(1, 6), [legacyClearanceDigest(release), release[2][2], release[2][5],
      context.currentAgentSessionId, release[4]]) || message[9] !== context.fenceSha256 || message[10][1] || message[10][4] !== context.deviceSha256 ||
      !(at(release[9]) <= at(message[10][0]) && at(message[10][0]) <= at(message[8])) ||
      !fresh(message[10][0], context.now) || !fresh(message[8], context.now) ||
      !signatureValid(message, encodedBytes(64).parse(signed), context.publicKeyPem)) throw new Error("BOUNDED_ACTIVATION_BINDING");
  return message;
}
