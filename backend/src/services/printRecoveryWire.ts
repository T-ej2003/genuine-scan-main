import { createHash } from "node:crypto";
import { z } from "zod";

export const windowsSpoolWork = z.object({
  jobRef: z.string().min(1).max(240),
  documentName: z.literal("MSCQR Label").optional(),
  submittedAt: z.string().datetime({ precision: 3 }).optional(),
}).strict().refine(work => (work.documentName === undefined) === (work.submittedAt === undefined));
import { verifyPrinterAgentPayloadSignature } from "./printerAgentSigningService";

const uuid = z.string().uuid();
const text = z.string().min(1).max(240).regex(/^[^\u0000-\u001f\u007f]+$/);
const digest = z.string().regex(/^[a-f0-9]{64}$/);
const nonce = z.string().regex(/^[A-Za-z0-9_-]{43}$/);
const signature = z.string().min(16).max(4096).regex(/^[A-Za-z0-9_-]+$/);
const utc = z.string().datetime({ precision: 3 });
const generation = z.string().regex(/^(0|[1-9][0-9]{0,17})$/);
const binding = [uuid, text, text, uuid] as const;
export const completionReceipt = z.tuple([
  z.literal("mscqr.print.completion-receipt.v1"),
  ...binding, uuid, uuid, uuid, uuid, uuid, digest, text,
  z.literal("zt410.linkos.hv.v1"), digest, utc,
]);
export const completionEvidence = z.tuple([
  z.literal("zt410.linkos.hv.v1"), text, z.literal("USB001"), text, text,
  text, digest, utc,
]);
export const quiescenceStatement = z.tuple([
  z.literal("mscqr.print.quiescence.v1"),
  ...binding, generation, uuid, nonce, utc, utc,
  z.literal("zt410.linkos.stop.v1"), digest,
]);
const hostStatus = z.tuple([z.boolean(), z.number().int().nonnegative(), z.number().int().nonnegative(), z.number().int().nonnegative()]);
export const quiescenceEvidence = z.tuple([
  z.literal("zt410.linkos.stop.v1"), text, z.literal("USB001"), text, text, utc,
  z.array(z.tuple([text, z.enum(["cancelled", "already-terminal"])])).max(128),
  hostStatus, hostStatus, hostStatus,
]);
export const generationRelease = z.tuple([
  z.literal("mscqr.print.generation-release.v1"),
  ...binding, generation, uuid, digest, generation,
]).refine((value) => BigInt(value[8]) === BigInt(value[5]) + 1n);
export const receiptDelivery = z.tuple([
  z.literal("mscqr.print.receipt-delivery.v1"),
  ...binding, uuid, uuid, nonce, utc, digest,
]);
const completionEnvelope = z.tuple([completionReceipt, completionEvidence, signature]);
const quiescenceEnvelope = z.tuple([quiescenceStatement, quiescenceEvidence, signature]);

export const recoveryWireBytes = (value: readonly unknown[]) => Buffer.from(JSON.stringify(value), "utf8");
const sha256 = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");

function parseEnvelope<T>(bytes: Buffer, schema: z.ZodType<T>): T {
  if (bytes.length > 64 * 1024) throw new Error("Recovery evidence exceeds the wire limit.");
  const data = schema.parse(JSON.parse(bytes.toString("utf8")));
  if (!recoveryWireBytes(data as readonly unknown[]).equals(bytes)) throw new Error("Noncanonical recovery evidence.");
  return data;
}

type RegisteredRecoveryDevice = {
  serial: string;
  firmware: string;
  driverVersion: string;
};

export type OriginalCompletionBinding = readonly [
  registrationId: string, agentId: string, deviceFingerprint: string, printerId: string, printJobId: string,
  originalSessionId: string, printItemId: string, qrIdentity: string, originalAttemptId: string,
  payloadHash: string, deviceJobRef: string,
];

export const verifyCompletionEnvelope = (
  bytes: Buffer, publicKeyPem: string, device: RegisteredRecoveryDevice,
  original: OriginalCompletionBinding, expectedTokenHash: string,
) => {
  const [receipt, evidence, signed] = parseEnvelope(bytes, completionEnvelope);
  if (original.some((field, index) => receipt[index + 1] !== field) ||
      receipt[12] !== evidence[0] || receipt[13] !== sha256(recoveryWireBytes(evidence)) ||
      receipt[14] !== evidence[7] || receipt[11] !== evidence[5] || evidence[6] !== expectedTokenHash ||
      evidence[1] !== device.serial || evidence[3] !== device.firmware || evidence[4] !== device.driverVersion ||
      !verifyPrinterAgentPayloadSignature({ publicKeyPem, payload: recoveryWireBytes(receipt).toString("utf8"), signature: signed })) {
    throw new Error("Completion evidence does not match the signed receipt.");
  }
  return { receipt, evidence, receiptEnvelopeDigest: sha256(bytes) };
};

export type QuiescenceChallengeBinding = readonly [
  registrationId: string, agentId: string, deviceFingerprint: string, printerId: string,
  fencedGeneration: string, challengeId: string, nonce: string, expiresAt: string,
];

export const verifyQuiescenceEnvelope = (
  bytes: Buffer, publicKeyPem: string, device: RegisteredRecoveryDevice,
  challenge: QuiescenceChallengeBinding, issuedAt: Date, now: Date,
) => {
  const [statement, evidence, signed] = parseEnvelope(bytes, quiescenceEnvelope);
  const [, serial, , firmware, driverVersion, observedAt, spoolJobs, beforeClear, pausedAfterClear, afterResume] = evidence;
  const expiry = Date.parse(challenge[7]);
  const observation = Date.parse(observedAt);
  if (challenge.some((field, index) => statement[index + 1] !== field) ||
      !(issuedAt.getTime() <= observation && observation <= now.getTime() && now.getTime() < expiry) ||
      statement[11] !== sha256(recoveryWireBytes(evidence)) || statement[10] !== evidence[0] ||
      statement[9] !== observedAt || serial !== device.serial || firmware !== device.firmware ||
      driverVersion !== device.driverVersion || !beforeClear[0] || !pausedAfterClear[0] || afterResume[0] ||
      [...pausedAfterClear.slice(1), ...afterResume.slice(1)].some(value => value !== 0) ||
      spoolJobs.some(([id], index) => index > 0 && id <= spoolJobs[index - 1][0]) ||
      !verifyPrinterAgentPayloadSignature({ publicKeyPem, payload: recoveryWireBytes(statement).toString("utf8"), signature: signed })) {
    throw new Error("Device readback does not match the signed quiescence evidence.");
  }
  return { statement, evidence };
};

export const verifyReceiptDelivery = (
  input: unknown, signed: string, publicKeyPem: string, expected: z.infer<typeof receiptDelivery>, now: Date,
) => {
  const statement = receiptDelivery.parse(input);
  if (expected.some((field, index) => statement[index] !== field) ||
      !(now.getTime() < Date.parse(statement[8])) ||
      !verifyPrinterAgentPayloadSignature({
        publicKeyPem, payload: recoveryWireBytes(statement).toString("utf8"), signature: signature.parse(signed),
      })) throw new Error("Receipt delivery challenge is invalid or expired.");
  return statement;
};

// The caller must receive this frame on the current authenticated server socket.
export const matchGenerationRelease = (
  input: unknown, proof: z.infer<typeof quiescenceStatement>, persistedGeneration: string,
) => {
  const release = generationRelease.parse(input);
  if (persistedGeneration !== proof[5] ||
      !proof.slice(1, 7).every((field, index) => release[index + 1] === field) ||
      release[7] !== proof[11]) throw new Error("Generation release does not match the outstanding proof.");
  return release;
};
