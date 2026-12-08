import { createHash, randomBytes, randomUUID } from "node:crypto";
import { z } from "zod";
import prisma from "../config/database";
import { recordConnectorEvent } from "../rls-waves/session-c/c02/printingLifecycleRepository";
import type { TrustedPrinterAgentSession } from "./printerAgentSessionService";
import {
  completionReceipt, generationRelease, receiptDelivery, windowsSpoolWork, verifyCompletionEnvelope, verifyQuiescenceEnvelope, verifyReceiptDelivery,
} from "./printRecoveryWire";

const profileSchema = z.array(z.object({
  registrationId: z.string().uuid(), printerId: z.string().uuid(),
  serial: z.string().min(1).max(240), firmware: z.string().min(1).max(240), driverVersion: z.string().min(1).max(240),
  receiptQualified: z.boolean(), quiescenceQualified: z.boolean(),
}).strict()).max(128);

// This is a server release allowlist, never a printer setting or connector claim.
export const configuredZebraRecoveryDevice = (binding: { registrationId: string; printerId: string }, purpose: "receipt" | "quiescence") => {
  try {
    const profiles = profileSchema.parse(JSON.parse(process.env.PRINT_RECOVERY_QUALIFIED_ZEBRA_DEVICES || "[]"));
    const exact = profiles.filter(entry => entry.registrationId === binding.registrationId && entry.printerId === binding.printerId);
    return exact.length === 1 && exact[0][purpose === "receipt" ? "receiptQualified" : "quiescenceQualified"] ? exact[0] : null;
  } catch { return null; }
};

export const qualifiedZebraRecoveryDevice = (session: TrustedPrinterAgentSession, purpose: "receipt" | "quiescence" = "receipt") =>
  session.receiptRecoveryVersion === 1 && session.dispatchEvidenceVersion === 1
    ? configuredZebraRecoveryDevice(session, purpose) : null;

const denied = () => Object.assign(new Error("Original print receipt recovery is unavailable."), {
  statusCode: 409, errorCode: "print_receipt_recovery_denied",
});
const scope = (session: TrustedPrinterAgentSession) => ({
  registrationId: session.registrationId, printerId: session.printerId,
  agentId: session.agentId, deviceFingerprint: session.deviceFingerprint,
  nonce: randomBytes(32).toString("base64url"), issuedAt: new Date(), requestId: randomUUID(),
});
const challengeSchema = z.object({
  challengeId: z.string().uuid(), nonce: z.string().length(43), expiresAt: z.string().datetime({ precision: 3 }),
});

export const issuePrintReceiptChallenge = async (session: TrustedPrinterAgentSession) => {
  if (!qualifiedZebraRecoveryDevice(session)) return null;
  const challenge = await recordConnectorEvent({
    ...scope(session), operation: "RECEIPT_CHALLENGE", jobId: randomUUID(), details: { sessionId: session.id },
  });
  return { type: "receipt_recovery_challenge", currentAgentSessionId: session.id, ...challengeSchema.parse(challenge) };
};

const frameSchema = z.object({
  type: z.literal("recover_print_receipt"),
  statement: receiptDelivery,
  signature: z.string().min(16).max(4096),
  envelopeBase64url: z.string().min(1).max(87_382).regex(/^[A-Za-z0-9_-]+$/),
}).strict();
const quiescenceProofFrame = z.object({
  type: z.literal("print_quiescence_proof"),
  printJobId: z.string().uuid(),
  challengeId: z.string().uuid(),
  envelopeBase64url: frameSchema.shape.envelopeBase64url,
}).strict();
const quiescenceRequestFrame = z.object({
  type: z.literal("request_print_quiescence"), printJobId: z.string().uuid(),
}).strict();
const quiescenceContextSchema = challengeSchema.extend({
  generation: z.string().regex(/^(0|[1-9][0-9]{0,17})$/),
  issuedAt: z.string().datetime({ precision: 3 }),
  windowsJobs: z.array(windowsSpoolWork).max(128),
});
const decodeEnvelope = (envelope: string) => {
  const bytes = Buffer.from(envelope, "base64url");
  if (bytes.length > 64 * 1024 || bytes.toString("base64url") !== envelope) throw denied();
  return bytes;
};

export const recoverPrintReceipt = async (session: TrustedPrinterAgentSession, input: unknown) => {
  const device = qualifiedZebraRecoveryDevice(session);
  if (!device) throw denied();
  const parsed = frameSchema.safeParse(input);
  if (!parsed.success) throw denied();
  const { envelopeBase64url, statement: deliveryStatement, signature: deliverySignature } = parsed.data;
  const bytes = decodeEnvelope(envelopeBase64url);
  const envelopeDigest = createHash("sha256").update(bytes).digest("hex");
  let original;
  try {
    const [receipt] = z.tuple([completionReceipt, z.unknown(), z.unknown()]).parse(JSON.parse(bytes.toString("utf8")));
    original = receipt;
    verifyReceiptDelivery(deliveryStatement, deliverySignature, session.publicKeyPem, [
      "mscqr.print.receipt-delivery.v1", session.registrationId, session.agentId, session.deviceFingerprint,
      session.printerId, session.id, deliveryStatement[6], deliveryStatement[7], deliveryStatement[8], envelopeDigest,
    ], new Date());
  } catch { throw denied(); }
  const request = {
    ...scope(session), jobId: original[5], itemId: original[7], payloadHash: original[10], deviceJobRef: original[11],
    details: { sessionId: session.id, originalSessionId: original[6], qrIdentity: original[8], attemptId: original[9] },
  };
  const response = await prisma.$transaction(async (client) => {
    const context = await recordConnectorEvent({ ...request, operation: "RECEIPT_CONTEXT", client });
    const expectedHash = z.string().regex(/^[a-f0-9]{64}$/).parse(context.expectedTokenHash);
    try {
      verifyCompletionEnvelope(bytes, session.publicKeyPem, device, [
        session.registrationId, session.agentId, session.deviceFingerprint, session.printerId, original[5],
        original[6], original[7], original[8], original[9], original[10], original[11],
      ], expectedHash);
    } catch { throw denied(); }
    return recordConnectorEvent({
      ...request, operation: "RECOVER_RECEIPT", client,
      details: { ...request.details, challengeId: deliveryStatement[6], challengeNonce: deliveryStatement[7],
        challengeExpiresAt: deliveryStatement[8], receiptDigest: envelopeDigest,
        evidenceType: original[12], evidenceSha256: original[13], observedAt: original[14] },
    });
  });
  if (response.conflict) throw Object.assign(new Error("Original print receipt conflicts with the committed receipt."), {
    statusCode: 409, errorCode: "print_receipt_conflict",
  });
  if (response.committedReceiptDigest !== envelopeDigest) throw denied();
  return { printJobId: request.jobId, printItemId: request.itemId, challengeId: deliveryStatement[6],
    committedReceiptDigest: envelopeDigest };
};

export const issuePrintQuiescenceChallenge = async (session: TrustedPrinterAgentSession, input: unknown) => {
  if (!qualifiedZebraRecoveryDevice(session, "quiescence")) throw denied();
  const { printJobId } = quiescenceRequestFrame.parse(input);
  const response = await recordConnectorEvent({ ...scope(session), operation: "QUIESCENCE_CHALLENGE",
    jobId: printJobId, details: { sessionId: session.id } });
  if (response.release) return { type: "print_generation_release", printJobId, release: generationRelease.parse(response.release) };
  const { generation, windowsJobs: windowsSpoolWork, ...challenge } = quiescenceContextSchema.parse(response);
  return { type: "print_quiescence_challenge", currentAgentSessionId: session.id, printJobId,
    fencedGeneration: generation, ...challenge, windowsJobs: windowsSpoolWork.map(work => work.jobRef), windowsSpoolWork };
};

export const findStoppedPrintExecution = async (session: TrustedPrinterAgentSession) => {
  if (!qualifiedZebraRecoveryDevice(session, "quiescence")) return null;
  const result = await recordConnectorEvent({ ...scope(session), operation: "QUIESCENCE_DISCOVER",
    jobId: randomUUID(), details: { sessionId: session.id } });
  return z.string().uuid().nullable().parse(result.printJobId);
};

export const releaseQuiescentPrintGeneration = async (session: TrustedPrinterAgentSession, input: unknown) => {
  const device = qualifiedZebraRecoveryDevice(session, "quiescence");
  if (!device) throw denied();
  const { printJobId, challengeId, envelopeBase64url } = quiescenceProofFrame.parse(input);
  const bytes = decodeEnvelope(envelopeBase64url);
  const request = { ...scope(session), jobId: printJobId, details: { sessionId: session.id, challengeId } };
  const response = await prisma.$transaction(async (client) => {
    const challenge = quiescenceContextSchema.parse(await recordConnectorEvent({
      ...request, operation: "QUIESCENCE_CONTEXT", client,
    }));
    const { evidence, statement } = verifyQuiescenceEnvelope(bytes, session.publicKeyPem, device, [
      session.registrationId, session.agentId, session.deviceFingerprint, session.printerId,
      challenge.generation, challengeId, challenge.nonce, challenge.expiresAt,
    ], new Date(challenge.issuedAt), new Date());
    // Match the database work set in addition to validating the signed readbacks.
    const windowsJobs = evidence[6].map(([id]) => id);
    if (windowsJobs.length !== challenge.windowsJobs.length ||
        windowsJobs.some((id, index) => id !== challenge.windowsJobs[index].jobRef)) throw denied();
    return recordConnectorEvent({ ...request, operation: "QUIESCENCE_COMMIT", client,
      details: { ...request.details, generation: challenge.generation, nonce: challenge.nonce,
        windowsJobs: challenge.windowsJobs, evidenceDigest: statement[11] } });
  });
  return { type: "print_generation_release", printJobId, release: generationRelease.parse(response.release) };
};
