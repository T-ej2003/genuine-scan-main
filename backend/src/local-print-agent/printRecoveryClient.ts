import { createHash } from "node:crypto";
import { deliverPendingCompletionReceipts, hasPendingCompletionReceipt, persistOriginalCompletionReceipt } from "./dispatchJournal";
import { persistWindowsQuiescenceProof, reserveWindowsQuiescenceChallenge } from "./executionGenerationFence";
import { clearStoppedWindowsZebraBuffer, type WindowsWork, type ZebraUsbRuntime } from "./zebraWindowsUsb";
import { signPrinterAgentPayload } from "../services/printerAgentSigningService";
import {
  completionEvidence, completionReceipt, quiescenceEvidence, quiescenceStatement, receiptDelivery, recoveryWireBytes,
  type OriginalCompletionBinding, type QuiescenceChallengeBinding,
} from "../services/printRecoveryWire";

const digest = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");
export type RecoveryBinding = readonly [registrationId: string, agentId: string, deviceFingerprint: string, printerId: string];
type Device = { serial: string; port: string; firmware: string; driverVersion: string };
type HostStatus = readonly [paused: boolean, formats: number, partial: number, remaining: number];
type SpoolDisposition = readonly [jobRef: string, disposition: "cancelled" | "already-terminal"];

const sign = (statement: readonly unknown[], privateKeyPem: string) =>
  signPrinterAgentPayload(privateKeyPem, recoveryWireBytes(statement).toString("utf8"));

const scope = (backendUrl: string, binding: RecoveryBinding) => digest(recoveryWireBytes([new URL(backendUrl).toString(), ...binding]));
export const hasPendingPrintReceipt = (backendUrl: string, binding: RecoveryBinding) =>
  hasPendingCompletionReceipt(scope(backendUrl, binding));

export const persistSignedPrintCompletion = async (input: {
  backendUrl: string;
  original: OriginalCompletionBinding;
  selectedQueue: string;
  device: Device;
  returnedTokenSha256: string;
  observedAt: string;
  privateKeyPem: string;
}) => {
  const { device, original, selectedQueue, observedAt } = input;
  const [registrationId, agentId, deviceFingerprint, printerId, printJobId, , printItemId, , attemptId, payloadHash, deviceJobRef] = original;
  const evidence = completionEvidence.parse(["zt410.linkos.hv.v1", device.serial, device.port, device.firmware,
    device.driverVersion, deviceJobRef, input.returnedTokenSha256, observedAt]);
  const statement = completionReceipt.parse(["mscqr.print.completion-receipt.v1", ...original,
    evidence[0], digest(recoveryWireBytes(evidence)), observedAt]);
  const envelope = recoveryWireBytes([statement, evidence, sign(statement, input.privateKeyPem)]);
  return persistOriginalCompletionReceipt({ printJobId, printItemId, attemptId, printerId: selectedQueue, payloadHash },
    scope(input.backendUrl, [registrationId, agentId, deviceFingerprint, printerId]), envelope);
};

export const signWindowsQuiescence = (input: {
  binding: QuiescenceChallengeBinding;
  device: Device;
  observedAt: string;
  windowsJobs: readonly SpoolDisposition[];
  beforeClear: HostStatus;
  pausedAfterClear: HostStatus;
  afterResume: HostStatus;
  privateKeyPem: string;
}) => {
  const { device, observedAt, beforeClear, pausedAfterClear, afterResume } = input;
  const windowsJobs = [...input.windowsJobs].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
  if (!beforeClear[0] || !pausedAfterClear[0] || afterResume[0] ||
      [...pausedAfterClear.slice(1), ...afterResume.slice(1)].some(value => value !== 0) ||
      windowsJobs.some(([ref], index) => index > 0 && ref === windowsJobs[index - 1][0]) ||
      !(Date.parse(observedAt) < Date.parse(input.binding[7]))) {
    throw new Error("The stopped printer evidence is incomplete or expired.");
  }
  const evidence = quiescenceEvidence.parse(["zt410.linkos.stop.v1", device.serial, device.port, device.firmware,
    device.driverVersion, observedAt, windowsJobs, beforeClear, pausedAfterClear, afterResume]);
  const statement = quiescenceStatement.parse(["mscqr.print.quiescence.v1", ...input.binding, observedAt,
    evidence[0], digest(recoveryWireBytes(evidence))]);
  return { statement, envelope: recoveryWireBytes([statement, evidence, sign(statement, input.privateKeyPem)]) };
};

export const reconcileWindowsQuiescenceChallenge = async (input: {
  binding: QuiescenceChallengeBinding;
  currentAgentSessionId: string;
  runtime: ZebraUsbRuntime;
  work: readonly WindowsWork[];
  privateKeyPem: string;
}) => {
  const [, , , , generation, challengeId, nonce, expiresAt] = input.binding;
  quiescenceStatement.parse(["mscqr.print.quiescence.v1", ...input.binding, new Date().toISOString(),
    "zt410.linkos.stop.v1", "0".repeat(64)]);
  if (Buffer.from(nonce, "base64url").toString("base64url") !== nonce) throw new Error("Invalid quiescence challenge nonce.");
  reserveWindowsQuiescenceChallenge(generation, challengeId, expiresAt, input.currentAgentSessionId);
  const readbacks = await clearStoppedWindowsZebraBuffer(input.runtime, generation, input.work);
  const proof = signWindowsQuiescence({ ...readbacks, binding: input.binding, privateKeyPem: input.privateKeyPem,
    device: { ...input.runtime, port: input.runtime.portName }, observedAt: new Date().toISOString() });
  persistWindowsQuiescenceProof(proof.statement, input.currentAgentSessionId);
  return proof.envelope.toString("base64url");
};

type ReceiptChallenge = { currentAgentSessionId: string; challengeId: string; nonce: string; expiresAt: string };
type ReceiptAck = { challengeId: string; committedReceiptDigest: string };

// One instance belongs to one negotiated, authenticated socket. Exchange must
// wait for an acknowledgement from that socket and reject when it disconnects.
export const createReceiptRecoverySession = (input: {
  backendUrl: string;
  binding: RecoveryBinding;
  currentAgentSessionId: string;
  privateKeyPem: string;
  exchange: (delivery: {
    statement: ReturnType<typeof receiptDelivery.parse>;
    signature: string;
    envelopeBase64url: string;
  }) => Promise<ReceiptAck>;
}) => {
  const used = new Set<string>();
  let active = false;
  return async (challenge: ReceiptChallenge, now = new Date()) => {
    if (active || challenge.currentAgentSessionId !== input.currentAgentSessionId || used.has(challenge.challengeId) ||
        !(now.getTime() < Date.parse(challenge.expiresAt)) ||
        Buffer.from(challenge.nonce, "base64url").toString("base64url") !== challenge.nonce) {
      throw new Error("The receipt challenge is stale or belongs to another session.");
    }
    active = true;
    used.add(challenge.challengeId);
    try {
      await deliverPendingCompletionReceipts(scope(input.backendUrl, input.binding), async envelope => {
        const envelopeDigest = digest(envelope);
        const statement = receiptDelivery.parse(["mscqr.print.receipt-delivery.v1", ...input.binding,
          input.currentAgentSessionId, challenge.challengeId, challenge.nonce, challenge.expiresAt, envelopeDigest]);
        const ack = await input.exchange({ statement, signature: sign(statement, input.privateKeyPem),
          envelopeBase64url: envelope.toString("base64url") });
        if (ack.challengeId !== challenge.challengeId || ack.committedReceiptDigest !== envelopeDigest) {
          throw new Error("The acknowledgement does not match the exact receipt and challenge.");
        }
        return ack;
      }, 1);
    } finally { active = false; }
  };
};
