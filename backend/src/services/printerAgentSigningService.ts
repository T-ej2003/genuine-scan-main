import { createPublicKey, createPrivateKey, sign as cryptoSign, verify as cryptoVerify } from "crypto";

const normalizePem = (value: string) => String(value || "").replace(/\\n/g, "\n").trim();

const decodeBase64Url = (value: string): Buffer => {
  const normalized = String(value || "").trim();
  if (!normalized) throw new Error("Empty signature");

  const padded = normalized.replace(/-/g, "+").replace(/_/g, "/");
  const padLength = (4 - (padded.length % 4)) % 4;
  return Buffer.from(`${padded}${"=".repeat(padLength)}`, "base64");
};

const encodeBase64Url = (value: Buffer) =>
  value.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");

const parsePositiveIntEnv = (name: string, fallback: number, min = 10, max = 900) => {
  const raw = Number(String(process.env[name] || "").trim());
  if (!Number.isFinite(raw) || raw <= 0) return fallback;
  return Math.max(min, Math.min(max, Math.floor(raw)));
};

const MAX_SKEW_SECONDS = parsePositiveIntEnv("PRINT_AGENT_ACTION_MAX_SIGNATURE_SKEW_SECONDS", 180);

export const buildPrinterAgentHeartbeatPayload = (input: {
  userId: string;
  agentId: string;
  deviceFingerprint: string;
  printerId: string;
  connected: boolean;
  heartbeatNonce: string;
  heartbeatIssuedAt: string;
}) =>
  [
    "v1",
    input.userId,
    input.agentId,
    input.deviceFingerprint,
    input.printerId,
    input.connected ? "1" : "0",
    input.heartbeatNonce,
    input.heartbeatIssuedAt,
  ].join("|");

export const buildPrinterAgentActionPayload = (input: {
  action: "claim" | "ack" | "confirm" | "fail" | "dispatch_intent" | "abort_unsubmitted";
  agentId: string;
  deviceFingerprint: string;
  printerId: string;
  nonce: string;
  issuedAt: string;
  printJobId?: string | null;
  printItemId?: string | null;
  dispatchEvidenceVersion?: number | null;
  registrationId?: string | null;
  attemptId?: string | null;
  journalState?: string | null;
  payloadHash?: string | null;
  reason?: string | null;
}) => input.dispatchEvidenceVersion === 1 ? JSON.stringify([
    "v2", input.action, input.agentId, input.deviceFingerprint, input.printerId,
    input.printJobId || "", input.printItemId || "", "dispatch-evidence-v1",
    input.registrationId || "", input.attemptId || "", input.journalState || "",
    input.payloadHash || "", input.reason || "", input.nonce, input.issuedAt,
  ]) :
  [
    "v1",
    input.action,
    input.agentId,
    input.deviceFingerprint,
    input.printerId,
    input.printJobId || "",
    input.printItemId || "",
    input.nonce,
    input.issuedAt,
  ].join("|");

export const buildPrinterAgentSessionPayload = (input: {
  messageType:
    | "hello"
    | "heartbeat"
    | "chunk_ack"
    | "chunk_spooled"
    | "chunk_confirmed"
    | "chunk_failed"
    | "label_spooled"
    | "label_confirmed"
    | "label_failed"
    | "test_ack"
    | "test_confirmed"
    | "test_failed"
    | "test_unknown_fenced"
    | "test_completion_unavailable";
  registrationId?: string | null;
  agentId: string;
  deviceFingerprint: string;
  selectedPrinterId: string;
  connectorVersion?: string | null;
  sessionId?: string | null;
  chunkId?: string | null;
  printJobId?: string | null;
  printItemId?: string | null;
  testJobId?: string | null;
  messageSeq?: number | null;
  nonce: string;
  issuedAt: string;
  printerHealth?: Record<string, unknown> | null;
  workAdmission?: "ready" | "busy" | "draining";
  dispatchEvidenceVersion?: number | null;
  receiptRecoveryVersion?: number | null;
  executionGeneration?: string | null;
  executionDeviceSerial?: string | null;
  deviceJobRef?: string | null;
  payloadHash?: string | null;
  spoolIdentity?: { documentName: string; submittedAt: string };
}) =>
  [
    "v1",
    "session",
    input.messageType,
    input.registrationId || "",
    input.agentId,
    input.deviceFingerprint,
    input.selectedPrinterId,
    input.connectorVersion || "",
    input.sessionId || "",
    input.chunkId || "",
    input.printJobId || "",
    input.printItemId || "",
    input.testJobId || "",
    input.messageSeq == null ? "" : String(input.messageSeq),
    input.nonce,
    input.issuedAt,
    ...(input.printerHealth?.healthVersion === 1 ? ["health-v1", JSON.stringify([
      input.printerHealth.selectedPrinterId, input.printerHealth.observedAt,
      input.printerHealth.discovered, input.printerHealth.queueAvailable, input.printerHealth.online,
    ])] : []),
    ...(input.messageType === "heartbeat" && input.workAdmission ? ["work-admission-v1", input.workAdmission] : []),
    ...(input.dispatchEvidenceVersion === 1 ? ["dispatch-evidence-v1"] : []),
    ...(input.receiptRecoveryVersion === 1 ? ["receipt-recovery-v1"] : []),
    ...(input.messageType === "test_unknown_fenced" ? ["diagnostic-fence-v1", input.payloadHash || ""] : []),
    ...(input.spoolIdentity ? ["windows-spool-identity-v1", JSON.stringify([
      input.deviceJobRef, input.spoolIdentity.documentName, input.spoolIdentity.submittedAt,
    ])] : []),
    ...(input.executionGeneration != null ? [
      "execution-generation-v1", input.executionGeneration, input.executionDeviceSerial || "",
    ] : []),
  ].join("|");

export const signPrinterAgentPayload = (privateKeyPem: string, payload: string) => {
  const key = createPrivateKey(normalizePem(privateKeyPem));
  const data = Buffer.from(payload, "utf8");

  try {
    return encodeBase64Url(cryptoSign(null, data, key));
  } catch {
    return encodeBase64Url(cryptoSign("sha256", data, key));
  }
};

export const verifyPrinterAgentPayloadSignature = (params: {
  publicKeyPem: string;
  payload: string;
  signature: string;
}) => {
  const key = createPublicKey(normalizePem(params.publicKeyPem));
  const signature = decodeBase64Url(params.signature);
  const payload = Buffer.from(params.payload, "utf8");

  try {
    if (cryptoVerify("sha256", payload, key, signature)) return true;
  } catch {
    // fall through
  }

  try {
    return cryptoVerify(null, payload, key, signature);
  } catch {
    return false;
  }
};

export const isPrinterAgentIssuedAtFresh = (issuedAt: string) => {
  const skewSeconds = getPrinterAgentIssuedAtSkewSeconds(issuedAt);
  return skewSeconds !== null && skewSeconds <= MAX_SKEW_SECONDS;
};

export const getPrinterAgentIssuedAtSkewSeconds = (issuedAt: string) => {
  const issuedAtMs = new Date(issuedAt).getTime();
  if (!Number.isFinite(issuedAtMs)) return null;
  return Math.abs(Date.now() - issuedAtMs) / 1000;
};
