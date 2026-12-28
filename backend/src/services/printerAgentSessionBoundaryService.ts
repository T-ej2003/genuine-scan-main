import { openDiagnosticPayload } from "./printerDiagnosticChallenge";
import { createHash, randomUUID } from "crypto";
import { PrintPayloadType } from "@prisma/client";
import prisma from "../config/database";
import { isLocalAgentBuildAtLeast } from "./localAgentProtocol";

import {
  recordConnectorEvent,
  mutatePrintingTestLabelJob,
  resolvePrintingConnectorIdentity,
} from "../rls-waves/session-c/c02/printingLifecycleRepository";
import { mutatePrintingConnectorSession } from "../rls-waves/session-c/c02/printingConnectorSessionRepository";
import {
  sessionClientMessageSchema,
  sessionHelloSchema,
  PRINT_AGENT_REQUIRE_MTLS,
  PRINT_AGENT_SESSION_EXPIRY_SECONDS,
  type SessionClientMessage,
  type SessionHello,
  type TrustedPrinterAgentSession,
} from "./printerAgentSessionService";
import {
  buildPrinterAgentSessionPayload,
  isPrinterAgentIssuedAtFresh,
  verifyPrinterAgentPayloadSignature,
} from "./printerAgentSigningService";
import {
  isLocalAgentPersistentSessionCapable,
  LOCAL_AGENT_PERSISTENT_SESSION_MIN_BUILD_VERSION,
} from "./localAgentProtocol";
import { buildApprovedPrintPayload, type PrinterPayloadProfile, type PrintPayloadQr } from "./printPayloadService";
import { publishPrintJobViewEvent } from "./printJobRealtimeService";
import { bumpCacheNamespaceVersion } from "./versionedCacheService";
import { logger } from "../utils/logger";
import { publishPrinterConnectionChangeForUser } from "./printerConnectionService";
import { qualifiedZebraRecoveryDevice } from "./printReceiptRecoveryService";
import {
  claimLocalAgentPrinterTestJob,
  confirmLocalAgentPrinterTestJob,
  failLocalAgentPrinterTestJob,
} from "./printerTestLabelService";

export { sessionClientMessageSchema, sessionHelloSchema };
export type { TrustedPrinterAgentSession };

type SessionState = {
  session: TrustedPrinterAgentSession;
  chunks: Map<string, { jobId: string; itemId: string; attemptId: string | null; licenseeId: string; batchId: string; payloadHash: string | null; acknowledged: boolean; executionStopped?: boolean; terminal?: "CONFIRM" | "FAIL" }>;
};

type ConnectorIdentityProjection = {
  registration?: {
    id: string; publicKeyPem: string | null; agentId: string; deviceFingerprint: string;
    certFingerprint: string | null; userId: string;
  } | null;
  printer?: { id: string; name: string | null } | null;
};

type ClaimedChunkProjection = {
  available: boolean;
  printer: PrinterPayloadProfile;
  qrCode: PrintPayloadQr;
  manufacturerId: string;
  printJobId: string;
  printSessionId: string;
  printItemId: string;
  attemptId?: string | null;
  completionCorrelation?: string | null;
  executionGeneration?: string | null;
  executionActivatedJobId?: string | null;
  jobNumber: string | null;
  reprintOfJobId: string | null;
  issueSequence: number;
  issuedAt: string;
  code: string;
  batch: { id: string; licenseeId: string; licensee?: { metadata?: unknown; name?: string | null } | null; metadata?: unknown; name?: string | null };
  manufacturer?: { metadata?: unknown; name?: string | null } | null;
};

const DIAGNOSTIC_FENCE_MIN_VERSION = "2026.12.6.1";

const sessions = new Map<string, SessionState>();
export const closeRecoveredPrintChunk = (sessionId: string, jobId: string, itemId: string) => {
  const chunks = sessions.get(sessionId)?.chunks;
  if (!chunks) return;
  for (const [key, chunk] of chunks) {
    if (chunk.jobId === jobId && chunk.itemId === itemId) chunks.delete(key);
  }
};
export const markRecoveredExecutionStopped = (sessionId: string, jobId: string) => {
  for (const chunk of sessions.get(sessionId)?.chunks.values() ?? []) {
    if (chunk.jobId === jobId) chunk.executionStopped = true;
  }
};
const hash = (value: string) => createHash("sha256").update(value).digest("hex");
const nonce = (value: string) => hash(value).slice(0, 32);

const sessionMutation = async (input: Parameters<typeof mutatePrintingConnectorSession>[0]) => {
  try {
    return await mutatePrintingConnectorSession(input);
  } catch (error) {
    const detail = String(error);
    const databaseCode = error && typeof error === "object" && "meta" in error
      && error.meta && typeof error.meta === "object" && "code" in error.meta
      ? error.meta.code : null;
    const replay = detail.includes("CONNECTOR_SESSION_REPLAY") || databaseCode === "23505";
    const healthPending = detail.includes("PRINTER_HEALTH_NOT_READY");
    const rejected = detail.includes("CONNECTOR_SESSION_DENIED") || detail.includes("CONNECTOR_SESSION_NOT_ACTIVE");
    throw Object.assign(new Error(replay ? "Printer session message replayed."
      : rejected ? "Printer connector session is no longer authorized."
      : "Printer session verification is unavailable."), {
      statusCode: replay || healthPending ? 409 : rejected ? 401 : 503,
      errorCode: replay ? "message_replay" : healthPending ? "printer_health_not_ready"
        : rejected ? "session_not_active" : "session_verification_unavailable",
    });
  }
};

const verifyMessage = (
  session: TrustedPrinterAgentSession,
  message: SessionHello | SessionClientMessage
) => {
  if (message.type !== "hello" && message.sessionId !== session.id) {
    throw Object.assign(new Error("Printer session identity mismatch."), {
      statusCode: 403, errorCode: "session_identity_mismatch",
    });
  }
  if (!isPrinterAgentIssuedAtFresh(message.issuedAt)) {
    throw Object.assign(new Error("Agent session message timestamp expired."), {
      statusCode: 401,
      errorCode: "agent_timestamp_expired",
    });
  }
  const payload = buildPrinterAgentSessionPayload({
    messageType: message.type,
    printerHealth: message.printerHealth,
    workAdmission: message.type === "heartbeat" ? message.workAdmission : undefined,
    registrationId: message.type === "hello" ? message.registrationId || null : session.registrationId,
    agentId: session.agentId,
    deviceFingerprint: session.deviceFingerprint,
    selectedPrinterId: message.type === "hello" ? message.selectedPrinterId : session.selectedPrinterId,
    connectorVersion: session.connectorVersion,
    dispatchEvidenceVersion: message.type === "hello" && message.printerHealth?.dispatchEvidenceVersion === 1 ? 1 : null,
    receiptRecoveryVersion: message.type === "hello" ? message.receiptRecoveryVersion : null,
    executionGeneration: message.type === "heartbeat" || message.type === "test_unknown_fenced" ? message.executionGeneration : null,
    payloadHash: "payloadHash" in message ? message.payloadHash : null,
    executionDeviceSerial: message.type === "heartbeat" ? message.executionDeviceSerial : null,
    spoolIdentity: "spoolIdentity" in message ? message.spoolIdentity : undefined,
    deviceJobRef: "deviceJobRef" in message ? message.deviceJobRef : undefined,
    sessionId: "sessionId" in message ? message.sessionId : null,
    chunkId: "chunkId" in message ? message.chunkId : null,
    printJobId: "printJobId" in message ? message.printJobId : null,
    printItemId: "printItemId" in message ? message.printItemId : null,
    testJobId: "testJobId" in message ? message.testJobId : null,
    messageSeq: "messageSeq" in message ? message.messageSeq : null,
    nonce: message.nonce,
    issuedAt: message.issuedAt,
  });
  if (!verifyPrinterAgentPayloadSignature({
    publicKeyPem: session.publicKeyPem,
    payload,
    signature: message.signature,
  })) {
    throw Object.assign(new Error("Printer agent session signature verification failed."), {
      statusCode: 401,
      errorCode: "bad_session_signature",
    });
  }
  return payload;
};

export const logPrinterSessionResolverOutcome = (
  event: "printer_session_rejected" | "printer_session_connected" | "printer_session_resolved",
  summary: Record<string, unknown>
) => console.info(event, summary);

export const openTrustedPrinterAgentSession = async (
  hello: SessionHello,
  options: { mtlsFingerprintHeader?: string | null } = {}
): Promise<TrustedPrinterAgentSession> => {
  const health = hello.printerHealth;
  const capabilities = health && typeof health.capabilities === "object" && !Array.isArray(health.capabilities)
    ? health.capabilities as Record<string, unknown> : null;
  if (!isLocalAgentPersistentSessionCapable(hello.connectorVersion)
      || capabilities?.supportsPersistentPrintSession !== true) {
    throw Object.assign(new Error("Connector update required for persistent printing."), {
      statusCode: 426,
      errorCode: "persistent_session_connector_update_required",
      minimumConnectorVersion: LOCAL_AGENT_PERSISTENT_SESSION_MIN_BUILD_VERSION,
    });
  }
  const identity = await resolvePrintingConnectorIdentity({
    kind: "LOCAL_AGENT",
    agentId: hello.agentId,
    deviceFingerprint: hello.deviceFingerprint,
    printerSelector: hello.selectedPrinterId,
  }) as ConnectorIdentityProjection;
  const registration = identity.registration;
  const printer = identity.printer;
  if (!registration?.id || !printer?.id || !registration.publicKeyPem) {
    throw Object.assign(new Error("Printer registration not trusted."), {
      statusCode: 403,
      errorCode: "registration_not_trusted",
    });
  }
  if ((hello.registrationId && hello.registrationId !== registration.id)
      || hello.agentId !== registration.agentId
      || hello.deviceFingerprint !== registration.deviceFingerprint) {
    throw Object.assign(new Error("Printer registration identity mismatch."), {
      statusCode: 403,
      errorCode: "registration_identity_mismatch",
    });
  }
  if (PRINT_AGENT_REQUIRE_MTLS) {
    const fingerprint = options.mtlsFingerprintHeader?.trim();
    if (!registration.certFingerprint || !fingerprint || fingerprint.length > 256
        || registration.certFingerprint !== fingerprint) {
      throw Object.assign(new Error("Trusted printer mTLS identity required."), {
        statusCode: 403,
        errorCode: "mtls_required",
      });
    }
  }
  const session: TrustedPrinterAgentSession = {
    id: randomUUID(),
    connectionId: randomUUID(),
    registrationId: registration.id,
    printerId: printer.id,
    // Keep the authenticated wire selector stable; printerId is the resolved DB identity.
    selectedPrinterId: hello.selectedPrinterId,
    selectedPrinterName: hello.selectedPrinterName || printer.name || null,
    agentId: registration.agentId,
    deviceFingerprint: registration.deviceFingerprint,
    connectorVersion: hello.connectorVersion || null,
    publicKeyPem: registration.publicKeyPem,
    publicKeyFingerprint: hash(registration.publicKeyPem),
    manufacturerId: registration.userId,
    dispatchEvidenceVersion: hello.printerHealth?.dispatchEvidenceVersion === 1 ? 1 : null,
    receiptRecoveryVersion: hello.receiptRecoveryVersion,
  };
  verifyMessage(session, hello);
  await sessionMutation({
    operation: "OPEN", sessionId: session.id, registrationId: session.registrationId,
    payload: {
      connectionId: session.connectionId, printerId: session.printerId,
      selectedPrinterId: session.selectedPrinterId, selectedPrinterName: session.selectedPrinterName,
      agentId: session.agentId, deviceFingerprint: session.deviceFingerprint,
      publicKeyFingerprint: session.publicKeyFingerprint, connectorVersion: session.connectorVersion,
      helloNonce: hello.nonce,
      dispatchEvidenceVersion: session.dispatchEvidenceVersion,
      expirySeconds: PRINT_AGENT_SESSION_EXPIRY_SECONDS,
    },
  });
  sessions.set(session.id, { session, chunks: new Map() });
  return session;
};

export const closeTrustedPrinterAgentSession = async (sessionId: string, reason: string) => {
  const state = sessions.get(sessionId);
  if (state) {
    try {
      await sessionMutation({
        operation: "CLOSE", sessionId, registrationId: state.session.registrationId,
        payload: sessionPayload(state.session, { reason }),
      });
    } finally {
      sessions.delete(sessionId);
    }
  }
  console.info("printer_session_disconnected", { agentSessionId: sessionId, reason: reason.slice(0, 120) });
};

const active = (session: TrustedPrinterAgentSession) => {
  const state = sessions.get(session.id);
  if (!state) {
    throw Object.assign(new Error("Printer agent session is no longer active."), {
      statusCode: 401,
      errorCode: "session_not_active",
    });
  }
  return state;
};

const sessionPayload = (session: TrustedPrinterAgentSession, extra: Record<string, unknown> = {}) => ({
  printerId: session.printerId, selectedPrinterId: session.selectedPrinterId,
  agentId: session.agentId, deviceFingerprint: session.deviceFingerprint,
  publicKeyFingerprint: session.publicKeyFingerprint, ...extra,
});

const mutateActiveSession = (
  session: TrustedPrinterAgentSession,
  operation: "ADVANCE" | "CHECK",
  message?: SessionClientMessage,
  signedPayload?: string,
  client?: Parameters<typeof mutatePrintingConnectorSession>[0]["client"]
) => sessionMutation({
  operation, sessionId: session.id, registrationId: session.registrationId, client,
  payload: sessionPayload(session, message ? {
    messageSeq: message.messageSeq, messageType: message.type,
    ...(message.type === "heartbeat" && signedPayload ? {
      signatureVerified: true,
      signedPayloadHash: hash(signedPayload),
      signatureHash: hash(message.signature),
      heartbeatNonce: message.nonce,
      heartbeatIssuedAt: message.issuedAt,
      printerHealth: message.printerHealth?.healthVersion === 1 ? message.printerHealth : null,
    } : {}),
  } : {}),
});

export const recordTrustedSessionHeartbeat = async (
  session: TrustedPrinterAgentSession,
  message: SessionClientMessage
) => {
  active(session);
  const signedPayload = verifyMessage(session, message);
  const accepted = await mutateActiveSession(session, "ADVANCE", message, signedPayload);
  const recoveryDevice = qualifiedZebraRecoveryDevice(session, "quiescence");
  session.executionGeneration = recoveryDevice && message.executionDeviceSerial === recoveryDevice.serial
    ? message.executionGeneration : undefined;
  try {
    await resolvePrintingConnectorIdentity({
      kind: "LOCAL_AGENT",
      agentId: session.agentId,
      deviceFingerprint: session.deviceFingerprint,
      printerSelector: session.printerId,
      operation: "HEARTBEAT",
    });
  } catch {
    // The governed session transaction already accepted the heartbeat. A
    // legacy last-seen projection failure must not cause a replay on retry.
    console.warn("printer_session_legacy_last_seen_unavailable");
  }
  if (accepted.attestationRenewed) {
    publishPrinterConnectionChangeForUser(session.manufacturerId);
  }
};

export const buildNextPrintChunkForSession = async (
  session: TrustedPrinterAgentSession
) => {
  const state = active(session);
  if ([...state.chunks.values()].some((chunk) => !chunk.terminal && !chunk.executionStopped)) return null;
  try {
    await mutateActiveSession(session, "CHECK");
  } catch (error) {
    // An authenticated socket can wait for healthy evidence without being
    // disconnected or receiving work. Revocation/expiry still propagate.
    if (error instanceof Error && "errorCode" in error && error.errorCode === "printer_health_not_ready") return null;
    throw error;
  }
  const test = await claimLocalAgentPrinterTestJob({
    printerIds: [session.printerId],
    connectorBoundary: {
      sessionId: session.id,
      executionGeneration: session.legacyExecutionGeneration ?? session.executionGeneration,
      diagnosticRecoveryVersion: isLocalAgentBuildAtLeast(session.connectorVersion, DIAGNOSTIC_FENCE_MIN_VERSION) ? "1" : undefined,
      diagnosticRecoveryGeneration: session.executionGeneration || "0",
      registrationId: session.registrationId,
      agentId: session.agentId,
      deviceFingerprint: session.deviceFingerprint,
      nonce: nonce(randomUUID()),
      issuedAt: new Date(),
      requestId: randomUUID(),
    },
  });
  if (test) {
    publishPrinterConnectionChangeForUser(session.manufacturerId);
    if ("recovery" in test && test.recovery === true) {
      return { type: "test_fence_unknown" as const, sessionId: session.id, ...test };
    }
    if ("sealedPayload" in test && test.sealedPayload) {
      const { sealedPayload, verificationBinding, verificationKeyId, ...work } = test;
      if (!verificationBinding || !verificationKeyId || !work.payloadHash) throw new Error("DIAGNOSTIC_CLAIM_INCOMPLETE");
      const payloadContent = openDiagnosticPayload({ sealedPayload, verificationBinding, verificationKeyId, payloadHash: work.payloadHash });
      return { type: "test_label" as const, sessionId: session.id, ...work, payloadContent };
    }
    return { type: "test_label" as const, sessionId: session.id, ...test };
  }

  const claimed = await recordConnectorEvent({
    registrationId: session.registrationId,
    agentId: session.agentId,
    deviceFingerprint: session.deviceFingerprint,
    nonce: nonce(randomUUID()),
    issuedAt: new Date(),
    requestId: randomUUID(),
    operation: "CLAIM",
    jobId: randomUUID(),
    printerId: session.printerId,
    details: { sessionId: session.id, deliveryMode: "PERSISTENT_SESSION",
      ...(session.dispatchEvidenceVersion === 1 ? { dispatchEvidenceVersion: 1 } : {}),
      ...(qualifiedZebraRecoveryDevice(session) ? { receiptRecoveryVersion: 1 } : {}),
      ...(session.legacyExecutionGeneration !== undefined || qualifiedZebraRecoveryDevice(session, "quiescence")
        ? { executionGeneration: session.legacyExecutionGeneration ?? session.executionGeneration } : {}) },
  }) as ClaimedChunkProjection;
  if (claimed?.executionActivatedJobId) {
    await publishPrintJobViewEvent({
      printJobId: claimed.executionActivatedJobId, manufacturerId: session.manufacturerId,
      type: "execution_safety_verified", reason: "printer_execution_generation_activated",
    });
  }
  if (!claimed?.available) return null;

  const chunkId = randomUUID();
  const payload = buildApprovedPrintPayload({
    printer: claimed.printer,
    qr: claimed.qrCode,
    manufacturerId: claimed.manufacturerId,
    printJobId: claimed.printJobId,
    printItemId: claimed.printItemId,
    jobNumber: claimed.jobNumber,
    reprintOfJobId: claimed.reprintOfJobId,
    serialContext: {
      sequence: claimed.issueSequence,
      issuedAt: claimed.issuedAt,
      batch: claimed.batch,
      licensee: claimed.batch?.licensee,
      manufacturer: claimed.manufacturer,
      printer: claimed.printer,
    },
  });
  if (claimed.completionCorrelation) {
    const binding = await recordConnectorEvent({
      registrationId: session.registrationId, agentId: session.agentId, deviceFingerprint: session.deviceFingerprint,
      printerId: session.printerId, nonce: nonce(randomUUID()), issuedAt: new Date(), requestId: randomUUID(),
      operation: "BIND_RECOVERY_PAYLOAD", jobId: claimed.printJobId, itemId: claimed.printItemId,
      payloadHash: payload.payloadHash, details: { sessionId: session.id, attemptId: claimed.attemptId },
    });
    if (binding?.bound !== true) throw new Error("The approved recovery payload could not be bound to its attempt.");
  }
  state.chunks.set(chunkId, {
    jobId: claimed.printJobId,
    itemId: claimed.printItemId,
    attemptId: claimed.attemptId || null,
    licenseeId: claimed.batch.licenseeId,
    batchId: claimed.batch.id,
    payloadHash: payload.payloadHash,
    acknowledged: false,
  });
  return {
    type: "print_chunk" as const,
    sessionId: session.id,
    chunkId,
    idempotencyKey: hash(`${claimed.printJobId}:${claimed.printItemId}`),
    printJobId: claimed.printJobId,
    printSessionId: claimed.printSessionId,
    ...(claimed.completionCorrelation ? { completionCorrelation: claimed.completionCorrelation, qrIdentity: claimed.qrCode.id } : {}),
    ...(claimed.executionGeneration ? { executionGeneration: claimed.executionGeneration } : {}),
    ...(session.receiptRecoveryVersion === 1 ? { reportWindowsSpoolIdentity: true } : {}),
    range: {
      startSequence: claimed.issueSequence,
      endSequence: claimed.issueSequence,
      startCode: claimed.code,
      endCode: claimed.code,
      count: 1,
    },
    printer: {
      id: claimed.printer.id,
      name: claimed.printer.name,
      nativePrinterId: claimed.printer.nativePrinterId,
      selectedPrinterId: session.selectedPrinterId,
      dpi: Number(claimed.printer.capabilitySummary?.dpi || claimed.printer.calibrationProfile?.dpi || 0) || null,
      languages: claimed.printer.capabilitySummary?.languages || [],
    },
    calibrationProfile: claimed.printer.calibrationProfile || null,
    labels: [{
      printItemId: claimed.printItemId,
      attemptId: claimed.attemptId,
      issueSequence: claimed.issueSequence,
      code: claimed.code,
      payloadType: payload.payloadType,
      payloadContent: payload.payloadContent,
      payloadHash: payload.payloadHash,
      previewLabel: payload.previewLabel,
      commandLanguage: payload.commandLanguage,
      scanUrl: payload.scanUrl,
    }],
  };
};

export const handleTrustedSessionProgressMessage = async (
  session: TrustedPrinterAgentSession,
  message: SessionClientMessage
) => {
  if (message.type === "heartbeat") {
    await recordTrustedSessionHeartbeat(session, message);
    return { ok: true as const };
  }
  const state = active(session);
  const signedPayload = verifyMessage(session, message);

  if (message.type.startsWith("test_")) {
    const connectorBoundary = {
      sessionId: session.id,
      registrationId: session.registrationId,
      agentId: session.agentId,
      deviceFingerprint: session.deviceFingerprint,
      nonce: nonce(message.nonce),
      issuedAt: message.issuedAt,
      requestId: randomUUID(),
    };
    const input = {
      printerId: session.printerId,
      testJobId: String(message.testJobId || ""),
      metadata: { messageSeq: message.messageSeq, deviceJobRef: message.deviceJobRef || null },
      connectorBoundary,
    };
    if (message.type === "test_ack") {
      await prisma.$transaction(async client => {
        await mutateActiveSession(session, "ADVANCE", message, signedPayload, client);
        const result = await mutatePrintingTestLabelJob({
          client, requestId: connectorBoundary.requestId, operation: "ACK", printerId: session.printerId,
          connector: { ...connectorBoundary, executionGeneration: session.legacyExecutionGeneration ?? session.executionGeneration },
          job: {
            testJobId: input.testJobId,
            metadata: { ...input.metadata, signedMessageDigest: hash(signedPayload) },
            // The signature covers the ACK and claim identity. These fields come from the same
            // authenticated socket and PostgreSQL checks them against the immutable server claim.
            serverBound: { payloadHash: message.payloadHash, queue: session.selectedPrinterId, printPath: message.printPath },
          },
        });
        if (result?.matched !== true) throw Object.assign(new Error("Diagnostic acknowledgement did not match."), { statusCode: 409 });
      });
      publishPrinterConnectionChangeForUser(session.manufacturerId);
      return { ok: true as const };
    }
    await mutateActiveSession(session, "ADVANCE", message, signedPayload);
    if (message.type === "test_unknown_fenced" || message.type === "test_completion_unavailable") {
      const settle = message.type === "test_unknown_fenced";
      if (settle && (!isLocalAgentBuildAtLeast(session.connectorVersion, DIAGNOSTIC_FENCE_MIN_VERSION) || !message.chunkId ||
          !message.executionGeneration || !/^[a-f0-9]{64}$/.test(message.payloadHash || ""))) {
        throw Object.assign(new Error("Diagnostic fence evidence is incomplete."), { statusCode: 409 });
      }
      await mutatePrintingTestLabelJob({
        requestId: connectorBoundary.requestId,
        operation: settle ? "SETTLE_UNKNOWN" : "COMPLETION_UNAVAILABLE",
        printerId: session.printerId,
        connector: { ...connectorBoundary, diagnosticRecoveryVersion: "1",
          diagnosticRecoveryGeneration: message.executionGeneration },
        job: { testJobId: input.testJobId, recoveryRequestId: message.chunkId, payloadHash: message.payloadHash },
      });
    } else if (message.type === "test_confirmed") await confirmLocalAgentPrinterTestJob({
      ...input,
      payloadType: (message.payloadType || PrintPayloadType.ZPL) as PrintPayloadType,
      deviceJobRef: message.deviceJobRef || null,
      confirmationMode: "LOCAL_QUEUE",
    });
    else await failLocalAgentPrinterTestJob({
      printerId: session.printerId,
      testJobId: input.testJobId,
      reason: message.error || "Connector reported test-label failure.",
      connectorBoundary,
    });
    publishPrinterConnectionChangeForUser(session.manufacturerId);
    return { ok: true as const };
  }

  const chunk = state.chunks.get(String(message.chunkId || ""));
  if (!chunk || (message.printItemId && message.printItemId !== chunk.itemId)
      || (message.printJobId && message.printJobId !== chunk.jobId)
      || (message.payloadHash && message.payloadHash !== chunk.payloadHash)) {
    throw Object.assign(new Error("Print item does not belong to this connector chunk."), {
      statusCode: 403,
      errorCode: "chunk_item_mismatch",
    });
  }
  const terminal = ["chunk_confirmed", "label_confirmed"].includes(message.type) ? "CONFIRM"
    : ["chunk_failed", "label_failed"].includes(message.type) ? "FAIL" : null;
  if (chunk.terminal) {
    if (terminal === chunk.terminal) return { ok: true as const };
    throw Object.assign(new Error("Connector receipt conflicts with terminal state."), {
      statusCode: 409, errorCode: "terminal_receipt_conflict",
    });
  }
  const call = (operation: "ACK" | "CONFIRM" | "FAIL") => prisma.$transaction(async (client) => {
    await mutateActiveSession(session, "ADVANCE", message, signedPayload, client);
    return recordConnectorEvent({
      registrationId: session.registrationId,
      agentId: session.agentId,
      deviceFingerprint: session.deviceFingerprint,
      nonce: nonce(message.nonce),
      issuedAt: message.issuedAt,
      requestId: randomUUID(),
      operation,
      jobId: chunk.jobId,
      itemId: chunk.itemId,
      printerId: session.printerId,
      payloadHash: message.payloadHash || chunk.payloadHash,
      deviceJobRef: message.deviceJobRef || null,
      details: {
        sessionId: session.id,
        chunkId: message.chunkId,
        messageSeq: message.messageSeq,
        bytesWritten: message.bytesWritten || null,
        ...(message.type === "label_spooled" && message.spoolIdentity ? { spoolIdentity: message.spoolIdentity } : {}),
        reason: message.error || null,
        attemptId: chunk.attemptId,
        outcomeIndeterminate: message.type === "label_failed" && message.error === "physical_outcome_unconfirmed",
      },
      client,
    });
  });
  if (["chunk_ack","chunk_spooled","label_spooled"].includes(message.type)) {
    await call("ACK");
    chunk.acknowledged = true;
  } else if (["chunk_confirmed","label_confirmed"].includes(message.type)) {
    if (!chunk.acknowledged) {
      throw Object.assign(new Error("A signed print acknowledgement is required before confirmation."), {
        statusCode: 409, errorCode: "print_ack_required",
      });
    }
    await call("CONFIRM");
    chunk.terminal = "CONFIRM";
  } else {
    await call("FAIL");
    chunk.terminal = "FAIL";
  }
  if (terminal) {
    const bumps = await Promise.allSettled([bumpCacheNamespaceVersion("print-jobs"), bumpCacheNamespaceVersion("dashboard-snapshot")]);
    if (bumps.some(result => result.status === "rejected")) {
      logger.warn("Print-receipt cache invalidation failed", { printJobId: chunk.jobId, operation: terminal });
    }
  }
  // Retain only a bounded receipt window; evicted identities fail closed.
  const completed = [...state.chunks].filter(([, receipt]) => receipt.terminal);
  for (const [id] of completed.slice(0, Math.max(0, completed.length - 128))) state.chunks.delete(id);
  await publishPrintJobViewEvent({
    printJobId: chunk.jobId,
    manufacturerId: session.manufacturerId,
    licenseeId: chunk.licenseeId,
    batchId: chunk.batchId,
    type: message.type,
    reason: "printer_session_progress",
  });
  return { ok: true as const };
};
