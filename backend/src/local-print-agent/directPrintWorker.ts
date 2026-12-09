import os from "os";
import { createHash } from "crypto";
import WebSocket from "ws";
import type { IncomingMessage } from "http";

import { listLocalPrinters, resolveDiscoveredPrinter, waitForLocalPrintJobCompletion } from "./cups";
import { fenceDiagnosticDispatch, reserveAutomaticDispatch } from "./dispatchJournal";
import { assertOrdinarySubmissionOpen, maintenanceFenced, ordinaryConnectorStopping, runUnfencedWork, trackConnectorWork } from "./maintenanceFence";
import { printLabel, validateZplPayloadForRawPrint } from "./render";
import type { ZebraCompletionObservation, ZebraExchange } from "./zebraHostVerification";
import { loadAgentState } from "./state";
import { buildPrinterAgentActionPayload, buildPrinterAgentSessionPayload, signPrinterAgentPayload } from "../services/printerAgentSigningService";
import {
  LOCAL_AGENT_CAPABILITIES,
  LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
  LOCAL_AGENT_TRANSPORT_DIAGNOSTICS_VERSION,
} from "../services/localAgentProtocol";
import { buildPrintPayloadDiagnostics } from "../printing/printPayloadSafety";
import { randomOpaqueToken } from "./crypto";
import { resolveLocalPrintAgentBuildVersion, resolveLocalPrintAgentVersion } from "./version";
import { createWindowsRecoverySocket, readWindowsRecoveryConfig, type WindowsLegacyQualification } from "./windowsRecoverySocket";
import { createWindowsZebraUsbExchange } from "./zebraWindowsUsb";
import { persistSignedPrintCompletion, type RecoveryBinding } from "./printRecoveryClient";

interface ConnectorWorkPayload {
  heartbeatAdmission?: number;
  messageSeq?: number;
  type?: string | null;
  chunkId?: string | null;
  printJobId?: string | null;
  printSessionId?: string | null;
  completionCorrelation?: string | null;
  qrIdentity?: string | null;
  executionGeneration?: string | null;
  reportWindowsSpoolIdentity?: boolean;
  printItemId?: string | null;
  attemptId?: string | null;
  testJobId?: string | null;
  expiresAt?: string | null;
  recoveryRequestId?: string | null;
  recoveryGeneration?: string | null;
  code?: string | null;
  scanUrl?: string | null;
  payloadContent?: string | null;
  payloadHash?: string | null;
  payloadType?: string | null;
  commandLanguage?: string | null;
  previewLabel?: string | null;
  printPath?: string | null;
  labelLanguage?: string | null;
  mediaSize?: string | null;
  selectedPrinterId?: string | null;
  selectedPrinterName?: string | null;
  sessionId?: string | null;
  registrationId?: string | null;
  error?: string | null;
  errorCode?: string | null;
  reason?: string | null;
  printer?: {
    id?: string;
    name?: string;
    selectedPrinterName?: string;
    selectedPrinterId?: string;
    nativePrinterId?: string;
    dpi?: number;
    languages?: string[];
  } | null;
  calibrationProfile?: Record<string, unknown> | null;
  labels?: ConnectorWorkPayload[];
}

export const validateConnectorZplAttempt = (content: string, payloadType: string | null | undefined, printer: ConnectorWorkPayload["printer"]) => {
  if (String(payloadType || "").toUpperCase() !== "ZPL") return;
  validateZplPayloadForRawPrint(content, {
    printerName: printer?.name || null,
    printerLanguages: Array.isArray(printer?.languages) ? printer.languages : [],
    printerDpi: Number(printer?.dpi || 0) || null,
  });
};
const responseRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === "object" ? value as Record<string, unknown> : {};

const errorInfo = (value: unknown) => {
  const entry: Record<string, unknown> = value !== null && typeof value === "object" ? value as Record<string, unknown> : {};
  const text = (key: string) => typeof entry[key] === "string" ? entry[key] as string : undefined;
  const cause = entry.cause !== null && typeof entry.cause === "object" ? entry.cause as Record<string, unknown> : {};
  return {
    ...entry,
    message: text("message"),
    errorCode: text("errorCode"),
    localAgentStage: text("localAgentStage"),
    serverTime: entry.serverTime,
    timestampSkewSeconds: entry.timestampSkewSeconds,
    requestId: entry.requestId,
    validationIssuePaths: entry.validationIssuePaths,
    missingFields: entry.missingFields,
    status: entry.status,
    code: entry.code,
    errno: entry.errno,
    cause: { code: cause.code },
  };
};

const DIRECT_PRINT_POLL_MS = Math.max(2000, Number(process.env.PRINT_AGENT_DIRECT_POLL_MS || 4000) || 4000);
const DIRECT_PRINT_MAX_BACKOFF_MS = Math.max(
  DIRECT_PRINT_POLL_MS,
  Number(process.env.PRINT_AGENT_DIRECT_MAX_BACKOFF_MS || 30_000) || 30_000
);
const DIRECT_PRINT_IDLE_MIN_BACKOFF_MS = Math.max(
  15_000,
  Number(process.env.PRINT_AGENT_DIRECT_IDLE_MIN_BACKOFF_MS || 20_000) || 20_000
);
const DIRECT_PRINT_ACTIVE_WAKE_WINDOW_MS = Math.max(
  5_000,
  Math.min(30_000, Number(process.env.PRINT_AGENT_DIRECT_ACTIVE_WAKE_WINDOW_MS || 15_000) || 15_000)
);
const DIRECT_PRINT_ACTIVE_WAKE_MAX_CLAIMS = Math.max(
  1,
  Math.min(6, Number(process.env.PRINT_AGENT_DIRECT_ACTIVE_WAKE_MAX_CLAIMS || 4) || 4)
);
const DIRECT_PRINT_ACTIVE_WAKE_RETRY_MS = Math.max(
  750,
  Math.min(5_000, Number(process.env.PRINT_AGENT_DIRECT_ACTIVE_WAKE_RETRY_MS || 1_000) || 1_000)
);
const PRINT_AGENT_SESSION_MODE = String(process.env.PRINT_AGENT_SESSION_MODE || "websocket").trim().toLowerCase();
const PRINT_AGENT_SESSION_HEARTBEAT_MS = Math.max(10_000, Number(process.env.PRINT_AGENT_SESSION_HEARTBEAT_MS || 15_000) || 15_000);
export const startPersistentHeartbeatLoop = (heartbeat: () => void | Promise<void>, intervalMs: number) => {
  let inFlight = false;
  const tick = () => {
    if (inFlight) return;
    inFlight = true;
    try {
      const result = heartbeat();
      void Promise.resolve(result).finally(() => { inFlight = false; });
    } catch (error) {
      inFlight = false;
      throw error;
    }
  };
  tick();
  return setInterval(tick, intervalMs);
};
export const runPersistentSelectionHeartbeat = async (
  boundPrinterId: string,
  readSelection: () => Promise<string | null>,
  sendHeartbeat: () => Promise<void>,
  selectionChanged: () => boolean
) => {
  if (await readSelection() !== boundPrinterId) {
    if (!selectionChanged()) return false;
  }
  await sendHeartbeat();
  return true;
};
const PRINT_AGENT_SESSION_RECONNECT_MAX_MS = Math.max(15_000, Number(process.env.PRINT_AGENT_SESSION_RECONNECT_MAX_MS || 60_000) || 60_000);
export const createPersistentSessionSocket = (url: string, handshakeTimeout = 30_000) =>
  new WebSocket(url, { handshakeTimeout });
const AGENT_VERSION = resolveLocalPrintAgentVersion(process.env.PRINT_AGENT_VERSION);
const AGENT_BUILD_VERSION = resolveLocalPrintAgentBuildVersion(process.env.PRINT_AGENT_VERSION, process.env.PRINT_AGENT_BUILD_VERSION);
const sha256Hex = (value: string) => createHash("sha256").update(value).digest("hex");
const sha256Short = (value: unknown) => {
  const normalized = String(value || "").trim();
  return normalized ? sha256Hex(normalized).slice(0, 16) : null;
};

const safeDiagnosticValue = (value: unknown, max = 160) => {
  const source = Array.isArray(value) ? value.join(",") : String(value || "");
  const normalized = source.replace(/[\r\n\t]+/g, " ").replace(/\s+/g, " ").trim();
  return normalized ? normalized.slice(0, max) : null;
};

const safeDiagnosticToken = (value: unknown, max = 64) =>
  String(safeDiagnosticValue(value, max) || "")
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, max) || null;

const safeRejectHeaderNames = [
  "server",
  "via",
  "x-cache",
  "x-amz-cf-pop",
  "x-amz-cf-id",
  "date",
  "content-type",
  "content-length",
  "x-request-id",
];

export const buildSafePersistentSessionRejectHeaders = (headers: Record<string, unknown> = {}) => {
  const safeHeaders: Record<string, string> = {};
  for (const name of safeRejectHeaderNames) {
    const value = safeDiagnosticValue(headers[name], name === "x-amz-cf-id" ? 120 : 160);
    if (value) safeHeaders[name] = value;
  }
  return safeHeaders;
};

export const buildPersistentSessionRejectReasonCode = (statusCode: number | null, headers: Record<string, unknown> = {}) => {
  const explicit = safeDiagnosticToken(headers["x-mscqr-reject-code"], 80);
  if (explicit) return explicit;
  const parts = [`http_${statusCode || "upgrade_rejected"}`];
  const xCache = safeDiagnosticToken(headers["x-cache"], 48);
  const server = safeDiagnosticToken(headers.server, 32);
  if (xCache) parts.push(`xcache_${xCache}`);
  if (server) parts.push(`server_${server}`);
  return parts.join(";").slice(0, 180);
};

const SENSITIVE_REJECT_BODY_FIELDS = "privateKeyPem|publicKeyPem|heartbeatSignature|signature|token|cookie|csrf|authorization";

export const sanitizePersistentSessionRejectBodyPreview = (body: string, maxChars = 500) =>
  String(body || "")
    .replace(/-----BEGIN [^-]+-----[\s\S]*?(?:-----END [^-]+-----|$)/g, "<redacted-pem>")
    .replace(
      new RegExp(`("(?:${SENSITIVE_REJECT_BODY_FIELDS})"\\s*:\\s*")[^"]*(?:"|$)`, "gi"),
      (match, prefix) => `${prefix}<redacted>${match.endsWith("\"") ? "\"" : ""}`
    )
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer <redacted>")
    .slice(0, maxChars);

export const readPersistentSessionRejectBodyPreview = (response: IncomingMessage, maxChars = 500) =>
  new Promise<string | null>((resolve) => {
    const rawPreviewMaxChars = Math.max(maxChars * 8, 4_096);
    let preview = "";
    let settled = false;
    let timer: NodeJS.Timeout | null = null;
    const finish = () => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolve(sanitizePersistentSessionRejectBodyPreview(preview, maxChars).trim() || null);
    };
    timer = setTimeout(finish, 2_000);
    try {
      response?.setEncoding?.("utf8");
      response?.on?.("data", (chunk: unknown) => {
        if (preview.length >= rawPreviewMaxChars) return;
        preview += String(chunk || "").slice(0, rawPreviewMaxChars - preview.length);
      });
      response?.on?.("end", finish);
      response?.on?.("error", finish);
      response?.on?.("aborted", finish);
      if (response?.readableEnded || response?.complete) finish();
    } catch {
      finish();
    }
  });

export const buildPersistentSessionConnectDiagnostics = (params: {
  backendUrl: string;
  sessionUrl: string;
  selectedPrinterId: string;
  agentId: string;
  deviceFingerprint: string;
}) => {
  const session = new URL(params.sessionUrl);
  const backend = new URL(normalizeBackendBaseUrl(params.backendUrl));
  return {
    sessionUrlOrigin: session.origin,
    sessionUrlPathname: session.pathname,
    backendBaseOrigin: backend.origin,
    selectedPrinterId: params.selectedPrinterId,
    agentIdHash: sha256Short(params.agentId),
    deviceFingerprintHash: sha256Short(params.deviceFingerprint),
    buildVersion: AGENT_BUILD_VERSION || AGENT_VERSION,
    supportsPersistentPrintSession: LOCAL_AGENT_CAPABILITIES.supportsPersistentPrintSession === true,
    proxyEnvPresent: {
      HTTPS_PROXY: Boolean(process.env.HTTPS_PROXY),
      HTTP_PROXY: Boolean(process.env.HTTP_PROXY),
      NO_PROXY: Boolean(process.env.NO_PROXY),
    },
  };
};

const clampRetryAfterMs = (value: unknown) => {
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0) return DIRECT_PRINT_POLL_MS;
  return Math.max(DIRECT_PRINT_POLL_MS, Math.min(DIRECT_PRINT_MAX_BACKOFF_MS, Math.floor(parsed)));
};

const addRetryJitterMs = (value: number) => {
  const jitter = Math.floor(Math.random() * Math.min(5_000, Math.max(500, Math.floor(value * 0.2))));
  return clampRetryAfterMs(value + jitter);
};

export const resolveNoWorkRetryAfterMs = (serverRetryAfterMs: unknown, noWorkCount: number) => {
  const serverRetry = clampRetryAfterMs(serverRetryAfterMs);
  const exponent = Math.min(3, Math.max(0, noWorkCount - 1));
  const idleMax = Math.max(DIRECT_PRINT_MAX_BACKOFF_MS, DIRECT_PRINT_IDLE_MIN_BACKOFF_MS);
  const idleBackoff = Math.min(idleMax, DIRECT_PRINT_IDLE_MIN_BACKOFF_MS * 2 ** exponent);
  return Math.max(DIRECT_PRINT_IDLE_MIN_BACKOFF_MS, addRetryJitterMs(Math.max(serverRetry, idleBackoff)));
};

export const resolveActiveWakeRetryAfterMs = (attempt: number) => {
  const exponent = Math.min(3, Math.max(0, attempt - 1));
  const base = Math.min(5_000, Math.max(DIRECT_PRINT_POLL_MS, DIRECT_PRINT_ACTIVE_WAKE_RETRY_MS * 2 ** exponent));
  const jitter = Math.floor(Math.random() * Math.min(500, Math.max(100, Math.floor(base * 0.1))));
  return Math.min(5_000, base + jitter);
};

export const isCloudConnectivityError = (error: unknown) => {
  const code = String(errorInfo(error).code || errorInfo(error).cause?.code || errorInfo(error).errno || "").toUpperCase();
  const message = String(errorInfo(error).message || error || "").toLowerCase();
  return (
    ["ENOTFOUND", "ETIMEDOUT", "ECONNRESET", "ECONNREFUSED", "EAI_AGAIN", "ENETUNREACH", "EHOSTUNREACH"].includes(code) ||
    message.includes("fetch failed") ||
    message.includes("network") ||
    message.includes("timed out")
  );
};

export const isBackendRateLimitError = (error: unknown) => Number(errorInfo(error).status || 0) === 429;

export const resolveConnectivityRetryAfterMs = (failureCount: number) => {
  const exponent = Math.min(5, Math.max(0, failureCount - 1));
  const base = Math.min(DIRECT_PRINT_MAX_BACKOFF_MS, DIRECT_PRINT_POLL_MS * 2 ** exponent);
  const jitter = Math.floor(Math.random() * Math.min(2_500, Math.max(500, Math.floor(base * 0.2))));
  return clampRetryAfterMs(base + jitter);
};

const resolveBackendUrl = async () => {
  const state = await loadAgentState();
  const configured = String(
    state.backendUrl || process.env.PRINT_AGENT_BACKEND_URL || process.env.PRINT_GATEWAY_BACKEND_URL || ""
  )
    .trim()
    .replace(/\/+$/, "");
  return configured ? normalizeBackendBaseUrl(configured) : null;
};

const buildSignedBody = async (params: {
  action: "claim" | "ack" | "confirm" | "fail" | "dispatch_intent" | "abort_unsubmitted";
  printerId: string;
  printJobId?: string | null;
  printItemId?: string | null;
  registrationId?: string | null;
  attemptId?: string | null;
  journalState?: "ATTEMPT_RESERVED" | "NOT_RESERVED";
  payloadHash?: string | null;
  reason?: string | null;
}) => {
  const state = await loadAgentState();
  const issuedAt = new Date().toISOString();
  const nonce = randomOpaqueToken(12);
  const signedPayload = buildPrinterAgentActionPayload({
    action: params.action,
    agentId: state.agentId,
    deviceFingerprint: state.deviceFingerprint,
    printerId: params.printerId,
    printJobId: params.printJobId || null,
    printItemId: params.printItemId || null,
    nonce,
    issuedAt,
    dispatchEvidenceVersion: params.action === "claim" || Boolean(params.attemptId) ? 1 : null,
    registrationId: params.registrationId,
    attemptId: params.attemptId,
    journalState: params.journalState,
    payloadHash: params.payloadHash,
    reason: params.reason,
  });

  return {
    state,
    body: {
      agentId: state.agentId,
      deviceFingerprint: state.deviceFingerprint,
      printerId: params.printerId,
      issuedAt,
      nonce,
      signature: signPrinterAgentPayload(state.privateKeyPem, signedPayload),
      ...(params.action === "claim" || params.attemptId ? { dispatchEvidenceVersion: 1 as const } : {}),
      ...(params.registrationId ? { registrationId: params.registrationId } : {}),
      ...(params.attemptId ? { attemptId: params.attemptId } : {}),
      ...(params.journalState ? { journalState: params.journalState } : {}),
      ...(params.payloadHash ? { payloadHash: params.payloadHash } : {}),
    },
  };
};

const postBackend = async <T>(path: string, body: Record<string, unknown>) => {
  const backendUrl = await resolveBackendUrl();
  if (!backendUrl) return null;

  const response = await fetch(`${backendUrl}/api${path}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });

  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = Object.assign(
      new Error(String(responseRecord(payload).error || `Direct-print agent request failed: HTTP ${response.status}`)),
      {
        status: response.status,
        errorCode: responseRecord(payload).errorCode || responseRecord(payload).code || null,
        requestId: responseRecord(payload).requestId || response.headers.get("x-request-id") || null,
        validationIssuePaths: responseRecord(responseRecord(payload).details).validationIssuePaths || [],
        missingFields: responseRecord(responseRecord(payload).details).missingFields || [],
        serverTime: responseRecord(payload).serverTime || null,
        timestampSkewSeconds: responseRecord(payload).timestampSkewSeconds ?? null,
        retryAfterMs: responseRecord(payload).retryAfterMs ?? null,
      }
    );
    throw error;
  }
  return payload as T;
};

type SessionProgressType =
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

type SessionContext = {
  sessionId: string;
  registrationId: string;
  selectedPrinterId: string;
  connectorVersion: string;
  messageSeq: number;
  attemptedChunkIds?: Set<string>;
  pendingProgress?: Set<number>;
};

type PersistentPrintSessionStatus = {
  mode: "websocket" | "rest" | "polling";
  supported: boolean;
  connected: boolean;
  sessionId: string | null;
  registrationId: string | null;
  selectedPrinterId: string | null;
  lastConnectedAt: string | null;
  lastHeartbeatAt: string | null;
  lastDisconnectedAt: string | null;
  lastError: string | null;
  lastRejectReasonCode: string | null;
};

const persistentPrintSessionStatus: PersistentPrintSessionStatus = {
  mode: "websocket",
  supported: true,
  connected: false,
  sessionId: null,
  registrationId: null,
  selectedPrinterId: null,
  lastConnectedAt: null,
  lastHeartbeatAt: null,
  lastDisconnectedAt: null,
  lastError: null,
  lastRejectReasonCode: null,
};

export const getPersistentPrintSessionStatus = () => ({ ...persistentPrintSessionStatus });

const updatePersistentSessionStatus = (patch: Partial<PersistentPrintSessionStatus>) => {
  Object.assign(persistentPrintSessionStatus, patch);
};

export const normalizeBackendBaseUrl = (backendUrl: string) => {
  const trimmed = String(backendUrl || "").trim().replace(/\/+$/, "");
  return trimmed.replace(/\/api$/i, "");
};

export const resolveSessionUrl = (backendUrl: string) => {
  const url = new URL(`${normalizeBackendBaseUrl(backendUrl)}/api/printer-agent/session`);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return url.toString();
};

export const buildSelectedPrinterHealth = (
  selectedPrinterId: string,
  persistedSelectedPrinterId: string | null,
  inventory: Awaited<ReturnType<typeof listLocalPrinters>>,
  now = () => new Date(),
): Record<string, unknown> => {
  const selected = inventory.printers.find((printer) => printer.printerId === selectedPrinterId);
  const source = inventory.diagnostics?.selectedSource;
  const command = source === "cim" ? inventory.diagnostics?.commands?.fallback
    : source === "powershell-get-printer" ? inventory.diagnostics?.commands?.primary : null;
  return {
    healthVersion: 1,
    selectedPrinterId,
    // Concurrent Windows callers share the original observation timestamp.
    observedAt: inventory.observedAt ?? now().toISOString(),
    discovered: Boolean(selected && persistedSelectedPrinterId === selectedPrinterId),
    queueAvailable: Boolean(!maintenanceFenced() && selected && !inventory.error && (!command || command.exitCode === 0) && !selected.queueHasErrors
      && !(selected.stuckJobCount && selected.stuckJobCount > 0)
      && !(selected.retainedJobCount && selected.retainedJobCount > 0)
      && (process.platform !== "win32" || /^(normal|idle|printing|warmup|warming up|PrinterStatus (0|3|4|5)|0|3|4|5)$/i.test(selected.queueStatus || ""))
      && !/paused|offline|error|unavailable/i.test(selected.queueStatus || "")),
    online: selected?.online === true,
  };
};

export const observeSelectedPrinterHealth = async (
  selectedPrinterId: string,
  persistedSelectedPrinterId: string | null,
  readInventory: typeof listLocalPrinters = listLocalPrinters,
  now = () => new Date(),
) => buildSelectedPrinterHealth(selectedPrinterId, persistedSelectedPrinterId, await readInventory(), now);

export const buildSignedSessionMessage = async (params: {
  type: "hello" | SessionProgressType;
  session?: SessionContext | null;
  selectedPrinterId: string;
  selectedPrinterName?: string | null;
  chunkId?: string | null;
  printJobId?: string | null;
  printItemId?: string | null;
  testJobId?: string | null;
  deviceJobRef?: string | null;
  spoolIdentity?: { documentName: string; submittedAt: string };
  payloadHash?: string | null;
  bytesWritten?: number | null;
  printPath?: string | null;
  labelLanguage?: string | null;
  payloadType?: string | null;
  error?: string | null;
  printerHealth?: Record<string, unknown> | null;
  receiptRecoveryVersion?: 1;
  workAdmission?: () => "ready" | "busy" | "draining";
  transmit?: (frame: { messageSeq: number | null }) => void;
  executionGeneration?: string;
  executionDeviceSerial?: string;
}) => {
  const state = await loadAgentState();
  if (params.type === "heartbeat") {
    params.printerHealth = {
      ...params.printerHealth,
      ...(maintenanceFenced()
        ? { healthVersion: 1, selectedPrinterId: params.selectedPrinterId, observedAt: new Date().toISOString(),
          discovered: false, queueAvailable: false, online: false }
        : await observeSelectedPrinterHealth(params.selectedPrinterId, state.selectedPrinterId)),
    };
  }
  // Discovery can finish after STOP. Decide acquisition at signing time.
  const workAdmission = params.type === "heartbeat" ? params.workAdmission?.() : undefined;
  const issuedAt = new Date().toISOString();
  const nonce = randomOpaqueToken(12);
  const messageSeq = params.type === "hello" ? null : (params.session!.messageSeq += 1);
  const connectorVersion = AGENT_BUILD_VERSION || AGENT_VERSION;
  const signedPayload = buildPrinterAgentSessionPayload({
    messageType: params.type,
    workAdmission,
    printerHealth: params.printerHealth,
    registrationId: params.session?.registrationId || null,
    agentId: state.agentId,
    deviceFingerprint: state.deviceFingerprint,
    selectedPrinterId: params.selectedPrinterId,
    connectorVersion,
    dispatchEvidenceVersion: params.type === "hello" && params.printerHealth?.dispatchEvidenceVersion === 1 ? 1 : null,
    receiptRecoveryVersion: params.type === "hello" ? params.receiptRecoveryVersion : undefined,
    spoolIdentity: params.spoolIdentity,
    deviceJobRef: params.deviceJobRef,
    executionGeneration: params.type === "heartbeat" || params.type === "test_unknown_fenced" ? params.executionGeneration : undefined,
    payloadHash: params.payloadHash,
    executionDeviceSerial: params.type === "heartbeat" ? params.executionDeviceSerial : undefined,
    sessionId: params.session?.sessionId || null,
    chunkId: params.chunkId || null,
    printJobId: params.printJobId || null,
    printItemId: params.printItemId || null,
    testJobId: params.testJobId || null,
    messageSeq,
    nonce,
    issuedAt,
  });
  const common = {
    type: params.type,
    nonce,
    issuedAt,
    signature: signPrinterAgentPayload(state.privateKeyPem, signedPayload),
  };
  if (params.type === "hello") {
    return {
      ...common,
      agentId: state.agentId,
      deviceFingerprint: state.deviceFingerprint,
      selectedPrinterId: params.selectedPrinterId,
      connectorVersion,
      registrationId: null,
      selectedPrinterName: params.selectedPrinterName || null,
      printerHealth: params.printerHealth || null,
      ...(params.receiptRecoveryVersion ? { receiptRecoveryVersion: params.receiptRecoveryVersion } : {}),
    };
  }
  const frame = {
    ...common,
    sessionId: params.session!.sessionId,
    chunkId: params.chunkId || null,
    printJobId: params.printJobId || null,
    printItemId: params.printItemId || null,
    testJobId: params.testJobId || null,
    messageSeq,
    ...(workAdmission ? { workAdmission } : {}),
    ...(params.deviceJobRef ? { deviceJobRef: params.deviceJobRef } : {}),
    ...(params.spoolIdentity ? { spoolIdentity: params.spoolIdentity } : {}),
    ...(params.payloadHash ? { payloadHash: params.payloadHash } : {}),
    ...(params.bytesWritten ? { bytesWritten: Math.floor(params.bytesWritten) } : {}),
    ...(params.printPath ? { printPath: params.printPath } : {}),
    ...(params.labelLanguage ? { labelLanguage: params.labelLanguage } : {}),
    ...(params.payloadType ? { payloadType: params.payloadType } : {}),
    ...(params.error ? { error: params.error } : {}),
    ...(params.printerHealth ? { printerHealth: params.printerHealth } : {}),
    ...(params.executionGeneration !== undefined ? { executionGeneration: params.executionGeneration,
      executionDeviceSerial: params.executionDeviceSerial } : {}),
  };
  params.transmit?.(frame);
  return frame;
};

const sendSessionMessage = async (
  ws: WebSocket,
  session: SessionContext,
  selectedPrinterId: string,
  params: Omit<Parameters<typeof buildSignedSessionMessage>[0], "session" | "selectedPrinterId">
) => {
  if (ws.readyState !== WebSocket.OPEN) throw new Error("Printer session is not connected.");
  await buildSignedSessionMessage({
    ...params,
    session,
    selectedPrinterId,
    transmit: frame => {
      if (ws.readyState !== WebSocket.OPEN) throw new Error("Printer session is not connected.");
      if (params.type === "heartbeat" && !params.workAdmission && ordinaryConnectorStopping()) return;
      if (params.type !== "heartbeat" && frame.messageSeq != null) session.pendingProgress?.add(frame.messageSeq);
      ws.send(JSON.stringify(frame));
    },
  });
};

const optionalString = (value: unknown) => {
  const normalized = String(value || "").trim();
  return normalized || undefined;
};

const claimNextLocalJob = async () => {
  const state = await loadAgentState();
  const inventory = await listLocalPrinters();
  const selection = resolveDiscoveredPrinter(inventory.printers, state.selectedPrinterId);
  const selectedPrinterId = String(selection.printerId || "").trim();
  if (!selectedPrinterId || !state.selectedPrinterId) {
    return { success: true, data: null, retryAfterMs: DIRECT_PRINT_IDLE_MIN_BACKOFF_MS };
  }
  const signed = await buildSignedBody({
    action: "claim",
    printerId: selectedPrinterId,
  });

  return postBackend<{ success: boolean; data?: ConnectorWorkPayload; retryAfterMs?: number }>("/printer-agent/local/claim", {
    ...signed.body,
    protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
    buildVersion: AGENT_BUILD_VERSION,
    transportDiagnosticsVersion: LOCAL_AGENT_TRANSPORT_DIAGNOSTICS_VERSION,
    capabilities: LOCAL_AGENT_CAPABILITIES,
    selectedPrinterId,
    ...(optionalString(selection.printerName) ? { selectedPrinterName: optionalString(selection.printerName) } : {}),
    deviceName: os.hostname(),
    agentVersion: AGENT_VERSION,
  });
};

const recordDispatchEvidence = async (input: {
  action: "dispatch_intent" | "abort_unsubmitted";
  printerId: string; registrationId: string; printJobId: string; printItemId: string;
  attemptId: string; payloadHash: string; journalState: "ATTEMPT_RESERVED" | "NOT_RESERVED";
  reason?: string;
}) => {
  const signed = await buildSignedBody(input);
  const response = await postBackend<{ success: boolean; data?: { authorized?: boolean } }>(
    input.action === "dispatch_intent" ? "/printer-agent/local/dispatch-intent" : "/printer-agent/local/abort-unsubmitted",
    { ...signed.body, printJobId: input.printJobId, printItemId: input.printItemId,
      ...(input.reason ? { reason: input.reason } : {}) }
  );
  if (!response?.success || (input.action === "dispatch_intent" && response.data?.authorized !== true)) {
    throw new Error("Backend dispatch authorization was not committed.");
  }
};

const ackLocalJob = async (payload: {
  printerId: string;
  printJobId: string;
  registrationId?: string;
  attemptId?: string;
  printSessionId?: string | null;
  printItemId: string;
  code?: string | null;
  payloadHash: string;
  printPath: string;
  labelLanguage: string;
  jobRef?: string | null;
  markDispatched?: boolean;
  bytesWritten?: number | null;
  queueConfirmationUnavailable?: boolean;
}) => {
  const signed = await buildSignedBody({
    action: "ack",
    printerId: payload.printerId,
    printJobId: payload.printJobId,
    printItemId: payload.printItemId,
    registrationId: payload.registrationId,
    attemptId: payload.attemptId,
    payloadHash: payload.attemptId ? payload.payloadHash : null,
  });

  const markDispatched = payload.markDispatched !== false;
  const bytesWritten = Number(payload.bytesWritten || 0);
  const body = {
    ...signed.body,
    protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
    buildVersion: AGENT_BUILD_VERSION,
    printJobId: payload.printJobId,
    ...(payload.printSessionId ? { printSessionId: payload.printSessionId } : {}),
    printItemId: payload.printItemId,
    ...(payload.code ? { code: payload.code } : {}),
    payloadHash: payload.payloadHash,
    ...(bytesWritten > 0 ? { bytesWritten: Math.floor(bytesWritten) } : {}),
    ...(payload.jobRef ? { deviceJobRef: payload.jobRef } : {}),
    markDispatched,
    ...(markDispatched
      ? {
          dispatchMetadata: {
            printPath: payload.printPath,
            labelLanguage: payload.labelLanguage,
            jobRef: payload.jobRef || null,
            queueConfirmationUnavailable: Boolean(payload.queueConfirmationUnavailable),
          },
        }
      : {}),
    agentMetadata: {
      deviceName: os.hostname(),
      agentVersion: AGENT_VERSION,
      protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
      buildVersion: AGENT_BUILD_VERSION,
      printPath: payload.printPath,
      labelLanguage: payload.labelLanguage,
      jobRef: payload.jobRef || null,
      queueConfirmationUnavailable: Boolean(payload.queueConfirmationUnavailable),
    },
  };

  try {
    await postBackend("/printer-agent/local/ack", body);
  } catch (error: unknown) {
    const failure = error !== null && typeof error === "object" ? error : new Error(String(error));
    throw Object.assign(failure, {
      localAgentStage: markDispatched ? "dispatch_ack" : "pre_spool_ack",
      spoolerAttempted: markDispatched,
    });
  }
};

const confirmLocalJob = async (payload: {
  printerId: string;
  printJobId: string;
  registrationId?: string;
  attemptId?: string;
  printItemId: string;
  payloadHash: string;
  printPath: string;
  labelLanguage: string;
  jobRef?: string | null;
  bytesWritten?: number | null;
}) => {
  const signed = await buildSignedBody({
    action: "confirm",
    printerId: payload.printerId,
    printJobId: payload.printJobId,
    printItemId: payload.printItemId,
    registrationId: payload.registrationId,
    attemptId: payload.attemptId,
    payloadHash: payload.attemptId ? payload.payloadHash : null,
  });

  const bytesWritten = Number(payload.bytesWritten || 0);
  await postBackend("/printer-agent/local/confirm", {
    ...signed.body,
    protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
    buildVersion: AGENT_BUILD_VERSION,
    printJobId: payload.printJobId,
    printItemId: payload.printItemId,
    payloadHash: payload.payloadHash,
    ...(bytesWritten > 0 ? { bytesWritten: Math.floor(bytesWritten) } : {}),
    deviceJobRef: payload.jobRef || null,
    agentMetadata: {
      deviceName: os.hostname(),
      agentVersion: AGENT_VERSION,
      protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
      buildVersion: AGENT_BUILD_VERSION,
      printPath: payload.printPath,
      labelLanguage: payload.labelLanguage,
      jobRef: payload.jobRef || null,
    },
  });
};

const failLocalJob = async (payload: {
  printerId: string;
  printJobId: string;
  printItemId: string;
  reason: string;
  registrationId?: string;
  attemptId?: string;
  payloadHash?: string;
}) => {
  const signed = await buildSignedBody({
    action: "fail",
    printerId: payload.printerId,
    printJobId: payload.printJobId,
    printItemId: payload.printItemId,
    registrationId: payload.registrationId,
    attemptId: payload.attemptId,
    payloadHash: payload.payloadHash,
    reason: payload.attemptId ? payload.reason : null,
  });

  await postBackend("/printer-agent/local/fail", {
    ...signed.body,
    protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
    buildVersion: AGENT_BUILD_VERSION,
    printJobId: payload.printJobId,
    printItemId: payload.printItemId,
    reason: payload.reason,
    agentMetadata: {
      deviceName: os.hostname(),
      agentVersion: AGENT_VERSION,
      protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
      buildVersion: AGENT_BUILD_VERSION,
    },
  });
};

const ackLocalTestJob = async (payload: {
  printerId: string;
  testJobId: string;
  payloadHash: string;
  payloadType?: string | null;
  printPath: string;
  labelLanguage: string;
  jobRef?: string | null;
  bytesWritten?: number | null;
}) => {
  const signed = await buildSignedBody({
    action: "ack",
    printerId: payload.printerId,
  });
  const bytesWritten = Number(payload.bytesWritten || 0);
  await postBackend("/printer-agent/local/test/ack", {
    ...signed.body,
    protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
    buildVersion: AGENT_BUILD_VERSION,
    testJobId: payload.testJobId,
    payloadHash: payload.payloadHash,
    payloadType: payload.payloadType || null,
    ...(bytesWritten > 0 ? { bytesWritten: Math.floor(bytesWritten) } : {}),
    deviceJobRef: payload.jobRef || null,
    agentMetadata: {
      deviceName: os.hostname(),
      agentVersion: AGENT_VERSION,
      protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
      buildVersion: AGENT_BUILD_VERSION,
      printPath: payload.printPath,
      labelLanguage: payload.labelLanguage,
      jobRef: payload.jobRef || null,
    },
  });
};

const confirmLocalTestJob = async (payload: {
  printerId: string;
  testJobId: string;
  payloadHash: string;
  payloadType?: string | null;
  printPath: string;
  labelLanguage: string;
  jobRef?: string | null;
  bytesWritten?: number | null;
}) => {
  const signed = await buildSignedBody({
    action: "confirm",
    printerId: payload.printerId,
  });
  const bytesWritten = Number(payload.bytesWritten || 0);
  await postBackend("/printer-agent/local/test/confirm", {
    ...signed.body,
    protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
    buildVersion: AGENT_BUILD_VERSION,
    testJobId: payload.testJobId,
    payloadHash: payload.payloadHash,
    payloadType: payload.payloadType || null,
    ...(bytesWritten > 0 ? { bytesWritten: Math.floor(bytesWritten) } : {}),
    deviceJobRef: payload.jobRef || null,
    agentMetadata: {
      deviceName: os.hostname(),
      agentVersion: AGENT_VERSION,
      protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
      buildVersion: AGENT_BUILD_VERSION,
      printPath: payload.printPath,
      labelLanguage: payload.labelLanguage,
      jobRef: payload.jobRef || null,
    },
  });
};

const failLocalTestJob = async (payload: {
  printerId: string;
  testJobId: string;
  reason: string;
}) => {
  const signed = await buildSignedBody({
    action: "fail",
    printerId: payload.printerId,
  });
  await postBackend("/printer-agent/local/test/fail", {
    ...signed.body,
    protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
    buildVersion: AGENT_BUILD_VERSION,
    testJobId: payload.testJobId,
    reason: payload.reason,
    agentMetadata: {
      deviceName: os.hostname(),
      agentVersion: AGENT_VERSION,
      protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
      buildVersion: AGENT_BUILD_VERSION,
    },
  });
};

export const isPreSpoolAckRejection = (error: unknown) =>
  String(errorInfo(error).localAgentStage || "") === "pre_spool_ack" &&
  (Number(errorInfo(error).status || 0) === 400 ||
    Number(errorInfo(error).status || 0) === 401 ||
    Number(errorInfo(error).status || 0) === 426 ||
    String(errorInfo(error).errorCode || "").includes("ack") ||
    String(errorInfo(error).errorCode || "") === "agent_timestamp_expired" ||
    String(errorInfo(error).errorCode || "") === "connector_update_required");

export const shouldReportLocalPrintFailureToBackend = (error: unknown, spoolerAttempted: boolean, attemptId?: string) => {
  if (errorInfo(error).errorCode === "dispatch_reconciliation_required") return false;
  if (attemptId) return spoolerAttempted;
  if (spoolerAttempted) return false;
  if (!spoolerAttempted && isPreSpoolAckRejection(error)) return false;
  return true;
};

export const validateClaimedLocalPrintJobForAttempt = (payload: ConnectorWorkPayload) => {
  const printJobId = String(payload?.printJobId || "").trim();
  const printSessionId = String(payload?.printSessionId || "").trim();
  const printItemId = String(payload?.printItemId || "").trim();
  const code = String(payload?.code || "").trim();
  const scanUrl = String(payload?.scanUrl || "").trim();
  const payloadContent = typeof payload?.payloadContent === "string" ? payload.payloadContent : "";
  const payloadHash = String(payload?.payloadHash || "").trim();
  if (!printJobId || !printItemId) throw Object.assign(new Error("Claim response is missing job or item identity."), { errorCode: "claim_identity_missing" });
  if (!code) throw Object.assign(new Error("Claim response is missing the QR code."), { errorCode: "claim_code_missing" });
  if (!scanUrl) throw Object.assign(new Error("Claim response is missing the scan URL."), { errorCode: "claim_scan_url_missing" });
  if (!payloadContent || !payloadHash) {
    throw Object.assign(new Error("Claim response is missing its approved print payload."), { errorCode: "claim_payload_missing" });
  }
  if (sha256Hex(payloadContent) !== payloadHash) {
    throw Object.assign(new Error("Claim response approved payload hash mismatch."), { errorCode: "claim_payload_hash_mismatch" });
  }
  return { printJobId, printSessionId, printItemId, code, scanUrl, payloadContent, payloadHash };
};

const runLocalDiagnosticTestJob = async (payload: ConnectorWorkPayload, printerId: string) => {
  const testJobId = String(payload?.testJobId || "").trim();
  const backendPrinterId = String(payload?.printer?.id || "").trim() || printerId;
  const payloadContent = typeof payload?.payloadContent === "string" ? payload.payloadContent : "";
  const payloadHash = String(payload?.payloadHash || "").trim();
  if (!testJobId || !payloadContent || !payloadHash) {
    throw Object.assign(new Error("Diagnostic test claim is missing its approved ZPL payload."), {
      errorCode: "test_claim_payload_missing",
    });
  }
  if (sha256Hex(payloadContent) !== payloadHash) {
    throw Object.assign(new Error("Diagnostic test payload hash mismatch."), { errorCode: "test_payload_hash_mismatch" });
  }
  const payloadDiagnostics = buildPrintPayloadDiagnostics({
    payloadType: payload.payloadType || "ZPL",
    labelLanguage: payload.commandLanguage || "ZPL",
    payloadContent,
  });
  console.info("local direct-print diagnostic test payload validated", {
    testJobId,
    printerName: String(payload.printer?.name || payload.selectedPrinterName || printerId).trim(),
    payloadDiagnostics,
  });
  validateConnectorZplAttempt(payloadContent, payload.payloadType || "ZPL", payload.printer);
  const expiresAt = Date.parse(payload.expiresAt || "");
  if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
    throw Object.assign(new Error("Diagnostic authorization expired before dispatch."), { errorCode: "diagnostic_expired" });
  }
  if (!await reserveAutomaticDispatch({ printJobId: `diagnostic:${testJobId}`, printItemId: `diagnostic:${testJobId}`, printerId: printerId, payloadHash })) {
    throw Object.assign(new Error("Diagnostic attempt requires reconciliation; replay refused."), { errorCode: "dispatch_reconciliation_required" });
  }
  try {
    if (expiresAt <= Date.now()) throw new Error("Diagnostic authorization expired before submission.");
    const result = await printLabel({
      printerId,
      printerName: String(payload.printer?.name || payload.selectedPrinterName || printerId).trim(),
      printerLanguages: Array.isArray(payload.printer?.languages) ? payload.printer.languages : [],
      printerDpi: Number(payload.printer?.dpi || 0) || null,
      calibrationProfile: null,
      request: {
        code: String(payload.code || "MSCQR-TEST").trim(),
        scanUrl: String(payload.scanUrl || "MSCQR-DIAGNOSTIC-TEST").trim(),
        payloadType: payload.payloadType || "ZPL",
        payloadContent,
        payloadHash,
        previewLabel: payload.previewLabel || "MSCQR TEST",
        copies: 1,
        printPath: "label-language",
        labelLanguage: payload.commandLanguage || "ZPL",
      },
    });
    await ackLocalTestJob({
      printerId: backendPrinterId,
      testJobId,
      payloadHash,
      payloadType: payload.payloadType || "ZPL",
      printPath: result.printPath,
      labelLanguage: result.labelLanguage,
      jobRef: result.jobRef,
      bytesWritten: result.bytesWritten ?? payloadDiagnostics.payloadByteLength,
    });
    const completion = await waitForLocalPrintJobCompletion({ printerId, jobRef: result.jobRef });
    if (!completion.confirmed || ("confirmationUnavailable" in completion && completion.confirmationUnavailable)) {
      throw Object.assign(new Error("Diagnostic physical outcome requires reconciliation."), { errorCode: "queue_confirmation_unavailable" });
    }
    await confirmLocalTestJob({
      printerId: backendPrinterId,
      testJobId,
      payloadHash,
      payloadType: payload.payloadType || "ZPL",
      printPath: result.printPath,
      labelLanguage: result.labelLanguage,
      jobRef: result.jobRef,
      bytesWritten: result.bytesWritten ?? payloadDiagnostics.payloadByteLength,
    });
    console.info("local direct-print diagnostic test label sent", {
      testJobId,
      printerId,
      printPath: result.printPath,
      bytesWritten: result.bytesWritten ?? payloadDiagnostics.payloadByteLength,
    });
  } catch (error: unknown) { throw error; }
};

export const runPersistentDiagnosticTestJob = async (
  ws: WebSocket,
  session: SessionContext,
  payload: ConnectorWorkPayload,
  selectedPrinterId: string,
  adapters: { print?: typeof printLabel; wait?: typeof waitForLocalPrintJobCompletion; send?: typeof sendSessionMessage } = {}
) => {
  const print = adapters.print || printLabel;
  const wait = adapters.wait || waitForLocalPrintJobCompletion;
  const send = adapters.send || sendSessionMessage;
  const testJobId = String(payload?.testJobId || "").trim();
  const payloadContent = typeof payload?.payloadContent === "string" ? payload.payloadContent : "";
  const payloadHash = String(payload?.payloadHash || "").trim();
  if (!testJobId || !payloadContent || !payloadHash) {
    throw Object.assign(new Error("Persistent diagnostic test is missing its approved payload."), {
      errorCode: "test_claim_payload_missing",
    });
  }
  if (sha256Hex(payloadContent) !== payloadHash) {
    throw Object.assign(new Error("Persistent diagnostic test payload hash mismatch."), {
      errorCode: "test_payload_hash_mismatch",
    });
  }
  const payloadDiagnostics = buildPrintPayloadDiagnostics({
    payloadType: payload.payloadType || "ZPL",
    labelLanguage: payload.commandLanguage || "ZPL",
    payloadContent,
  });
  validateConnectorZplAttempt(payloadContent, payload.payloadType || "ZPL", payload.printer);
  const expiresAt = Date.parse(payload.expiresAt || "");
  if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
    throw Object.assign(new Error("Diagnostic authorization expired before dispatch."), { errorCode: "diagnostic_expired" });
  }
  if (!await reserveAutomaticDispatch({ printJobId: `diagnostic:${testJobId}`, printItemId: `diagnostic:${testJobId}`, printerId: selectedPrinterId, payloadHash })) {
    throw Object.assign(new Error("Diagnostic attempt requires reconciliation; replay refused."), { errorCode: "dispatch_reconciliation_required" });
  }
  try {
    if (expiresAt <= Date.now()) {
      throw Object.assign(new Error("Diagnostic authorization expired before submission."), { errorCode: "diagnostic_expired" });
    }
    assertOrdinarySubmissionOpen();
    const result = await print({
      printerId: selectedPrinterId,
      printerName: String(payload.printer?.name || payload.selectedPrinterName || selectedPrinterId).trim(),
      printerLanguages: Array.isArray(payload.printer?.languages) ? payload.printer.languages : [],
      printerDpi: Number(payload.printer?.dpi || 0) || null,
      calibrationProfile: null,
      windowsSubmissionGeneration: payload.executionGeneration ?? undefined,
      request: {
        code: String(payload.code || "MSCQR-TEST").trim(),
        scanUrl: String(payload.scanUrl || "MSCQR-DIAGNOSTIC-TEST").trim(),
        payloadType: payload.payloadType || "ZPL",
        payloadContent,
        payloadHash,
        previewLabel: payload.previewLabel || "MSCQR TEST",
        copies: 1,
        printPath: "label-language",
        labelLanguage: payload.commandLanguage || "ZPL",
      },
    });
    await send(ws, session, selectedPrinterId, {
      type: "test_ack",
      testJobId,
      payloadHash,
      payloadType: payload.payloadType || "ZPL",
      printPath: result.printPath,
      labelLanguage: result.labelLanguage,
      deviceJobRef: result.jobRef,
      bytesWritten: result.bytesWritten ?? payloadDiagnostics.payloadByteLength,
    });
    const completion = await wait({ printerId: selectedPrinterId, jobRef: result.jobRef }).catch(() => null);
    if (!completion?.confirmed || ("confirmationUnavailable" in completion && completion.confirmationUnavailable)) {
      await send(ws, session, selectedPrinterId, { type: "test_completion_unavailable", testJobId });
      return { outcome: "COMPLETION_UNAVAILABLE" } as const;
    }
    await send(ws, session, selectedPrinterId, {
      type: "test_confirmed",
      testJobId,
      payloadHash,
      payloadType: payload.payloadType || "ZPL",
      printPath: result.printPath,
      labelLanguage: result.labelLanguage,
      deviceJobRef: result.jobRef,
      bytesWritten: result.bytesWritten ?? payloadDiagnostics.payloadByteLength,
    });
    console.info("persistent printer session test label confirmed", {
      sessionId: session.sessionId,
      testJobId,
      selectedPrinterId,
      printPath: result.printPath,
    });
    return { outcome: "CONFIRMED" } as const;
  } catch (error: unknown) { throw error; }
};

export const runPersistentPrintChunk = async (
  ws: WebSocket,
  session: SessionContext,
  payload: ConnectorWorkPayload,
  selectedPrinterId: string,
  adapters: {
    send?: typeof sendSessionMessage;
    print?: typeof printLabel;
    wait?: typeof waitForLocalPrintJobCompletion;
    evidence?: typeof recordDispatchEvidence;
    zebra?: {
      exchange: ZebraExchange;
      persistCompletion: (input: { sessionId: string; printerId: string; code: string;
        observation: ZebraCompletionObservation }) => Promise<void>;
    };
    windowsSubmissionGeneration?: string;
  } = {}
) => {
  try {
  const send = adapters.send || sendSessionMessage;
  const print = adapters.print || printLabel;
  const wait = adapters.wait || waitForLocalPrintJobCompletion;
  const evidence = adapters.evidence || recordDispatchEvidence;
  const chunkId = String(payload?.chunkId || "").trim();
  const printJobId = String(payload?.printJobId || "").trim();
  const labels = Array.isArray(payload?.labels) ? payload.labels : [];
  if (!chunkId || !printJobId || !labels.length) {
    throw Object.assign(new Error("Persistent print chunk is missing required identity or labels."), {
      errorCode: "chunk_payload_missing",
    });
  }
  if (session.attemptedChunkIds?.has(chunkId)) return;
  (session.attemptedChunkIds ??= new Set()).add(chunkId);
  const printer = payload.printer && typeof payload.printer === "object" ? payload.printer : {};
  const printerName = String(printer.name || printer.selectedPrinterName || selectedPrinterId).trim();
  const calibrationProfile =
    payload.calibrationProfile && typeof payload.calibrationProfile === "object"
      ? (payload.calibrationProfile as Record<string, unknown>)
      : null;

  for (const label of labels) {
    const printItemId = String(label?.printItemId || "").trim();
    const code = String(label?.code || "").trim();
    const scanUrl = String(label?.scanUrl || "").trim();
    const payloadContent = typeof label?.payloadContent === "string" ? label.payloadContent : "";
    const payloadHash = String(label?.payloadHash || "").trim();
    const attemptId = String(label?.attemptId || "").trim();
    if (!printItemId || !code || !scanUrl || !payloadContent || !payloadHash) {
      throw Object.assign(new Error("Persistent chunk label is missing required approved print fields."), {
        errorCode: "chunk_label_payload_missing",
      });
    }
    if (sha256Hex(payloadContent) !== payloadHash) {
      throw Object.assign(new Error("Persistent chunk label approved payload hash mismatch."), {
        errorCode: "chunk_label_payload_hash_mismatch",
      });
    }

    const payloadDiagnostics = buildPrintPayloadDiagnostics({
      payloadType: label.payloadType || null,
      labelLanguage: label.commandLanguage || null,
      payloadContent,
    });
    validateConnectorZplAttempt(payloadContent, label.payloadType, printer);
    if (!attemptId || !session.registrationId) throw Object.assign(new Error("Print chunk lacks a durable dispatch attempt."), {
      errorCode: "dispatch_evidence_missing",
    });
    console.info("persistent printer session spool start", {
      sessionId: session.sessionId,
      chunkId,
      printJobId,
      printItemId,
      payloadDiagnostics,
    });
    if (!await reserveAutomaticDispatch({ printJobId, printItemId, printerId: selectedPrinterId, payloadHash, attemptId })) {
      throw Object.assign(new Error("Previously reserved dispatch requires reconciliation; automatic spool was refused."), {
        errorCode: "dispatch_reconciliation_required",
      });
    }
    let intentCommitted = false;
    try {
      assertOrdinarySubmissionOpen();
      await evidence({ action: "dispatch_intent", printerId: selectedPrinterId,
        registrationId: session.registrationId, printJobId, printItemId, attemptId,
        payloadHash, journalState: "ATTEMPT_RESERVED" });
      intentCommitted = true;
      await send(ws, session, selectedPrinterId, { type: "chunk_ack", chunkId, printJobId });
      assertOrdinarySubmissionOpen();
      const result = await print({
        printerId: selectedPrinterId,
        printerName,
        printerLanguages: Array.isArray(printer.languages) ? printer.languages : [],
        printerDpi: Number(printer.dpi || 0) || null,
        calibrationProfile,
        windowsSubmissionGeneration: adapters.windowsSubmissionGeneration,
        captureWindowsSpoolIdentity: payload.reportWindowsSpoolIdentity === true,
        zebra: adapters.zebra && { exchange: adapters.zebra.exchange, binding: {
          registrationId: session.registrationId, printJobId, printItemId, attemptId, payloadHash,
          ...(payload.completionCorrelation ? { completionCorrelation: payload.completionCorrelation } : {}),
        } },
        request: {
          code,
          scanUrl,
          payloadType: label.payloadType || null,
          payloadContent,
          payloadHash,
          previewLabel: label.previewLabel || null,
          copies: 1,
          printPath: label.printPath || "auto",
          labelLanguage: label.commandLanguage || null,
        },
      });
      if (adapters.zebra) {
        if (!result.zebraObservation) throw new Error("Zebra transport returned no completion observation.");
        await adapters.zebra.persistCompletion({ sessionId: session.sessionId, printerId: selectedPrinterId, code,
          observation: result.zebraObservation });
        // The durable receipt path owns confirmation. The session frame has
        // insufficient bindings, even when the current WebSocket is healthy.
        continue;
      }
      await send(ws, session, selectedPrinterId, {
        type: "label_spooled",
        chunkId,
        printJobId,
        printItemId,
        payloadHash,
        spoolIdentity: payload.reportWindowsSpoolIdentity === true ? result.spoolIdentity : undefined,
        printPath: result.printPath,
        labelLanguage: result.labelLanguage,
        deviceJobRef: result.jobRef,
        bytesWritten: result.bytesWritten ?? payloadDiagnostics.payloadByteLength,
      });

      // The ACK keeps the original job reference. Missing identity leaves the outcome uncertain.
      if (payload.reportWindowsSpoolIdentity && result.printPath === "windows-raw-zpl" && !result.spoolIdentity) {
        throw new Error("Windows accepted the print job, but its spool identity could not be verified.");
      }

      const completion = await wait({
        printerId: selectedPrinterId,
        jobRef: result.jobRef,
      });
      if (completion.confirmed === false || ("confirmationUnavailable" in completion && completion.confirmationUnavailable)) {
        throw Object.assign(new Error("Local queue did not provide terminal print confirmation."), {
          errorCode: "queue_confirmation_unavailable",
        });
      }

      await send(ws, session, selectedPrinterId, {
        type: "label_confirmed",
        chunkId,
        printJobId,
        printItemId,
        payloadHash,
        printPath: result.printPath,
        labelLanguage: result.labelLanguage,
        deviceJobRef: result.jobRef,
        bytesWritten: result.bytesWritten ?? payloadDiagnostics.payloadByteLength,
      });
    } catch (error: unknown) {
      if (!intentCommitted) {
        await evidence({ action: "abort_unsubmitted", printerId: selectedPrinterId,
          registrationId: session.registrationId, printJobId, printItemId, attemptId,
          payloadHash, journalState: "ATTEMPT_RESERVED",
          reason: errorInfo(error).errorCode || "pre_submission_failure" }).catch(() => undefined);
        throw error;
      }
      // A print call can throw after submitting bytes. Do not turn an
      // ambiguous physical attempt into a failed/retryable backend item.
      console.error("persistent dispatch requires reconciliation", { chunkId, printJobId, printItemId });
      try {
        await send(ws, session, selectedPrinterId, {
          type: "label_failed", chunkId, printJobId, printItemId, payloadHash,
          error: "physical_outcome_unconfirmed",
        });
      } catch {
        console.error("persistent dispatch receipt unavailable; journal requires reconciliation", { chunkId, printJobId, printItemId });
      }
      throw error;
    }
  }

  if (adapters.zebra) return;
  await send(ws, session, selectedPrinterId, {
    type: "chunk_confirmed",
    chunkId,
    printJobId,
  });
  console.info("persistent printer session chunk confirmed", {
    sessionId: session.sessionId,
    chunkId,
    printJobId,
    labels: labels.length,
  });
  } catch (error) {
    if (!ordinaryConnectorStopping()) ws.close();
    throw error;
  }
};

type DirectPrintCycleResult = {
  retryAfterMs: number;
  noWork: boolean;
};

type TimingContext = {
  startedAt: number;
  claimCount: number;
  source: "poll" | "local_wake";
};

const logPrintTiming = (event: string, details: Record<string, unknown>) => {
  console.info(event, details);
};

const runOnce = async (timing?: TimingContext): Promise<DirectPrintCycleResult> => {
  const claimStartedAt = Date.now();
  if (timing) {
    timing.claimCount += 1;
    logPrintTiming("print.connector.claim.started", {
      source: timing.source,
      claimCount: timing.claimCount,
      elapsedMs: claimStartedAt - timing.startedAt,
    });
  }
  const claimed = await claimNextLocalJob();
  if (!claimed?.data) {
    const retryAfterMs = clampRetryAfterMs(claimed?.retryAfterMs);
    if (timing) {
      logPrintTiming("print.connector.claim.returned", {
        source: timing.source,
        hasWork: false,
        claimCount: timing.claimCount,
        durationMs: Date.now() - claimStartedAt,
        elapsedMs: Date.now() - timing.startedAt,
        retryAfterMs,
      });
    }
    return { retryAfterMs, noWork: true };
  }

  const payload = claimed.data;
  if (timing) {
    logPrintTiming("print.connector.claim.returned", {
      source: timing.source,
      hasWork: true,
      claimCount: timing.claimCount,
      durationMs: Date.now() - claimStartedAt,
      elapsedMs: Date.now() - timing.startedAt,
      retryAfterMs: clampRetryAfterMs(claimed?.retryAfterMs),
      printJobId: String(payload.printJobId || "").trim() || null,
      printSessionId: String(payload.printSessionId || "").trim() || null,
      printItemId: String(payload.printItemId || "").trim() || null,
    });
  }
  console.info("local direct-print claim returned work", {
    printJobId: String(payload.printJobId || "").trim() || null,
    printSessionId: String(payload.printSessionId || "").trim() || null,
    printItemId: String(payload.printItemId || "").trim() || null,
    payloadHashPresent: Boolean(String(payload.payloadHash || "").trim()),
  });
  const calibrationProfile =
    payload.calibrationProfile && typeof payload.calibrationProfile === "object"
      ? (payload.calibrationProfile as Record<string, unknown>)
      : null;
  const printerId = String(
    payload.printer?.nativePrinterId || payload.printer?.selectedPrinterId || payload.selectedPrinterId || ""
  ).trim();
  let validated;

  if (!printerId) {
    await failLocalJob({
      printerId: "unknown-printer",
      printJobId: String(payload.printJobId || "").trim(),
      printItemId: String(payload.printItemId || "").trim(),
      reason: "Local agent has no selected workstation printer for this job.",
    });
    return { retryAfterMs: clampRetryAfterMs(claimed?.retryAfterMs), noWork: false };
  }

  const printJobId = String(payload.printJobId || "").trim();
  const printItemId = String(payload.printItemId || "").trim();
  const attemptId = String(payload.attemptId || "").trim();
  const registrationId = String(payload.registrationId || "").trim();
  let spoolerAttempted = false;
  let journalReserved = false;

  try {
    if (payload.testJobId) {
      await runLocalDiagnosticTestJob(payload, printerId);
      return { retryAfterMs: clampRetryAfterMs(claimed?.retryAfterMs), noWork: false };
    }

    validated = validateClaimedLocalPrintJobForAttempt(payload);
    if (!attemptId || !registrationId) throw Object.assign(new Error("Backend claim lacks dispatch evidence identity."), { errorCode: "dispatch_evidence_missing" });
    validateConnectorZplAttempt(validated.payloadContent, payload.payloadType, payload.printer);
    const payloadDiagnostics = buildPrintPayloadDiagnostics({
      payloadType: payload.payloadType || null,
      labelLanguage: payload.commandLanguage || payload.labelLanguage || null,
      payloadContent: validated.payloadContent,
    });
    console.info("local direct-print payload validated", {
      printJobId,
      printSessionId: validated.printSessionId,
      printItemId,
      printerName: String(payload.printer?.name || payload.selectedPrinterName || printerId).trim(),
      agentVersion: AGENT_VERSION,
      payloadDiagnostics,
    });
    console.info("local direct-print spooler start", {
      printJobId,
      printItemId,
      printerId,
      payloadType: payload.payloadType || null,
      payloadDiagnostics,
    });
    if (!await reserveAutomaticDispatch({ printJobId, printItemId, printerId, payloadHash: validated.payloadHash, attemptId })) {
      console.error("automatic dispatch refused: prior attempt requires reconciliation", { printJobId, printItemId });
      return { retryAfterMs: clampRetryAfterMs(claimed?.retryAfterMs), noWork: false };
    }
    journalReserved = true;
    await recordDispatchEvidence({ action: "dispatch_intent", printerId, registrationId,
      printJobId, printItemId, attemptId, payloadHash: validated.payloadHash,
      journalState: "ATTEMPT_RESERVED" });
    spoolerAttempted = true;
    const result = await printLabel({
      printerId,
      printerName: String(payload.printer?.name || payload.selectedPrinterName || printerId).trim(),
      printerLanguages: Array.isArray(payload.printer?.languages) ? payload.printer.languages : [],
      printerDpi: Number(payload.printer?.dpi || 0) || null,
      calibrationProfile,
      request: {
        code: validated.code,
        scanUrl: validated.scanUrl,
        payloadType: payload.payloadType || null,
        payloadContent: validated.payloadContent,
        payloadHash: validated.payloadHash,
        previewLabel: payload.previewLabel || null,
        copies: 1,
        printPath: payload.printPath || "auto",
        labelLanguage: payload.commandLanguage || payload.labelLanguage || null,
        mediaSize: payload.mediaSize || null,
      },
    });

    console.info("local direct-print spooler result", {
      printJobId,
      printItemId,
      printerId,
      printPath: result.printPath,
      labelLanguage: result.labelLanguage,
      jobRef: result.jobRef || null,
      bytesWritten: result.bytesWritten ?? null,
    });
    if (timing) {
      logPrintTiming("print.connector.spool.submitted", {
        source: timing.source,
        printJobId,
        printItemId,
        elapsedMs: Date.now() - timing.startedAt,
        claimCount: timing.claimCount,
        printPath: result.printPath,
        bytesWritten: result.bytesWritten ?? null,
      });
    }

    await ackLocalJob({
      printerId,
      printJobId,
      registrationId,
      attemptId,
      printSessionId: validated.printSessionId,
      printItemId,
      code: validated.code,
      payloadHash: validated.payloadHash,
      printPath: result.printPath,
      labelLanguage: result.labelLanguage,
      jobRef: result.jobRef,
      bytesWritten: result.bytesWritten ?? null,
    });
    const completion = await waitForLocalPrintJobCompletion({
      printerId,
      jobRef: result.jobRef,
    });
    if (completion.confirmed === false || ("confirmationUnavailable" in completion && completion.confirmationUnavailable)) {
      await ackLocalJob({
        printerId,
        printJobId,
        registrationId,
        attemptId,
        printSessionId: validated.printSessionId,
        printItemId,
        code: validated.code,
        payloadHash: validated.payloadHash,
        printPath: result.printPath,
        labelLanguage: result.labelLanguage,
        jobRef: result.jobRef,
        bytesWritten: result.bytesWritten ?? null,
        queueConfirmationUnavailable: true,
      });
      console.warn("local direct-print queue confirmation unavailable after dispatch", {
        printJobId,
        printItemId,
        printerId,
        jobRef: result.jobRef || null,
        queue: ("queue" in completion ? completion.queue : null) || null,
      });
      return { retryAfterMs: clampRetryAfterMs(claimed?.retryAfterMs), noWork: false };
    }
    await confirmLocalJob({
      printerId,
      printJobId,
      registrationId,
      attemptId,
      printItemId,
      payloadHash: validated.payloadHash,
      printPath: result.printPath,
      labelLanguage: result.labelLanguage,
      jobRef: result.jobRef,
      bytesWritten: result.bytesWritten ?? null,
    });
    console.info("local direct-print item confirmed", {
      printJobId,
      printItemId,
      printerId,
      jobRef: result.jobRef || null,
    });
    if (timing) {
      logPrintTiming("print.connector.confirmed", {
        source: timing.source,
        printJobId,
        printItemId,
        elapsedMs: Date.now() - timing.startedAt,
        claimCount: timing.claimCount,
      });
    }
  } catch (error: unknown) {
    let failureReported = false;
    const shouldReportFailure = shouldReportLocalPrintFailureToBackend(error, spoolerAttempted, attemptId);
    if (attemptId && registrationId && !spoolerAttempted && errorInfo(error).errorCode !== "dispatch_reconciliation_required") {
      await recordDispatchEvidence({ action: "abort_unsubmitted", printerId, registrationId,
        printJobId, printItemId, attemptId, payloadHash: validated?.payloadHash || String(payload.payloadHash || ""),
        journalState: journalReserved ? "ATTEMPT_RESERVED" : "NOT_RESERVED",
        reason: errorInfo(error).errorCode || "connector_pre_submission_failure" }).catch(() => undefined);
    }
    if (printJobId && printItemId && shouldReportFailure) {
      await failLocalJob({
        printerId,
        printJobId,
        printItemId,
        reason: (errorInfo(error).message || "Local direct-print pipeline failed.").slice(0, 500),
        ...(attemptId ? { registrationId, attemptId,
          payloadHash: validated?.payloadHash || String(payload.payloadHash || "") } : {}),
      })
        .then(() => {
          failureReported = true;
        })
        .catch((reportError: unknown) => {
          console.error("local direct-print failure report failed", {
            printJobId,
            printItemId,
            printerId,
            error: errorInfo(reportError).message || reportError,
            errorCode: errorInfo(reportError).errorCode || null,
            serverTime: errorInfo(reportError).serverTime || null,
            timestampSkewSeconds: errorInfo(reportError).timestampSkewSeconds ?? null,
          });
        });
    }
    console.error("local direct-print item failed", {
      printJobId,
      printItemId,
      printerId,
      error: errorInfo(error).message || error,
      errorCode: errorInfo(error).errorCode || null,
      localAgentStage: errorInfo(error).localAgentStage || null,
      spoolerAttempted,
      requestId: errorInfo(error).requestId || null,
      validationIssuePaths: errorInfo(error).validationIssuePaths || [],
      missingFields: errorInfo(error).missingFields || [],
      failureReported,
      operatorMessage: !shouldReportFailure
        ? "Connector ACK rejected by backend before printing. Update connector or contact support."
        : null,
    });
    throw error;
  }

  return { retryAfterMs: clampRetryAfterMs(claimed?.retryAfterMs), noWork: false };
};

let activeDirectPrintWorkerStop: (() => void) | null = null;
let activeDirectPrintWorkerWake: ((reason?: string) => void) | null = null;
let activeMaintenanceClose: (() => Promise<void>) | null = null;
let maintenanceCloseRequested = false;
let canDrainPersistentWork = () => true;
export const canDrainOrdinaryConnectorWork = () => canDrainPersistentWork();

export const stopDirectPrintAcquisition = () => {
  maintenanceCloseRequested = true;
  const closed = activeMaintenanceClose?.();
  activeDirectPrintWorkerWake?.();
  return closed;
};
export const directPrintSocketClosed = () => !activeMaintenanceClose;

let activeWakeUntil = 0;
let activeWakeRemainingClaims = 0;
let activeWakeAttempt = 0;

const hasActiveWakeBudget = () =>
  Date.now() < activeWakeUntil && activeWakeRemainingClaims > 0;

const consumeActiveWakeClaim = () => {
  if (!hasActiveWakeBudget()) return false;
  activeWakeRemainingClaims = Math.max(0, activeWakeRemainingClaims - 1);
  activeWakeAttempt += 1;
  return true;
};

export const requestDirectPrintWake = (reason = "user_print_job_created") => {
  activeWakeUntil = Date.now() + DIRECT_PRINT_ACTIVE_WAKE_WINDOW_MS;
  activeWakeRemainingClaims = Math.max(activeWakeRemainingClaims, DIRECT_PRINT_ACTIVE_WAKE_MAX_CLAIMS);
  activeWakeAttempt = 0;
  console.info("print.connector.wake.sent", {
    source: "local_helper",
    reason,
    wakeWindowMs: DIRECT_PRINT_ACTIVE_WAKE_WINDOW_MS,
    maxClaimRequests: DIRECT_PRINT_ACTIVE_WAKE_MAX_CLAIMS,
  });
  activeDirectPrintWorkerWake?.(reason);
  return {
    accepted: true,
    wakeWindowMs: DIRECT_PRINT_ACTIVE_WAKE_WINDOW_MS,
    maxClaimRequests: DIRECT_PRINT_ACTIVE_WAKE_MAX_CLAIMS,
  };
};

const startPersistentPrintSessionWorker = (deferHeartbeat?: () => boolean,
  qualifyLegacyRecovery?: (binding: RecoveryBinding) => WindowsLegacyQualification | undefined) => {
  let stopped = false;
  let activeSocket: WebSocket | null = null;
  let reconnectAttempt = 0;
  let sleepWake: (() => void) | null = null;

  const sleep = (ms: number) =>
    new Promise<void>((resolve) => {
      let wake = () => undefined;
      const timer = setTimeout(() => {
        if (sleepWake === wake) sleepWake = null;
        resolve();
      }, ms);
      wake = () => {
        clearTimeout(timer);
        if (sleepWake === wake) sleepWake = null;
        resolve();
      };
      sleepWake = wake;
    });

  activeDirectPrintWorkerWake = () => {
    sleepWake?.();
  };

  const resolveSelection = async () => {
    const state = await loadAgentState();
    const selectedPrinterId = state.selectedPrinterId;
    // A fenced runtime can authenticate for post-install verification without authorizing print work.
    if (maintenanceFenced() && selectedPrinterId) {
      return { ok: true, state, selectedPrinterId, selectedPrinterName: null, printerCount: 0, maintenanceOnly: true } as const;
    }
    const inventory = await listLocalPrinters();
    const selection = resolveDiscoveredPrinter(inventory.printers, state.selectedPrinterId);
    if (inventory.discoveryState === "TIMED_OUT") return { ok: false, reason: "printer_discovery_timeout", selectedPrinterId } as const;
    if (inventory.discoveryState === "FAILED") return { ok: false, reason: "printer_discovery_failed", selectedPrinterId } as const;
    if (inventory.printers.length === 0) return { ok: false, reason: "printer_inventory_empty", selectedPrinterId } as const;
    if (!selectedPrinterId) return { ok: false, reason: "printer_selection_missing", selectedPrinterId } as const;
    if (selection.printerId !== selectedPrinterId || !selection.printer?.online) {
      return { ok: false, reason: "selected_printer_unavailable", selectedPrinterId } as const;
    }
    return { ok: true, state, selectedPrinterId, selectedPrinterName: selection.printer.printerName,
      printerCount: inventory.printers.length, maintenanceOnly: false } as const;
  };

  const loop = async () => {
    while (!stopped) {
      if (maintenanceCloseRequested || ordinaryConnectorStopping()) break;
      const backendUrl = await resolveBackendUrl();
      const selection = backendUrl
        ? await resolveSelection().catch(() => ({ ok: false, reason: "printer_state_unavailable", selectedPrinterId: null } as const))
        : null;
      if (maintenanceCloseRequested || ordinaryConnectorStopping()) break;
      if (!backendUrl || !selection?.ok) {
        const reason = (selection?.ok === false && selection.reason) || "backend_connection_unavailable";
        const errors: Record<string, string> = {
          backend_connection_unavailable: "Connector backend connection is unavailable.",
          printer_discovery_timeout: "Windows printer discovery timed out.",
          printer_discovery_failed: "Windows printer discovery failed.",
          printer_inventory_empty: "No printers were found on this computer.",
          printer_selection_missing: "Choose a local label printer to connect.",
          selected_printer_unavailable: "The selected local label printer is unavailable.",
          printer_state_unavailable: "The connector could not read its current printer selection.",
        };
        updatePersistentSessionStatus({
          connected: false,
          sessionId: null,
          registrationId: null,
          selectedPrinterId: selection?.selectedPrinterId || null,
          lastError: errors[reason],
          lastRejectReasonCode: reason,
        });
        await sleep(DIRECT_PRINT_IDLE_MIN_BACKOFF_MS);
        continue;
      }

      let heartbeatTimer: NodeJS.Timeout | null = null;
      let session: SessionContext | null = null;
      let processing = false;
      let heartbeatAdmission = false;
      let sendHeartbeat: (() => void | Promise<void>) | undefined;
      let selectionReconnect = false;
      const recoveryConfig = selection.maintenanceOnly ? null : readWindowsRecoveryConfig(selection.selectedPrinterId);
      let recovery: ReturnType<typeof createWindowsRecoverySocket> | undefined;
      let recoveryBinding: RecoveryBinding | undefined;
      const sessionUrl = resolveSessionUrl(backendUrl);
      const sessionPath = new URL(sessionUrl).pathname;
      console.info(
        "persistent printer session opening",
        buildPersistentSessionConnectDiagnostics({
          backendUrl,
          sessionUrl,
          selectedPrinterId: selection.selectedPrinterId,
          agentId: selection.state.agentId,
          deviceFingerprint: selection.state.deviceFingerprint,
        })
      );
      const ws = createPersistentSessionSocket(sessionUrl);
      activeSocket = ws;
      let completeSocketClose: () => void;
      const socketClosed = new Promise<void>(resolve => { completeSocketClose = resolve; });
      canDrainPersistentWork = () => !processing || heartbeatAdmission;
      activeMaintenanceClose = async () => {
        if (ordinaryConnectorStopping() && heartbeatAdmission) {
          const deadline = Date.now() + 10_000;
          while (session?.pendingProgress?.size && ws.readyState === WebSocket.OPEN && Date.now() < deadline) {
            await new Promise(resolve => setTimeout(resolve, 25));
          }
          if (session?.pendingProgress?.size) console.error("Connector stopped without all progress acknowledgements; journal retained.");
        }
        if (!processing) {
          if (ws.readyState === WebSocket.CONNECTING) ws.terminate();
          else ws.close();
        }
        return socketClosed;
      };

      const closeSession = async () => {
        if (heartbeatTimer) {
          clearInterval(heartbeatTimer);
          heartbeatTimer = null;
        }
        try { await recovery?.close(); }
        catch {
          stopped = true;
          updatePersistentSessionStatus({ lastError: "Windows recovery isolation restoration requires inspection." });
        }
        if (activeSocket === ws) {
          activeSocket = null;
          activeMaintenanceClose = null;
          canDrainPersistentWork = () => true;
        }
        updatePersistentSessionStatus({
          connected: false,
          sessionId: null,
          registrationId: null,
          selectedPrinterId: selection.selectedPrinterId,
          lastDisconnectedAt: new Date().toISOString(),
        });
      };

      await new Promise<void>((resolve) => {
        let finished = false;
        let upgradeRejected = false;
        const finish = () => {
          if (finished) return;
          finished = true;
          void closeSession().finally(() => { completeSocketClose(); resolve(); });
        };

        ws.on("open", () => {
          updatePersistentSessionStatus({ lastRejectReasonCode: null });
          void buildSignedSessionMessage({
            type: "hello",
            ...(recoveryConfig ? { receiptRecoveryVersion: 1 as const } : {}),
            selectedPrinterId: selection.selectedPrinterId,
            selectedPrinterName: selection.selectedPrinterName,
              printerHealth: {
                dispatchEvidenceVersion: 1,
                deviceName: os.hostname(),
                agentVersion: AGENT_VERSION,
                buildVersion: AGENT_BUILD_VERSION,
                protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
                transportDiagnosticsVersion: LOCAL_AGENT_TRANSPORT_DIAGNOSTICS_VERSION,
                capabilities: LOCAL_AGENT_CAPABILITIES,
                selectedPrinterId: selection.selectedPrinterId,
                selectedPrinterName: selection.selectedPrinterName,
                printers: selection.printerCount,
            },
          }).then((hello) => {
            if (!ordinaryConnectorStopping()) ws.send(JSON.stringify(hello));
          }).catch((error) => {
            console.error("persistent printer session hello failed", { error: errorInfo(error).message || error });
            updatePersistentSessionStatus({ lastError: errorInfo(error).message || "Persistent session hello failed." });
            ws.close();
          });
        });

        ws.on("message", (raw) => {
          void (async () => {
            let payload: ConnectorWorkPayload;
            try {
              payload = JSON.parse(String(raw));
            } catch {
              return;
            }
            if (typeof payload?.type === "string" && payload.type.startsWith("print_legacy_clearance_") &&
                (Buffer.byteLength(String(raw), "utf8") > 64 * 1024 || String(raw) !== JSON.stringify(payload))) {
              ws.close();
              return;
            }
            if (payload?.type === "session_ready") {
              if (ordinaryConnectorStopping()) return;
              if (session) { ws.close(); return; }
              heartbeatAdmission = payload.heartbeatAdmission === 1;
              session = {
                sessionId: String(payload.sessionId || "").trim(),
                registrationId: String(payload.registrationId || "").trim(),
                selectedPrinterId: selection.selectedPrinterId,
                connectorVersion: AGENT_BUILD_VERSION || AGENT_VERSION,
                messageSeq: 0,
                pendingProgress: heartbeatAdmission ? new Set() : undefined,
              };
              if (!session.sessionId || !session.registrationId) {
                ws.close();
                return;
              }
              reconnectAttempt = 0;
              sendHeartbeat = () => {
                if (!session || ws.readyState !== WebSocket.OPEN || deferHeartbeat?.()) return;
                if (selection.maintenanceOnly && !maintenanceFenced()) {
                  selectionReconnect = true;
                  ws.close();
                  return;
                }
                const activeSession = session;
                return runPersistentSelectionHeartbeat(selection.selectedPrinterId,
                  async () => (await loadAgentState()).selectedPrinterId || null,
                  () => sendSessionMessage(ws, activeSession, selection.selectedPrinterId, {
                  type: "heartbeat",
                  ...(heartbeatAdmission ? { workAdmission: () => ordinaryConnectorStopping()
                    ? "draining" : processing || activeSession.pendingProgress?.size || selection.maintenanceOnly || maintenanceFenced() ||
                      recovery?.awaitingLegacyActivation() ? "busy" : "ready" } : {}),
                  ...recovery?.heartbeatFields(),
                  printerHealth: {
                    deviceName: os.hostname(),
                    agentVersion: AGENT_VERSION,
                    buildVersion: AGENT_BUILD_VERSION,
                    protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
                    transportDiagnosticsVersion: LOCAL_AGENT_TRANSPORT_DIAGNOSTICS_VERSION,
                    capabilities: LOCAL_AGENT_CAPABILITIES,
                    selectedPrinterId: selection.selectedPrinterId,
                    selectedPrinterName: selection.selectedPrinterName,
                  },
                }), () => {
                  if (ordinaryConnectorStopping()) return true;
                  selectionReconnect = true;
                  if (!processing) ws.close();
                  return processing;
                })
                  .then(async (sent) => {
                    if (!sent || ordinaryConnectorStopping()) return;
                    updatePersistentSessionStatus({ lastHeartbeatAt: new Date().toISOString(), lastError: null });
                    if (!processing) recovery?.requestQuiescence();
                    await recovery?.requestReceipt();
                  })
                  .catch((error: unknown) => updatePersistentSessionStatus({ lastError: errorInfo(error).message || "Persistent session heartbeat failed." }));
              };
              if (recoveryConfig) {
                recoveryBinding = [session.registrationId, selection.state.agentId, selection.state.deviceFingerprint, recoveryConfig.printerId];
                try {
                  recovery = createWindowsRecoverySocket({ backendUrl, binding: recoveryBinding, sessionId: session.sessionId,
                    qualification: qualifyLegacyRecovery?.(recoveryBinding), privateKeyPem: selection.state.privateKeyPem,
                    runtime: recoveryConfig.runtime,
                    send: message => {
                      if (ws !== activeSocket || ws.readyState !== WebSocket.OPEN) throw new Error("Recovery session disconnected.");
                      ws.send(JSON.stringify(message));
                    }, sendHeartbeat: async () => { await sendHeartbeat?.(); } });
                } catch {
                  updatePersistentSessionStatus({ lastError: "Windows recovery qualification does not match this session." });
                  ws.close();
                  return;
                }
                void sendHeartbeat();
              }
              heartbeatTimer = startPersistentHeartbeatLoop(sendHeartbeat, PRINT_AGENT_SESSION_HEARTBEAT_MS);
              updatePersistentSessionStatus({
                connected: true,
                sessionId: session.sessionId,
                registrationId: session.registrationId,
                selectedPrinterId: selection.selectedPrinterId,
                lastConnectedAt: new Date().toISOString(),
                lastHeartbeatAt: new Date().toISOString(),
                lastError: null,
              });
              console.info("persistent printer session connected", {
                sessionId: session.sessionId,
                registrationId: session.registrationId,
                selectedPrinterId: selection.selectedPrinterId,
              });
              return;
            }
            if (payload?.type === "error") {
              const reasonCode = String(payload.errorCode || "").trim() || null;
              if (reasonCode) recovery?.onError(reasonCode);
              updatePersistentSessionStatus({
                lastError: String(payload.error || payload.errorCode || "Persistent session error").slice(0, 500),
                lastRejectReasonCode: reasonCode,
              });
              return;
            }
            if (payload?.type === "message_ack") {
              const pendingProgress = session?.pendingProgress;
              if (pendingProgress?.delete(Number(payload.messageSeq)) && !pendingProgress.size &&
                  !processing && !ordinaryConnectorStopping()) void sendHeartbeat?.();
              return;
            }
            // During drain, accept only settlement of evidence already sent and
            // authoritative restrictions from the backend.
            if (ordinaryConnectorStopping() && payload?.type !== "print_receipt_committed" &&
                payload?.type !== "print_execution_stopped") return;
            if (session && recovery && ws === activeSocket && ws.readyState === WebSocket.OPEN && !maintenanceFenced()) {
              try {
                const currentRecovery = recovery;
                if (await trackConnectorWork(() => currentRecovery.handle(payload as Record<string, unknown>))) {
                  if (!processing && !ordinaryConnectorStopping()) currentRecovery.requestQuiescence();
                  return;
                }
              } catch (error: unknown) {
                updatePersistentSessionStatus({ lastError: errorInfo(error).message || "Windows print recovery refused." });
                if (payload.type === "print_quiescence_challenge") ws.close();
                return;
              }
            }
            if (selection.maintenanceOnly || maintenanceFenced() || ordinaryConnectorStopping()) return;
            if (!session || processing || ws.readyState !== WebSocket.OPEN) return;
            const workSession = session;
            if (payload?.type === "test_fence_unknown") {
              processing = true;
              try {
                const { testJobId, recoveryRequestId, payloadHash, recoveryGeneration } = payload;
                if (!testJobId || !/^[a-f0-9-]{36}$/i.test(testJobId)
                  || !recoveryRequestId || !/^[a-f0-9-]{36}$/i.test(recoveryRequestId)
                  || !payloadHash || !/^[a-f0-9]{64}$/.test(payloadHash)
                  || !recoveryGeneration || !/^(0|[1-9][0-9]{0,17})$/.test(recoveryGeneration)) {
                  throw new Error("Diagnostic recovery binding is invalid.");
                }
                await runUnfencedWork(async () => {
                  await fenceDiagnosticDispatch(testJobId, selection.selectedPrinterId, payloadHash);
                  await sendSessionMessage(ws, workSession, selection.selectedPrinterId, {
                    type: "test_unknown_fenced", testJobId, chunkId: recoveryRequestId, payloadHash,
                    executionGeneration: recoveryGeneration,
                  });
                });
              } catch {
                updatePersistentSessionStatus({ lastError: "Could not safely close the original diagnostic." });
              } finally {
                processing = false;
                if ((!ordinaryConnectorStopping() && selectionReconnect) || maintenanceCloseRequested || maintenanceFenced()) ws.close();
              }
              return;
            }
            if (payload?.type === "test_label") {
              processing = true;
              try {
                recovery?.assertChunkGeneration(payload.executionGeneration);
                if (payload.executionGeneration != null && !recovery) throw new Error("Windows execution generation is unsupported.");
                await runUnfencedWork(() => runPersistentDiagnosticTestJob(ws, workSession, payload, selection.selectedPrinterId));
              } catch (error: unknown) {
                console.error("persistent printer session test failed", { error: errorInfo(error).message || error });
              } finally {
                processing = false;
                if ((!ordinaryConnectorStopping() && selectionReconnect) || maintenanceCloseRequested || maintenanceFenced()) ws.close();
                else if (heartbeatAdmission && !ordinaryConnectorStopping()) void sendHeartbeat?.();
              }
              return;
            }
            if (payload?.type === "print_chunk") {
              processing = true;
              try {
                recovery?.assertChunkGeneration(payload.executionGeneration);
                if (payload.executionGeneration != null && !recovery) throw new Error("Windows execution generation is unsupported.");
                const binding = recoveryBinding;
                const options: NonNullable<Parameters<typeof runPersistentPrintChunk>[4]> = {
                  windowsSubmissionGeneration: payload.executionGeneration ?? undefined,
                };
                if (payload.completionCorrelation != null) {
                  const originalSessionId = payload.printSessionId;
                  const qrIdentity = payload.qrIdentity;
                  if (!recoveryConfig || !binding || !originalSessionId || !qrIdentity || payload.printer?.id !== binding[3] ||
                      payload.sessionId !== workSession.sessionId || payload.labels?.length !== 1 ||
                      !/^[a-f0-9]{64}$/.test(payload.completionCorrelation)) {
                    throw new Error("The original Zebra attempt binding is missing or invalid.");
                  }
                  options.zebra = {
                    exchange: createWindowsZebraUsbExchange(recoveryConfig.runtime, options.windowsSubmissionGeneration),
                    persistCompletion: async ({ observation }) => {
                      const { printJobId, printItemId, attemptId, payloadHash } = observation.binding;
                      await persistSignedPrintCompletion({ backendUrl, original: [...binding, printJobId, originalSessionId, printItemId,
                        qrIdentity, attemptId, payloadHash, observation.deviceJobRef], selectedQueue: selection.selectedPrinterId,
                        device: { ...recoveryConfig.runtime, port: recoveryConfig.runtime.portName }, returnedTokenSha256: observation.responseHash,
                        observedAt: new Date().toISOString(), privateKeyPem: selection.state.privateKeyPem });
                      if (!ordinaryConnectorStopping()) await recovery?.requestReceipt();
                    },
                  };
                }
                await runUnfencedWork(() => runPersistentPrintChunk(ws, workSession, payload, selection.selectedPrinterId, options));
              } catch (error: unknown) {
                console.error("persistent printer session chunk failed", {
                  chunkId: String(payload?.chunkId || "").trim() || null,
                  printJobId: String(payload?.printJobId || "").trim() || null,
                  error: errorInfo(error).message || error,
                  errorCode: errorInfo(error).errorCode || null,
                });
              } finally {
                processing = false;
                if (!maintenanceFenced() && !ordinaryConnectorStopping()) recovery?.requestQuiescence();
                if ((!ordinaryConnectorStopping() && selectionReconnect) || maintenanceCloseRequested || maintenanceFenced()) ws.close();
                else if (heartbeatAdmission && !ordinaryConnectorStopping()) void sendHeartbeat?.();
              }
            }
          })();
        });

        ws.on("close", (code) => {
          console.info("persistent printer session socket closed", {
            sessionId: session?.sessionId || null,
            code,
            stopOrSelectionChangeRequested: stopped || selectionReconnect || maintenanceCloseRequested,
          });
          finish();
        });
        ws.on("unexpected-response", (_request, response) => {
          upgradeRejected = true;
          const statusCode = Number(response?.statusCode || 0) || null;
          const safeHeaders = buildSafePersistentSessionRejectHeaders(response?.headers || {});
          const reasonCode = buildPersistentSessionRejectReasonCode(statusCode, response?.headers || {});
          const message = `Persistent session upgrade rejected on ${sessionPath}${statusCode ? ` with HTTP ${statusCode}` : ""}.`;
          void readPersistentSessionRejectBodyPreview(response).then((bodyPreview) => {
            console.error("persistent printer session upgrade rejected", {
              path: sessionPath,
              statusCode,
              reasonCode,
              responseHeaders: safeHeaders,
              responseBodyPreview: bodyPreview,
            });
            updatePersistentSessionStatus({
              connected: false,
              sessionId: null,
              registrationId: null,
              selectedPrinterId: selection.selectedPrinterId,
              lastDisconnectedAt: new Date().toISOString(),
              lastError: message,
              lastRejectReasonCode: reasonCode,
            });
            response.destroy();
            ws.terminate();
          });
        });
        ws.on("error", (error) => {
          if (upgradeRejected) return;
          console.error("persistent printer session socket error", { path: sessionPath, error: errorInfo(error).message || error });
          updatePersistentSessionStatus({ lastError: errorInfo(error).message || "Persistent session socket error." });
          finish();
        });
      });

      if (stopped) break;
      if (selectionReconnect) {
        reconnectAttempt = 0;
        continue;
      }
      reconnectAttempt += 1;
      const backoff = Math.min(
        PRINT_AGENT_SESSION_RECONNECT_MAX_MS,
        DIRECT_PRINT_POLL_MS * 2 ** Math.min(5, Math.max(0, reconnectAttempt - 1))
      );
      await sleep(addRetryJitterMs(backoff));
    }
  };

  void loop();

  activeDirectPrintWorkerStop = () => {
    stopped = true;
    sleepWake?.();
    activeSocket?.close();
    activeDirectPrintWorkerWake = null;
    activeMaintenanceClose = null;
    activeDirectPrintWorkerStop = null;
  };
  return activeDirectPrintWorkerStop;
};

export const startDirectPrintWorker = (deferHeartbeat?: () => boolean,
  qualifyLegacyRecovery?: (binding: RecoveryBinding) => WindowsLegacyQualification | undefined) => {
  if (activeDirectPrintWorkerStop) return activeDirectPrintWorkerStop;
  if (PRINT_AGENT_SESSION_MODE === "rest" || PRINT_AGENT_SESSION_MODE === "polling") {
    console.warn("PRINT_AGENT_SESSION_MODE legacy value ignored; persistent WebSocket session is required.");
  }
  return startPersistentPrintSessionWorker(deferHeartbeat, qualifyLegacyRecovery);
};
