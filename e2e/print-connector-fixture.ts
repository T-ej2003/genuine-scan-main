import { expect, type Page } from "@playwright/test";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import printerAgentSigningService from "../backend/dist/services/printerAgentSigningService.js";
import directPrintWorker from "../backend/dist/local-print-agent/directPrintWorker.js";
import localAgentProtocol from "../backend/dist/services/localAgentProtocol.js";

const { buildPrinterAgentActionPayload, buildPrinterAgentHeartbeatPayload, buildPrinterAgentSessionPayload, signPrinterAgentPayload } = printerAgentSigningService;

const connectorManifest = JSON.parse(
  fs.readFileSync(path.join(process.cwd(), "backend/local-print-agent/releases/manifest.json"), "utf8")
) as {
  latestVersion?: string;
  minimumBuildVersion?: string;
  capabilities?: Record<string, boolean>;
  releases?: Array<{
    version?: string;
    requiredProtocolVersion?: string;
    transportDiagnosticsVersion?: string;
    capabilities?: Record<string, boolean>;
  }>;
};
const latestConnectorRelease = connectorManifest.releases?.find(
  (release) => release.version === connectorManifest.latestVersion
);
export const E2E_LOCAL_AGENT_PROTOCOL_VERSION = String(latestConnectorRelease?.requiredProtocolVersion || "local-agent-direct-v2");
export const E2E_LOCAL_AGENT_BUILD_VERSION = localAgentProtocol.LOCAL_AGENT_PERSISTENT_SESSION_MIN_BUILD_VERSION;
export const E2E_TRANSPORT_DIAGNOSTICS_VERSION = String(
  latestConnectorRelease?.transportDiagnosticsVersion || "transport-diagnostics-v1"
);
export const E2E_LOCAL_AGENT_CAPABILITIES =
  latestConnectorRelease?.capabilities || connectorManifest.capabilities || {};

export const createE2EPrinterIdentity = () => {
  const keys = generateKeyPairSync("ed25519");
  return {
    agentId: `e2e-agent-${randomUUID()}`,
    deviceFingerprint: `e2e-device-${randomUUID()}`,
    publicKeyPem: keys.publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
};

export const e2ePrinterIdentity = createE2EPrinterIdentity();
type PrinterIdentity = ReturnType<typeof createE2EPrinterIdentity>;
const printerName = String(process.env.E2E_PRINTER_PROFILE_NAME || "").trim() || "E2E Local Agent Printer";

const buildE2EPrinterPayload = (identity: PrinterIdentity) => {
  const heartbeatNonce = `e2e-heartbeat-${randomUUID()}`;
  const heartbeatIssuedAt = new Date().toISOString();
  const heartbeatSignature = signPrinterAgentPayload(
    identity.privateKeyPem,
    buildPrinterAgentHeartbeatPayload({
      userId: "manufacturer-browser-heartbeat",
      agentId: identity.agentId,
      deviceFingerprint: identity.deviceFingerprint,
      printerId: "e2e-local-printer",
      connected: true,
      heartbeatNonce,
      heartbeatIssuedAt,
    })
  );
  return {
    connected: true,
    printerName: printerName,
    printerId: "e2e-local-printer",
    selectedPrinterId: "e2e-local-printer",
    selectedPrinterName: printerName,
    deviceName: "E2E Print Workstation",
    agentVersion: "e2e-ci",
    protocolVersion: E2E_LOCAL_AGENT_PROTOCOL_VERSION,
    buildVersion: E2E_LOCAL_AGENT_BUILD_VERSION,
    transportDiagnosticsVersion: E2E_TRANSPORT_DIAGNOSTICS_VERSION,
    capabilities: E2E_LOCAL_AGENT_CAPABILITIES,
    agentId: identity.agentId,
    deviceFingerprint: identity.deviceFingerprint,
    publicKeyPem: identity.publicKeyPem,
    heartbeatNonce,
    heartbeatIssuedAt,
    heartbeatSignature,
    printers: [
      {
        printerId: "e2e-local-printer",
        printerName: printerName,
        model: "E2E Driver Queue",
        connection: "LOCAL_AGENT",
        online: true,
        isDefault: true,
        commandLanguage: "ZPL",
        protocols: ["DRIVER_QUEUE"],
        languages: ["ZPL"],
        mediaSizes: ["40x50mm"],
        dpi: 300,
      },
    ],
    capabilitySummary: {
      transports: ["LOCAL_AGENT"],
      protocols: ["DRIVER_QUEUE"],
      languages: ["ZPL"],
      supportsRaster: true,
      supportsPdf: true,
      dpiOptions: [300],
      mediaSizes: ["40x50mm"],
    },
  };
};

export const installLocalPrintAgentMock = async (page: Page, identity = e2ePrinterIdentity) => {
  const printerPayload = buildE2EPrinterPayload(identity);

  await page.route("http://127.0.0.1:17866/status**", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(printerPayload),
    })
  );
  await page.route("http://127.0.0.1:17866/backend/config**", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ success: true }),
    })
  );
  await page.route(/http:\/\/127\.0\.0\.1:17866\/printers?\/select/, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        success: true,
        selectedPrinterId: "e2e-local-printer",
        selectedPrinterName: printerName,
        protocolVersion: E2E_LOCAL_AGENT_PROTOCOL_VERSION,
        buildVersion: E2E_LOCAL_AGENT_BUILD_VERSION,
        transportDiagnosticsVersion: E2E_TRANSPORT_DIAGNOSTICS_VERSION,
        capabilities: E2E_LOCAL_AGENT_CAPABILITIES,
      }),
    })
  );
};

export const refreshE2EPrinterHeartbeat = async (page: Page, identity = e2ePrinterIdentity) => {
  const result = await page.evaluate(async (payload) => {
    const readCookie = (name: string) => {
      const match = document.cookie
        .split(";")
        .map((cookie) => cookie.trim())
        .find((cookie) => cookie.startsWith(`${name}=`));
      return match ? decodeURIComponent(match.split("=").slice(1).join("=")) : "";
    };

    const heartbeatRequest = () =>
      fetch("/api/manufacturer/printer-agent/heartbeat", {
        method: "POST",
        credentials: "include",
        headers: {
          "content-type": "application/json",
          "x-csrf-token": readCookie("aq_csrf"),
          "x-idempotency-key": crypto.randomUUID(),
        },
        body: JSON.stringify(payload),
      });
    let heartbeat = await heartbeatRequest();
    let heartbeatBody = await heartbeat.json().catch(() => null);
    if (heartbeat.status === 401) {
      const refreshed = await fetch("/api/auth/refresh", {
        method: "POST",
        credentials: "include",
        headers: {
          "content-type": "application/json",
          "x-csrf-token": readCookie("aq_csrf"),
          "x-idempotency-key": crypto.randomUUID(),
        },
        body: "{}",
      });
      if (!refreshed.ok) {
        return {
          ok: false,
          phase: "auth-refresh",
          status: refreshed.status,
          body: await refreshed.json().catch(() => null),
        };
      }
      heartbeat = await heartbeatRequest();
      heartbeatBody = await heartbeat.json().catch(() => null);
    }
    if (!heartbeat.ok || !heartbeatBody?.success) {
      return {
        ok: false,
        phase: "heartbeat",
        status: heartbeat.status,
        body: heartbeatBody,
      };
    }

    const status = await fetch("/api/manufacturer/printer-agent/status", {
      method: "GET",
      credentials: "include",
      cache: "no-store",
    });
    const statusBody = await status.json().catch(() => null);
    const data = statusBody?.data || {};
    const productionReady = Boolean(status.ok && statusBody?.success && data.connected && data.eligibleForPrinting);
    const helperObserved = Boolean(
      data.freshHelperHeartbeat ||
        data.signedAttestation?.present ||
        data.agentId ||
        data.buildVersion ||
        data.selectedPrinterId
    );
    const sessionGateEnforced = Boolean(
      status.ok &&
        statusBody?.success &&
        helperObserved &&
        data.persistentSessionRequired &&
        (data.persistentSessionDisconnected ||
          data.persistentSessionUpdateRequired ||
          data.connectorUpdateRequired ||
          data.missingFields?.includes("securePrinterSession"))
    );
    return {
      ok: productionReady || sessionGateEnforced,
      productionReady,
      sessionGateEnforced,
      phase: "status",
      status: status.status,
      body: statusBody,
    };
  }, buildE2EPrinterPayload(identity));

  expect(
    result.ok,
    `E2E printer helper readiness failed during ${result.phase}: ${JSON.stringify(result, null, 2)}`
  ).toBe(true);
  return result;
};

export const startE2ESignedConnectorSession = async (
  registrationId: string,
  backendUrl?: string,
  diagnosticTransport?: { confirmed: boolean; productionConfirmed?: boolean; disconnectAfterAck?: boolean;
    abortBeforeIntent?: boolean; captureScan?: boolean; waitForDiagnosticCompletion?: () => Promise<boolean>;
    onEvidence?: (evidence: Record<string, unknown>) => void },
  identity = e2ePrinterIdentity,
) => {
  const url = new URL("/api/printer-agent/session", backendUrl || process.env.VITE_API_PROXY_TARGET ||
    process.env.E2E_BACKEND_HEALTH_URL || "http://127.0.0.1:4000");
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  const socket = new WebSocket(url);
  const receive = (expectedType: string) => new Promise<Record<string, unknown>>((resolve, reject) => {
    const timeout = setTimeout(() => { cleanup(); reject(new Error(`Signed connector ${expectedType} timed out`)); }, 15_000);
    const onMessage = (event: MessageEvent) => {
      let body: Record<string, unknown>;
      try { body = JSON.parse(String(event.data)) as Record<string, unknown>; }
      catch { cleanup(); reject(new Error("Invalid signed connector response")); return; }
      if (body.type !== expectedType && body.type !== "error") return;
      cleanup();
      if (body.type === "error") {
        const errorCode = typeof body.errorCode === "string" && /^[a-z0-9_-]+$/i.test(body.errorCode) ? body.errorCode : null;
        const sqlState = String(body.error || "").match(/Code: `([A-Z0-9]{5})`/)?.[1];
        const status = typeof body.statusCode === "number" ? body.statusCode : null;
        const domain = String(body.error || "").match(/\b([A-Z]+(?:_[A-Z]+)+(?:_DENIED|_FAILED|_REQUIRED|_MISMATCH|_NOT_READY|_NOT_ACTIVE))\b/)?.[1];
        const relation = String(body.error || "").match(/(?:permission denied for (?:table|schema|function|relation) |row-level security policy for table ")("[A-Za-z_]+"|[A-Za-z_]+)/)?.[1];
        reject(new Error(`Signed connector ${expectedType} rejected: ${errorCode || domain || sqlState || status || "unclassified"}${relation ? ` (${relation})` : ""}`));
      } else resolve(body);
    };
    const onClose = () => { cleanup(); reject(new Error("Signed connector closed before acknowledgement")); };
    const cleanup = () => {
      clearTimeout(timeout); socket.removeEventListener("message", onMessage); socket.removeEventListener("close", onClose);
    };
    socket.addEventListener("message", onMessage);
    socket.addEventListener("close", onClose);
  });
  await new Promise<void>((resolve, reject) => {
    socket.addEventListener("open", () => resolve(), { once: true });
    socket.addEventListener("error", () => reject(new Error("Signed connector socket failed")), { once: true });
  });
  const common = { registrationId, agentId: identity.agentId,
    deviceFingerprint: identity.deviceFingerprint, selectedPrinterId: "e2e-local-printer",
    connectorVersion: E2E_LOCAL_AGENT_BUILD_VERSION };
  const hello = { type: "hello", ...common, nonce: randomUUID(), issuedAt: new Date().toISOString(),
    printerHealth: { capabilities: { supportsPersistentPrintSession: true }, dispatchEvidenceVersion: 1 } };
  const sessionReady = receive("session_ready");
  socket.send(JSON.stringify({ ...hello, signature: signPrinterAgentPayload(identity.privateKeyPem,
    buildPrinterAgentSessionPayload({ ...hello, messageType: "hello", dispatchEvidenceVersion: 1 })) }));
  const sessionId = String((await sessionReady.catch((error) => { socket.close(); throw error; })).sessionId);
  let messageSeq = 0;
  let outbound = Promise.resolve();
  const sendSigned = (type: string, fields: Record<string, unknown> = {}) => {
    const next = outbound.then(async () => {
    const message = { type, sessionId, messageSeq: ++messageSeq,
      ...(type === "heartbeat" ? { printerHealth: { healthVersion: 1,
        selectedPrinterId: common.selectedPrinterId, observedAt: new Date().toISOString(),
        discovered: true, queueAvailable: true, online: true } } : {}),
      nonce: randomUUID(), issuedAt: new Date().toISOString(), ...fields };
    const acknowledgement = receive("message_ack");
    socket.send(JSON.stringify({ ...message, signature: signPrinterAgentPayload(identity.privateKeyPem,
      buildPrinterAgentSessionPayload({ ...common, ...message, messageType: type })) }));
    await acknowledgement;
    });
    outbound = next.catch(() => undefined);
    return next;
  };
  const heartbeat = (health?: { online: boolean; observedAt?: string }) => sendSigned("heartbeat", health ? {
    printerHealth: { healthVersion: 1, selectedPrinterId: common.selectedPrinterId,
      observedAt: health.observedAt ?? new Date().toISOString(), discovered: true, queueAvailable: true, online: health.online },
  } : {});
  await heartbeat().catch((error) => { socket.close(); throw error; });
  const recordEvidence = async (entry: { action: "dispatch_intent" | "abort_unsubmitted";
    printerId: string; registrationId: string; printJobId: string; printItemId: string;
    attemptId: string; journalState: "ATTEMPT_RESERVED" | "NOT_RESERVED"; payloadHash: string; reason?: string }) => {
    if (diagnosticTransport?.abortBeforeIntent && entry.action === "dispatch_intent") {
      throw new Error("Disposable transport interrupted before dispatch intent was sent");
    }
    const body = { agentId: common.agentId, deviceFingerprint: common.deviceFingerprint,
      printerId: entry.printerId, registrationId: entry.registrationId, printJobId: entry.printJobId,
      printItemId: entry.printItemId, attemptId: entry.attemptId, journalState: entry.journalState,
      payloadHash: entry.payloadHash, ...(entry.reason ? { reason: entry.reason } : {}),
      dispatchEvidenceVersion: 1, nonce: randomUUID(), issuedAt: new Date().toISOString() };
    const signature = signPrinterAgentPayload(identity.privateKeyPem,
      buildPrinterAgentActionPayload({ ...body, action: entry.action }));
    const endpoint = entry.action === "dispatch_intent" ? "dispatch-intent" : "abort-unsubmitted";
    const response = await fetch(new URL(`/api/printer-agent/local/${endpoint}`, backendUrl ||
      process.env.VITE_API_PROXY_TARGET || process.env.E2E_BACKEND_HEALTH_URL || "http://127.0.0.1:4000"), {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ...body, signature }),
    });
    const result = await response.json() as { success?: boolean; data?: { authorized?: boolean } };
    diagnosticTransport?.onEvidence?.({ method: "POST", path: `/api/printer-agent/local/${endpoint}`,
      status: response.status, requestId: response.headers.get("x-request-id"), printItemId: entry.printItemId,
      authorized: result.data?.authorized === true });
    if (!response.ok || !result.success || (entry.action === "dispatch_intent" && result.data?.authorized !== true)) {
      throw new Error(`Signed connector ${entry.action} rejected: HTTP ${response.status}`);
    }
  };
  const spooledJobs: string[] = [];
  const capturedScanLinks: string[] = [];
  let spoolFailure: Error | null = null;
  socket.addEventListener("message", (event) => {
    const chunk = JSON.parse(String(event.data)) as Record<string, unknown>;
    if (chunk.type === "test_label" && diagnosticTransport) {
      void directPrintWorker.runPersistentDiagnosticTestJob(socket, {
        sessionId, registrationId, selectedPrinterId: common.selectedPrinterId,
        connectorVersion: common.connectorVersion, messageSeq,
      }, chunk, common.selectedPrinterId, {
        send: async (_socket, _session, _printer, event) => { await sendSigned(event.type, event); },
        print: async ({ request }) => {
          diagnosticTransport.onEvidence?.({ diagnosticSubmission: chunk.testJobId });
          return { printPath: "windows-raw-zpl", labelLanguage: "ZPL",
            jobRef: "qa-diagnostic-" + randomUUID(), bytesWritten: Buffer.byteLength(String(request.payloadContent || "")) };
        },
        wait: async () => ({ confirmed: diagnosticTransport.waitForDiagnosticCompletion
          ? await diagnosticTransport.waitForDiagnosticCompletion() : diagnosticTransport.confirmed }),
       }).catch((error) => { spoolFailure = new Error("Diagnostic worker: " + (error instanceof Error ? error.message : "unclassified")); });
      return;
    }
    if (chunk.type !== "print_chunk") return;
    void (async () => {
      const labels = Array.isArray(chunk.labels) ? chunk.labels as Record<string, unknown>[] : [];
      expect(labels.length).toBeGreaterThan(0);
      await directPrintWorker.runPersistentPrintChunk(socket, {
        sessionId, registrationId, selectedPrinterId: common.selectedPrinterId,
        connectorVersion: common.connectorVersion, messageSeq,
      }, chunk, common.selectedPrinterId, {
        send: async (_socket, _session, _printer, event) => { await sendSigned(event.type, event); },
        evidence: recordEvidence,
        print: async ({ request }) => {
          const zpl = String(request.payloadContent || "");
          expect(zpl).toMatch(/^\^XA/);
          expect(zpl).toContain("^XZ");
          expect(createHash("sha256").update(zpl).digest("hex")).toBe(request.payloadHash);
          spooledJobs.push(String(chunk.printJobId));
          if (diagnosticTransport?.captureScan || process.env.QA_P0_RUN_CONTROL === "signed-consumer") {
            const field = zpl.match(/\^FDLA,([^\^]+)\^FS/)?.[1];
            if (field) capturedScanLinks.push(field);
          }
          return { printPath: "windows-raw-zpl", labelLanguage: "ZPL",
            jobRef: `isolated-spool-${spooledJobs.length}`, bytesWritten: Buffer.byteLength(zpl) };
        },
        wait: async () => {
          if (diagnosticTransport?.disconnectAfterAck && socket.readyState === WebSocket.OPEN) {
            await new Promise<void>((done) => socket.addEventListener("close", () => done(), { once: true }));
          }
          return { confirmed: diagnosticTransport?.productionConfirmed ?? true };
        },
      });
    })().catch((error) => { spoolFailure = error instanceof Error ? error : new Error(String(error)); });
  });
  let inFlight = false;
  const timer = setInterval(() => {
    if (inFlight || socket.readyState !== WebSocket.OPEN) return;
    inFlight = true;
    void heartbeat().catch(() => socket.close()).finally(() => { inFlight = false; });
  }, 15_000);
  return { stop: () => { clearInterval(timer); socket.close(); }, stopAutomaticHeartbeat: () => clearInterval(timer), heartbeat, spooledJobs, capturedScanLinks,
    getSpoolFailure: () => spoolFailure };
};
