import cors from "cors";
import express from "express";
import fs from "fs";
import os from "os";
import path from "path";
import rateLimit, { ipKeyGenerator } from "express-rate-limit";
import { z } from "zod";
import { isZplCompatibleLanguageList } from "../printing/zplCompatibilityContract";
import { isAuthorizedConnectorUiOrigin } from "./uiOrigin";

import {
  buildCapabilitySummary,
  applyConfirmedZplCapabilities,
  buildSetupVerification,
  isVirtualNonLabelPrinter,
  listLocalPrinters,
  resolveDiscoveredPrinter,
  zplPrinterIdentity,
  type LocalAgentPrinter,
  type LocalAgentPrinterDiscoveryDiagnostics,
  type LocalAgentSetupVerification,
} from "./cups";
import {
  loadAgentState,
  inspectAgentState,
  mergeCalibrationProfile,
  saveAgentState,
  setAgentBackendUrl,
  type AgentState,
  type CalibrationProfile,
} from "./state";
import { buildDiagnosticTestZplPayload } from "./render";
import { startGatewayWorker } from "./gateway";
import { canDrainOrdinaryConnectorWork, directPrintSocketClosed, getPersistentPrintSessionStatus, requestDirectPrintWake, startDirectPrintWorker, stopDirectPrintAcquisition } from "./directPrintWorker";
import { buildPrinterAgentHeartbeatPayload, signPrinterAgentPayload } from "../services/printerAgentSigningService";
import {
  LOCAL_AGENT_CAPABILITIES,
  LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
  LOCAL_AGENT_TRANSPORT_DIAGNOSTICS_VERSION,
} from "../services/localAgentProtocol";
import { randomOpaqueToken } from "./crypto";
import { postInstallStatementSchema, signMaintenanceCheckpoint, signUpgradeDeviceChallenge, upgradeChallengeSchema } from "../services/connectorUpgradeDeviceProof";
import { createHash } from "crypto";
import { spawn } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import { registerOrdinaryLifecycle, runOrdinaryLifecycleCommand } from "./ordinaryLifecycle";
import { blockMaintenanceWork, closeOrdinaryConnectorAdmission, completeMaintenanceFenceRelease, connectorWorkIdle, enterMaintenanceFence, maintenanceCheckpoint, maintenanceHoldPendingPath, ordinaryConnectorStopping } from "./maintenanceFence";
import { afterMaintenanceResponse, createMaintenanceHold, maintenanceHoldStatus, readMaintenanceHoldTicket } from "./maintenanceHold";
import { maintenanceApiOrigin, maintenanceUiOrigin } from "./maintenanceOrigins";
import { windowsMaintenanceDrain } from "./windowsMaintenanceDrain";
import { inspectDispatchJournal } from "./dispatchJournal";
import { resolveLocalPrintAgentBuildVersion, resolveLocalPrintAgentVersion } from "./version";

const app = express();

const PORT = Number(String(process.env.PRINT_AGENT_PORT || "17866").trim()) || 17866;
const HOST = String(process.env.PRINT_AGENT_HOST || "127.0.0.1").trim() || "127.0.0.1";
if (!["127.0.0.1", "localhost", "::1"].includes(HOST)) {
  throw new Error("The connector management listener must bind to loopback.");
}
const AGENT_VERSION = resolveLocalPrintAgentVersion(process.env.PRINT_AGENT_VERSION);
const AGENT_BUILD_VERSION = resolveLocalPrintAgentBuildVersion(process.env.PRINT_AGENT_VERSION, process.env.PRINT_AGENT_BUILD_VERSION);
const INVENTORY_TTL_MS = Math.max(1500, Number(String(process.env.PRINT_AGENT_INVENTORY_TTL_MS || "5000").trim()) || 5000);
const cliArgs = new Set(process.argv.slice(2).map((arg) => String(arg || "").trim()));
const offlineUpgrade = cliArgs.has("--offline-existing-install");
const offlineSourceVersion = offlineUpgrade ? String(process.env.MSCQR_OFFLINE_SOURCE_VERSION || "") : "";
const maintenanceLauncher = path.join(path.dirname(process.execPath), "start-local-print-agent.cmd");
const runtimeFile = process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, "MSCQR", "local-print-agent", "bin", "mscqr-local-print-agent.exe");
const installedBridge = process.platform === "win32" && !offlineUpgrade && !!runtimeFile &&
  path.resolve(runtimeFile).toLowerCase() === path.resolve(process.execPath).toLowerCase() &&
  maintenanceApiOrigin.startsWith("https://") && maintenanceUiOrigin.startsWith("https://");
const bridgeCapable = (queue: string | null) => installedBridge && fs.existsSync(maintenanceLauncher) && !!windowsMaintenanceDrain(queue);

const bridge = createMaintenanceHold({
  identity: async () => {
    const state = await loadAgentState({ initialize: false });
    if (!state.selectedPrinterId || !bridgeCapable(state.selectedPrinterId) || !state.backendUrl ||
        new URL(state.backendUrl).origin !== maintenanceApiOrigin) throw new Error("The configured Windows hold is unavailable.");
    const [runtime, launcher] = await Promise.all([process.execPath, maintenanceLauncher].map(async file => {
      if (!(await fs.promises.lstat(file)).isFile()) throw new Error("The installed runtime path changed.");
      return createHash("sha256").update(await fs.promises.readFile(file)).digest("hex");
    }));
    return { ...state, queue: state.selectedPrinterId, version: AGENT_BUILD_VERSION, runtimeSha256: runtime, launcherSha256: launcher };
  },
  session: getPersistentPrintSessionStatus, origin: maintenanceApiOrigin, status: maintenanceHoldStatus,
  pause: enterMaintenanceFence,
  fence: () => { enterMaintenanceFence(); return stopDirectPrintAcquisition(); },
  checkpoint: () => ({ ...maintenanceCheckpoint(), socketClosed: directPrintSocketClosed() }),
  drain: async queue => {
    const observe = windowsMaintenanceDrain(queue);
    if (!observe) throw new Error("A supported device drain is unavailable.");
    await observe();
  },
  journal: inspectDispatchJournal, release: completeMaintenanceFenceRelease,
  localReleasePending: () => fs.existsSync(maintenanceHoldPendingPath()),
});
if (offlineUpgrade && (cliArgs.size !== 1 || !/^\d+\.\d+\.\d+(?:\.\d+)?$/.test(offlineSourceVersion))) {
  throw new Error("Unsupported offline connector upgrade source.");
}

const resolveSingleInstanceLockPath = () => {
  const base =
    process.env.PRINT_AGENT_LOCK_DIR ||
    (process.platform === "win32" && process.env.LOCALAPPDATA
      ? path.join(process.env.LOCALAPPDATA, "MSCQR", "local-print-agent")
      : path.join(os.tmpdir(), "mscqr-local-print-agent"));
  return path.join(base, "mscqr-local-print-agent.lock");
};

const acquireSingleInstanceLock = () => {
  const lockPath = resolveSingleInstanceLockPath();
  fs.mkdirSync(path.dirname(lockPath), { recursive: true });
  const tryAcquire = () => {
    const fd = fs.openSync(lockPath, "wx");
    fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, version: AGENT_BUILD_VERSION, startedAt: new Date().toISOString() }));
    return fd;
  };

  try {
    return { lockPath, fd: tryAcquire() };
  } catch (error: any) {
    if (error?.code !== "EEXIST") throw error;
    let existing: string | undefined;
    try {
      existing = fs.readFileSync(lockPath, "utf8");
      const { pid } = JSON.parse(existing);
      if (Number.isSafeInteger(pid) && pid > 0 && pid !== process.pid) process.kill(pid, 0);
    } catch (reason) {
      const code = (reason as NodeJS.ErrnoException).code;
      // An incomplete lock can belong to a concurrent startup. Reclaim only
      // a readable lock whose owner is known to have exited.
      if (code === "ENOENT") return { lockPath, fd: tryAcquire() };
      if (code === "ESRCH" && existing === fs.readFileSync(lockPath, "utf8")) {
        fs.rmSync(lockPath, { force: true });
        return { lockPath, fd: tryAcquire() };
      }
    }
    throw Object.assign(new Error("Another MSCQR Connector instance is already running."), { lockPath });
  }
};

type AgentSnapshot = {
  connected: boolean;
  printerName: string | null;
  printerId: string | null;
  selectedPrinterId: string | null;
  selectedPrinterName: string | null;
  deviceName: string;
  agentVersion: string;
  protocolVersion: string;
  buildVersion: string;
  transportDiagnosticsVersion: string;
  capabilities: typeof LOCAL_AGENT_CAPABILITIES;
  error: string | null;
  agentId: string;
  deviceFingerprint: string;
  publicKeyPem: string;
  backendConfigured: boolean;
  heartbeatNonce: string;
  heartbeatIssuedAt: string;
  heartbeatSignature: string;
  capabilitySummary: ReturnType<typeof buildCapabilitySummary>;
  printers: LocalAgentPrinter[];
  printerDiscoveryDiagnostics: LocalAgentPrinterDiscoveryDiagnostics | null;
  calibrationProfile: CalibrationProfile | null;
  setupVerification: LocalAgentSetupVerification;
  inventoryObservedAt?: string;
  websocket: ReturnType<typeof getPersistentPrintSessionStatus>;
};

let inventoryCache:
  | {
      expiresAt: number;
      snapshot: AgentSnapshot;
    }
  | null = null;

const resolveDeviceName = () => {
  const hostname = String(os.hostname() || "").trim();
  if (hostname && hostname.toUpperCase() !== "UNKNOWN") return hostname;
  try {
    const username = String(os.userInfo().username || "").trim();
    if (username) return `${username}-workstation`;
  } catch {
    // fallback below
  }
  return process.platform === "darwin" ? "macOS-workstation" : "workstation";
};

const buildVersionPayload = () => ({
  agentVersion: AGENT_VERSION,
  buildVersion: AGENT_BUILD_VERSION,
  protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
  transportDiagnosticsVersion: LOCAL_AGENT_TRANSPORT_DIAGNOSTICS_VERSION,
  capabilities: LOCAL_AGENT_CAPABILITIES,
});

const runSelfTest = async () => {
  const diagnosticZpl = buildDiagnosticTestZplPayload();
  const printerInventory = await listLocalPrinters().catch((error: any) => ({
    printers: [],
    error: error?.message || "Printer discovery self-test failed.",
    diagnostics: null,
  }));
  console.log(
    JSON.stringify(
      {
        ok: true,
        ...buildVersionPayload(),
        renderModule: {
          diagnosticZplBytes: Buffer.byteLength(diagnosticZpl, "utf8"),
          startsWithZplStart: diagnosticZpl.trim().startsWith("^XA"),
          endsWithZplEnd: diagnosticZpl.trim().endsWith("^XZ"),
        },
        printerDiscovery: {
          printerCount: printerInventory.printers.length,
          error: printerInventory.error || null,
          diagnostics: printerInventory.diagnostics || null,
        },
      },
      null,
      2
    )
  );
};

if (cliArgs.has("--version")) {
  console.log(AGENT_BUILD_VERSION);
  process.exit(0);
}

if (cliArgs.has("--version-json") || cliArgs.has("--status-json")) {
  console.log(JSON.stringify(buildVersionPayload(), null, 2));
  process.exit(0);
}

if (cliArgs.has("--validate-state")) {
  inspectAgentState().then(evidence => {
    console.log(JSON.stringify(evidence));
    process.exit(0);
  }).catch(() => { console.error("Existing connector identity validation failed."); process.exit(1); });
}

if (cliArgs.has("--sign-upgrade-challenge")) {
  (async () => {
    let input = "";
    for await (const chunk of process.stdin) {
      input += String(chunk);
      if (input.length > 4096) throw new Error("Upgrade challenge exceeds the bounded input.");
    }
    const challenge = upgradeChallengeSchema.parse(JSON.parse(input));
    const state = await loadAgentState({ initialize: false });
    if (challenge.targetVersion !== AGENT_BUILD_VERSION ||
        challenge.agentId !== state.agentId || challenge.deviceFingerprint !== state.deviceFingerprint ||
        Date.parse(challenge.expiresAt) <= Date.now() || Date.parse(challenge.expiresAt) > Date.now() + 120_000) {
      throw new Error("Upgrade challenge does not match the existing device.");
    }
    console.log(JSON.stringify({ challengeId: challenge.challengeId,
      signature: signUpgradeDeviceChallenge(state.privateKeyPem, challenge) }));
    process.exit(0);
  })().catch(() => { console.error("Upgrade device proof could not be established."); process.exit(1); });
}

if (cliArgs.has("--self-test")) {
  runSelfTest()
    .then(() => process.exit(0))
    .catch((error: any) => {
      console.error(
        JSON.stringify(
          {
            ok: false,
            ...buildVersionPayload(),
            error: error?.message || "Local connector self-test failed.",
          },
          null,
          2
        )
      );
      process.exit(1);
    });
}

const lifecycleCommand = [...cliArgs].find(arg => arg.startsWith("--lifecycle-"));
if (lifecycleCommand) {
  if (cliArgs.size !== 1 || !["--lifecycle-status", "--lifecycle-stop", "--lifecycle-wait"].includes(lifecycleCommand)) {
    console.error("Specify one supported connector lifecycle command.");
    process.exit(2);
  }
  if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) throw new Error("Invalid connector lifecycle port.");
  const baseUrl = new URL("http://127.0.0.1");
  baseUrl.hostname = HOST === "::1" ? "[::1]" : HOST;
  baseUrl.port = String(PORT);
  const operation = lifecycleCommand === "--lifecycle-stop" ? "stop" : lifecycleCommand === "--lifecycle-wait" ? "wait" : "status";
  runOrdinaryLifecycleCommand(operation, baseUrl.origin, resolveSingleInstanceLockPath())
    .then(status => { console.log(JSON.stringify(status)); process.exit(0); })
    .catch((error: unknown) => {
      console.error(error instanceof Error ? error.message : "Connector lifecycle command failed.");
      process.exit(1);
    });
}

let singleInstanceLock: { lockPath: string; fd: number } | null = null;
try {
  if (!lifecycleCommand && !cliArgs.has("--validate-state") && !cliArgs.has("--sign-upgrade-challenge")) {
    singleInstanceLock = acquireSingleInstanceLock();
  }
} catch (error: any) {
  console.error(
    JSON.stringify({
      ok: false,
      ...buildVersionPayload(),
      error: error?.message || "Another MSCQR Connector instance is already running.",
      lockPath: error?.lockPath || null,
    })
  );
  process.exit(75);
}

const releaseSingleInstanceLock = () => {
  if (!singleInstanceLock) return;
  try {
    fs.closeSync(singleInstanceLock.fd);
  } catch {
    // ignore shutdown cleanup errors
  }
  try {
    fs.rmSync(singleInstanceLock.lockPath, { force: true });
  } catch {
    // ignore shutdown cleanup errors
  }
  singleInstanceLock = null;
};

process.once("exit", releaseSingleInstanceLock);

let server: ReturnType<typeof app.listen> | undefined;
let stopGateway: (() => void) | undefined;
let bridgeRestartScheduled = false;
let bridgeOperations = 0;
let bridgeStartup = true;

const beginOrdinaryStop = () => {
  if (ordinaryConnectorStopping() || bridgeRestartScheduled || bridgeOperations || bridgeStartup || !canDrainOrdinaryConnectorWork()) return false;
  closeOrdinaryConnectorAdmission();
  stopGateway?.();
  return true;
};

const drainOrdinaryStop = async () => {
  while (!connectorWorkIdle()) await delay(25);
  await stopDirectPrintAcquisition();
  if (!directPrintSocketClosed()) throw new Error("The connector socket did not close.");
  if (!server) { process.exit(0); }
  server.close(() => process.exit(0));
  server.closeIdleConnections();
};

const continueOrdinaryStop = () => {
  void drainOrdinaryStop().catch(() => console.error("Ordinary shutdown could not complete. Work acquisition remains closed."));
};

const stopOnSignal = () => {
  if (offlineUpgrade) { process.exit(0); }
  if (beginOrdinaryStop()) continueOrdinaryStop();
};
process.on("SIGINT", stopOnSignal);
process.on("SIGTERM", stopOnSignal);

if (cliArgs.has("--initialize-state")) {
  if (cliArgs.size !== 1) {
    console.error("Connector identity initialization cannot be combined with another operation.");
    process.exit(2);
  }
  loadAgentState({ initialize: true }).then(() => inspectAgentState()).then(evidence => {
    console.log(JSON.stringify(evidence));
    process.exit(0);
  }).catch(() => { console.error("Connector identity initialization failed; preserve existing state and inspect the configured path."); process.exit(1); });
}

app.use((_req, res, next) => {
  res.setHeader("Access-Control-Allow-Private-Network", "true");
  next();
});
app.use(
  cors({
    origin: (origin, callback) => callback(null, origin && isAuthorizedConnectorUiOrigin(origin) ? origin : false),
    methods: ["GET", "POST", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Access-Control-Request-Private-Network"],
  })
);
app.use(rateLimit({
  windowMs: 60_000,
  limit: 120,
  standardHeaders: true,
  legacyHeaders: false,
  skip: (req) => req.method !== "POST",
  keyGenerator: (req) => ipKeyGenerator(req.socket.remoteAddress || "unknown"),
  handler: (_req, res) => res.status(429).set("Retry-After", "60").json({ success: false, error: "Too many connector requests. Retry in one minute." }),
}));
app.use(express.json({ limit: "1mb" }));
if (!offlineUpgrade) registerOrdinaryLifecycle(app, {
  version: AGENT_BUILD_VERSION,
  connected: () => getPersistentPrintSessionStatus().connected,
  stopping: ordinaryConnectorStopping,
  beginStop: beginOrdinaryStop,
  drain: continueOrdinaryStop,
});
app.use((req, res, next) => {
  if (req.method === "POST" && ordinaryConnectorStopping()) {
    return res.status(409).json({ success: false, error: "Connector is shutting down." });
  }
  if (req.method === "POST" && !isAuthorizedConnectorUiOrigin(req.get("origin"))) {
    return res.status(403).json({ success: false, error: "This site is not authorized to change connector settings." });
  }
  if (req.method === "POST" && /^\/(printer[s]?\/(select|calibration)|backend\/config|wake)$/.test(req.path)) {
    try {
      const ticket = readMaintenanceHoldTicket();
      if (ticket?.binding && ticket.phase !== "released") throw new Error("Maintenance hold is active.");
    } catch {
      return res.status(409).json({ success: false, error: "Connector settings are frozen during maintenance." });
    }
  }
  next();
});
if (offlineUpgrade) app.use((req, res, next) => {
  if ((req.method === "GET" && req.path === "/status") ||
      (req.method === "POST" && ["/maintenance/device-proof", "/maintenance/fence",
        "/maintenance/checkpoint-evidence", "/maintenance/shutdown"].includes(req.path))) return next();
  return res.status(403).json({ success: false, error: "Offline upgrade permits maintenance only." });
});

const buildSnapshot = async (forceRefresh = false): Promise<{ state: AgentState; snapshot: AgentSnapshot }> => {
  if (!forceRefresh && inventoryCache && inventoryCache.expiresAt > Date.now()) {
    const state = await loadAgentState();
    return {
      state,
      snapshot: {
        ...inventoryCache.snapshot,
        websocket: getPersistentPrintSessionStatus(),
        calibrationProfile:
          inventoryCache.snapshot.selectedPrinterId
            ? state.calibrationProfiles[inventoryCache.snapshot.selectedPrinterId] || null
            : null,
      },
    };
  }

  let state = await loadAgentState();
  const inventory = await listLocalPrinters();
  const printers = inventory.printers.map((printer) => applyConfirmedZplCapabilities(printer, state.calibrationProfiles[printer.printerId]));
  const selection = resolveDiscoveredPrinter(printers, state.selectedPrinterId);
  const resolvedSelectedId = selection.printerId;
  if (resolvedSelectedId && resolvedSelectedId !== state.selectedPrinterId) {
    const ticket = readMaintenanceHoldTicket();
    if (ticket?.binding && ticket.phase !== "released") throw new Error("The maintenance printer must retain its local identity.");
    state = {
      ...state,
      selectedPrinterId: resolvedSelectedId,
    };
    await saveAgentState(state);
  }

  const selectedPrinter = selection.printer;

  const connected = Boolean(selectedPrinter && selectedPrinter.online);
  const error =
    printers.length === 0
      ? inventory.error || "No printers detected by the local operating system."
      : !selectedPrinter
        ? state.selectedPrinterId
          ? "The selected local label printer is unavailable."
          : "Select a printer before printing."
        : selectedPrinter.online
          ? null
          : `${selectedPrinter.printerName} is offline or paused.`;
  const setupVerification = buildSetupVerification({
    printers,
    selection,
    connected,
    inventoryError: inventory.error,
    discoveryState: inventory.discoveryState,
  });

  const snapshot: AgentSnapshot = {
    connected,
    printerName: selectedPrinter?.printerName || null,
    printerId: selectedPrinter?.printerId || null,
    selectedPrinterId: state.selectedPrinterId,
    inventoryObservedAt: inventory.observedAt ?? new Date().toISOString(),
    selectedPrinterName: selectedPrinter?.printerName || null,
    deviceName: resolveDeviceName(),
    agentVersion: AGENT_VERSION,
    protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
    buildVersion: AGENT_BUILD_VERSION,
    transportDiagnosticsVersion: LOCAL_AGENT_TRANSPORT_DIAGNOSTICS_VERSION,
    capabilities: { ...LOCAL_AGENT_CAPABILITIES,
      ...(bridgeCapable(selectedPrinter?.printerId || null) && state.backendUrl && new URL(state.backendUrl).origin === maintenanceApiOrigin
        ? { supportsTemporaryMaintenanceHold: true } : {}) },
    error,
    agentId: state.agentId,
    deviceFingerprint: state.deviceFingerprint,
    publicKeyPem: state.publicKeyPem,
    backendConfigured: Boolean(state.backendUrl || process.env.PRINT_AGENT_BACKEND_URL || process.env.PRINT_GATEWAY_BACKEND_URL),
    ...buildSignedHeartbeat({
      state,
      printerId: selectedPrinter?.printerId || null,
      connected,
    }),
    capabilitySummary: selection.printerId ? buildCapabilitySummary(printers, selection.printerId) : null,
    printers,
    printerDiscoveryDiagnostics: inventory.diagnostics || null,
    calibrationProfile: selectedPrinter ? state.calibrationProfiles[selectedPrinter.printerId] || null : null,
    setupVerification,
    websocket: getPersistentPrintSessionStatus(),
  };

  inventoryCache = {
    expiresAt: Date.now() + INVENTORY_TTL_MS,
    snapshot,
  };

  return { state, snapshot };
};

const invalidateInventoryCache = () => {
  inventoryCache = null;
};

const buildSignedHeartbeat = (params: {
  state: AgentState;
  printerId: string | null;
  connected: boolean;
}) => {
  const heartbeatNonce = randomOpaqueToken(12);
  const heartbeatIssuedAt = new Date().toISOString();
  const payload = buildPrinterAgentHeartbeatPayload({
    userId: "manufacturer-browser-heartbeat",
    agentId: params.state.agentId,
    deviceFingerprint: params.state.deviceFingerprint,
    printerId: params.printerId || "unknown-printer",
    connected: params.connected,
    heartbeatNonce,
    heartbeatIssuedAt,
  });

  return {
    heartbeatNonce,
    heartbeatIssuedAt,
    heartbeatSignature: signPrinterAgentPayload(params.state.privateKeyPem, payload),
  };
};

const requirePrinter = async (printerId: string | null | undefined) => {
  const { state, snapshot } = await buildSnapshot(true);
  const explicitPrinterId = String(printerId || "").trim();
  const resolvedPrinterId = String(explicitPrinterId || snapshot.selectedPrinterId || "").trim();
  const printer = snapshot.printers.find((item) => item.printerId === resolvedPrinterId) || null;

  if (!printer) {
    throw Object.assign(new Error(explicitPrinterId ? "Selected printer is no longer available. Choose an active printer." : "No local printer is available."), { statusCode: 404 });
  }

  if (!printer.online) {
    throw Object.assign(new Error(`${printer.printerName} is offline.`), { statusCode: 409 });
  }

  if (isVirtualNonLabelPrinter(printer)) {
    throw Object.assign(
      new Error("Fax/PDF printers cannot be used for MSCQR labels. Choose a ZPL-compatible label printer."),
      { statusCode: 409 }
    );
  }

  return { state, snapshot, printer };
};

app.get("/status", async (req, res) => {
  try {
    if (offlineUpgrade || req.query.upgrade === "1") {
      const state = await loadAgentState({ initialize: false });
      return res.json({ connected: false, agentId: state.agentId, deviceFingerprint: state.deviceFingerprint,
        selectedPrinterId: state.selectedPrinterId, buildVersion: offlineUpgrade ? offlineSourceVersion : AGENT_BUILD_VERSION,
        protocolVersion: LOCAL_AGENT_DIRECT_PROTOCOL_VERSION,
        ...(offlineUpgrade ? { upgradeMode: "OFFLINE_EXISTING_INSTALL" } : {}),
        websocket: getPersistentPrintSessionStatus() });
    }
    const { snapshot } = await buildSnapshot();
    res.json(snapshot);
  } catch (error: any) {
    res.status(500).json({
      connected: false,
      error: error?.message || "Local print agent failed to inspect printers.",
      printers: [],
      websocket: getPersistentPrintSessionStatus(),
      setupVerification: {
        state: "PRINTER_UNAVAILABLE",
        success: false,
        message: error?.message || "Local print agent failed to inspect printers.",
        printerCount: 0,
        onlinePrinterCount: 0,
        selectedPrinterId: null,
        selectedPrinterName: null,
        selectionSource: "none",
      },
    });
  }
});

// Local checkpoint only. It is never independent isolation evidence or upgrade authorization.
app.post("/maintenance/fence", (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  try {
    enterMaintenanceFence();
    stopDirectPrintAcquisition();
    return res.json({ success: true, checkpoint: { ...maintenanceCheckpoint(), socketClosed: directPrintSocketClosed() } });
  }
  catch { return res.status(503).json({ success: false, error: "Maintenance fence could not be persisted; printing remains stopped." }); }
});
app.get("/maintenance/checkpoint", (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  return res.json({ ...maintenanceCheckpoint(), socketClosed: directPrintSocketClosed() });
});

for (const [operation, handler] of [["hold-ticket", bridge.ticket], ["hold-proof", bridge.proof], ["hold-finish", bridge.finish]] as const) {
  app.post(`/maintenance/${operation}`, async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    if (!installedBridge || req.get("origin") !== maintenanceUiOrigin) {
      return res.status(403).json({ success: false, error: "The maintenance bridge is unavailable for this origin." });
    }
    bridgeOperations += 1;
    try {
      const result = await handler(req.body);
      if ("restart" in result && result.restart) {
        if (bridgeRestartScheduled) return res.json({ success: true, data: { restarting: true } });
        bridgeRestartScheduled = true;
        const quote = (value: string) => `'${value.replace(/'/g, "''")}'`;
        const script = `$ErrorActionPreference='Stop'; $parent=Get-Process -Id ${process.pid} -ErrorAction SilentlyContinue; ` +
          `if ($parent) { Wait-Process -InputObject $parent -Timeout 20 }; ` +
          `if ((Get-FileHash -LiteralPath ${quote(maintenanceLauncher)} -Algorithm SHA256).Hash -ine ${quote(result.launcherSha256!)}) { throw 'The launcher changed.' }; ` +
          `Start-Process -FilePath ${quote(maintenanceLauncher)} -WindowStyle Hidden`;
        const launcher = spawn("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")],
          { detached: true, windowsHide: true, stdio: "ignore" });
        try { await new Promise<void>((resolve, reject) => { launcher.once("spawn", resolve); launcher.once("error", reject); }); }
        catch (error) { bridgeRestartScheduled = false; throw error; }
        launcher.unref();
        afterMaintenanceResponse(res, () => setImmediate(() => process.exit(0)));
        if (res.destroyed || res.writableFinished) return;
        return res.json({ success: true, data: { restarting: true } });
      }
      return res.json({ success: true, data: result });
    } catch {
      return res.status(409).json({ success: false, error: "The exact Windows maintenance hold could not be verified." });
    } finally { bridgeOperations -= 1; }
  });
}

app.post("/maintenance/shutdown", (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const checkpoint = maintenanceCheckpoint();
  if (!checkpoint.fenced || !checkpoint.idle || !directPrintSocketClosed()) {
    return res.status(409).json({ success: false, error: "Connector maintenance has not drained." });
  }
  res.once("finish", () => setImmediate(() => process.exit(0)));
  return res.json({ success: true });
});

app.post("/maintenance/device-proof", async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  try {
    const challenge = upgradeChallengeSchema.parse(req.body);
    const state = await loadAgentState({ initialize: !offlineUpgrade });
    const now = Date.now();
    const expiresAt = Date.parse(challenge.expiresAt);
    if (challenge.agentId !== state.agentId || challenge.deviceFingerprint !== state.deviceFingerprint ||
        (offlineUpgrade && challenge.targetVersion !== AGENT_BUILD_VERSION) ||
        challenge.currentVersion !== (offlineUpgrade ? offlineSourceVersion : AGENT_BUILD_VERSION) || expiresAt <= now - 180_000 ||
        expiresAt > now + 300_000) throw new Error("Device proof challenge rejected");
    return res.json({ success: true, attemptId: challenge.attemptId,
      signature: signUpgradeDeviceChallenge(state.privateKeyPem, challenge) });
  } catch {
    return res.status(403).json({ success: false, error: "Connector upgrade device challenge was rejected." });
  }
});

app.post("/maintenance/checkpoint-evidence", async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  try {
    const challenge = upgradeChallengeSchema.parse(req.body);
    const state = await loadAgentState({ initialize: !offlineUpgrade });
    if (challenge.agentId !== state.agentId || challenge.deviceFingerprint !== state.deviceFingerprint ||
        (offlineUpgrade && challenge.targetVersion !== AGENT_BUILD_VERSION) ||
        challenge.currentVersion !== (offlineUpgrade ? offlineSourceVersion : AGENT_BUILD_VERSION) || Date.parse(challenge.expiresAt) <= Date.now() - 180_000 ||
        Date.parse(challenge.expiresAt) > Date.now() + 300_000) throw new Error("Checkpoint challenge rejected");
    if (!maintenanceCheckpoint().fenced) throw new Error("Maintenance fence is absent");
    enterMaintenanceFence();
    stopDirectPrintAcquisition();
    const checkpoint = { ...maintenanceCheckpoint(), socketClosed: directPrintSocketClosed() };
    if (!checkpoint.fenced || !checkpoint.idle || !checkpoint.socketClosed) {
      return res.status(409).json({ success: false, error: "Connector work has not drained." });
    }
    const journal = await inspectDispatchJournal();
    const evidence = signMaintenanceCheckpoint(state.privateKeyPem, { purpose: "mscqr-connector-maintenance-checkpoint-v1",
      challenge, observedAt: new Date().toISOString(), fence: checkpoint, journal, physicalOutcomes: "UNVERIFIED" });
    return res.json({ success: true, evidence });
  } catch {
    return res.status(403).json({ success: false, error: "Connector maintenance checkpoint could not be verified." });
  }
});

app.post("/maintenance/postinstall-proof", async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  try {
    const { attemptId } = z.object({ attemptId: z.string().uuid() }).strict().parse(req.body);
    const state = await loadAgentState({ initialize: false });
    const session = getPersistentPrintSessionStatus();
    if (!maintenanceCheckpoint().fenced || !session.connected || !session.sessionId ||
        !session.registrationId || !session.selectedPrinterId || session.selectedPrinterId !== state.selectedPrinterId ||
        !session.lastHeartbeatAt || Date.now() - Date.parse(session.lastHeartbeatAt) > 120_000)
      throw new Error("Post-install session is not trusted");
    const journal = await inspectDispatchJournal();
    const statement = JSON.stringify(postInstallStatementSchema.parse({ purpose: "mscqr-connector-upgrade-postinstall-v1",
      attemptId, observedAt: new Date().toISOString(), version: AGENT_BUILD_VERSION,
      sha256: createHash("sha256").update(await fs.promises.readFile(process.execPath)).digest("hex"),
      agentId: state.agentId, deviceFingerprint: state.deviceFingerprint,
      registrationId: session.registrationId, selectedPrinterId: session.selectedPrinterId,
      sessionId: session.sessionId, journalSha256: journal.sha256, fenced: true }));
    return res.json({ success: true, proof: { statement, signature: signPrinterAgentPayload(state.privateKeyPem, statement) } });
  } catch {
    return res.status(409).json({ success: false, error: "Post-install connector verification is unavailable." });
  }
});

app.get("/printers", async (_req, res) => {
  try {
    const { snapshot } = await buildSnapshot();
    res.json({
      success: true,
      printers: snapshot.printers,
      printerDiscoveryDiagnostics: snapshot.printerDiscoveryDiagnostics,
      selectedPrinterId: snapshot.selectedPrinterId,
      selectedPrinterName: snapshot.selectedPrinterName,
      connected: snapshot.connected,
      error: snapshot.error,
    });
  } catch (error: any) {
    res.status(500).json({
      success: false,
      error: error?.message || "Local printer discovery failed.",
    });
  }
});

app.get("/debug/windows-printer-discovery", async (_req, res) => {
  try {
    const inventory = await listLocalPrinters();
    res.json({
      success: inventory.printers.length > 0,
      platform: process.platform,
      agentVersion: AGENT_VERSION,
      buildVersion: AGENT_BUILD_VERSION,
      printers: inventory.printers,
      printerDiscoveryDiagnostics: inventory.diagnostics || null,
      error: inventory.error || null,
    });
  } catch (error: any) {
    res.status(500).json({
      success: false,
      platform: process.platform,
      agentVersion: AGENT_VERSION,
      buildVersion: AGENT_BUILD_VERSION,
      printers: [],
      printerDiscoveryDiagnostics: null,
      error: error?.message || "Windows printer discovery debug failed.",
    });
  }
});

const selectPrinter = async (req: express.Request, res: express.Response) => {
  try {
    const printerId = String(req.body?.printerId || "").trim();
    if (!printerId) {
      return res.status(400).json({ success: false, error: "printerId is required" });
    }
    const { state, snapshot, printer } = await requirePrinter(printerId);
    const nextState: AgentState = {
      ...state,
      selectedPrinterId: printer.printerId,
    };
    await saveAgentState(nextState);
    invalidateInventoryCache();
    return res.json({
      success: true,
      selectedPrinterId: printer.printerId,
      selectedPrinterName: printer.printerName,
      printers: snapshot.printers,
    });
  } catch (error: any) {
    return res.status(error?.statusCode || 500).json({
      success: false,
      error: error?.message || "Could not switch local printer.",
    });
  }
};

app.post("/printer/select", selectPrinter);
app.post("/printers/select", selectPrinter);

const saveCalibration = async (req: express.Request, res: express.Response) => {
  try {
    const printerId = String(req.body?.printerId || "").trim();
    if (!printerId) {
      return res.status(400).json({ success: false, error: "printerId is required" });
    }

    const { state, printer } = await requirePrinter(printerId);
    if (req.body?.zplCompatible === true && (
      Number(req.body?.dpi) !== 300 ||
      (printer.dpi != null && printer.dpi !== 300) ||
      (printer.languages.length > 0 && !isZplCompatibleLanguageList(printer.languages))
    )) {
      return res.status(409).json({ success: false, error: "Confirm a 300 dpi printer in ZPL mode with a matching Windows driver before saving this profile." });
    }
    const nextState = mergeCalibrationProfile(state, printer.printerId, {
      ...(req.body || {}),
      ...(req.body?.zplCompatible === true ? { zplPrinterIdentity: zplPrinterIdentity(printer) } : {}),
    });
    await saveAgentState(nextState);
    invalidateInventoryCache();

    return res.json({
      success: true,
      printerId: printer.printerId,
      calibrationProfile: nextState.calibrationProfiles[printer.printerId] || null,
    });
  } catch (error: any) {
    return res.status(error?.statusCode || 500).json({
      success: false,
      error: error?.message || "Could not save calibration profile.",
    });
  }
};

app.post("/printer/calibration", saveCalibration);
app.post("/printers/calibration", saveCalibration);

const backendConfigSchema = z
  .object({
    backendUrl: z.string().trim().url().max(500),
  })
  .strict();

app.post("/backend/config", async (req, res) => {
  try {
    const parsed = backendConfigSchema.safeParse(req.body || {});
    if (!parsed.success) {
      return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "backendUrl is required" });
    }

    const state = await loadAgentState();
    const nextState = setAgentBackendUrl(state, parsed.data.backendUrl);
    await saveAgentState(nextState);
    invalidateInventoryCache();

    return res.json({
      success: true,
      backendUrl: nextState.backendUrl,
    });
  } catch (error: any) {
    return res.status(500).json({
      success: false,
      error: error?.message || "Could not save backend connection details.",
    });
  }
});

app.post("/wake", async (req, res) => {
  try {
    const reason = String(req.body?.reason || "user_print_job_created").trim().slice(0, 80) || "user_print_job_created";
    const result = requestDirectPrintWake(reason);
    return res.json({
      success: true,
      data: result,
    });
  } catch (error: any) {
    return res.status(500).json({
      success: false,
      error: error?.message || "Could not wake local print worker.",
    });
  }
});

app.post("/print", async (_req, res) => {
  return res.status(410).json({
    success: false,
    error:
      "Legacy browser-submitted local printing has been disabled. Create a controlled MSCQR print job so the connector can claim approved work directly from the server.",
  });
});

if (!lifecycleCommand && !cliArgs.has("--self-test") && !cliArgs.has("--validate-state") && !cliArgs.has("--initialize-state") &&
    !cliArgs.has("--sign-upgrade-challenge")) {
  loadAgentState({ initialize: false }).then(async () => {
    if (offlineUpgrade) {
      if (!maintenanceCheckpoint().fenced) throw new Error("Offline upgrade requires a persistent maintenance fence.");
      await inspectDispatchJournal();
    }
    let holdStartup = "normal";
    if (!offlineUpgrade) {
      try { holdStartup = await bridge.recoverAtStartup(); }
      catch { holdStartup = "blocked"; blockMaintenanceWork(); stopDirectPrintAcquisition(); }
    }
    bridgeStartup = holdStartup === "verify-restart";
    server = app.listen(PORT, HOST, () => {
      console.log(`MSCQR local print agent listening on http://${HOST}:${PORT}`);
      if (!offlineUpgrade && holdStartup === "normal") {
        stopGateway = startGatewayWorker();
        startDirectPrintWorker();
      }
      if (holdStartup === "retry-request") startDirectPrintWorker();
      if (holdStartup === "verify-restart") {
        let verified = false;
        startDirectPrintWorker(() => !verified);
        const until = Date.now() + 20_000;
        const timer = setInterval(() => {
          if (Date.now() >= until) { clearInterval(timer); bridgeStartup = false; stopDirectPrintAcquisition(); return; }
          if (!getPersistentPrintSessionStatus().connected) return;
          clearInterval(timer);
          void bridge.verifyRestart().then(() => { verified = true; stopGateway = startGatewayWorker(); })
            .catch(() => stopDirectPrintAcquisition()).finally(() => { bridgeStartup = false; });
        }, 250);
      }
    });
  }).catch(() => { console.error("Existing connector identity is unavailable; startup refused."); process.exit(1); });
}
