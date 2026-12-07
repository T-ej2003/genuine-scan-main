import { createDiagnosticChallenge } from "./printerDiagnosticChallenge";
import { createHash, randomUUID } from "crypto";
import {
  PrintPayloadType,
  Printer,
  PrinterConnectionType,
  PrinterDeliveryMode,
  PrinterLanguageKind,
} from "@prisma/client";

import { buildCanonicalQrLabel } from "../printing/canonicalLabel";
import { inspectIppJob, submitPdfToIppPrinter } from "../printing/ippClient";
import { normalizeLabelCalibration, renderPdfLabelBuffer } from "../printing/pdfLabel";
import { resolvePrinterLanguageRenderer } from "../printing/renderers";
import {
  PRINTER_TEST_QR_ID_PREFIX,
  buildScanUrl,
  randomNonce,
  signQrPayload,
} from "./qrTokenService";
import { sendRawPayloadToNetworkPrinter } from "./networkPrinterSocketService";
import { resolvePrinterConfirmationMode, type PrintConfirmationMode } from "./printConfirmationService";
import { buildKnownGoodDiagnosticZplPayload, resolvePayloadType, supportsNetworkDirectPayload, type PrinterPayloadProfile } from "./printPayloadService";
import { getZebraTotalLabelCount, waitForZebraLabelConfirmation } from "./zebraPrinterStatusService";
import { classifyIndustrialZplPrinterProfile } from "../printing/zplCompatibilityContract";
import { administerPrintingPrinter, mutatePrintingTestLabelJob } from "../rls-waves/session-c/c02/printingLifecycleRepository";

const PRINTER_TEST_LABEL_TIMEOUT_MS = Math.max(
  15_000,
  Math.min(5 * 60_000, Number(process.env.PRINTER_TEST_LABEL_TIMEOUT_MS || 90_000) || 90_000)
);
const PRINTER_TEST_IPP_CONFIRM_POLL_MS = Math.max(
  500,
  Math.min(15_000, Number(process.env.PRINTER_TEST_IPP_CONFIRM_POLL_MS || 1500) || 1500)
);
const PRINTER_TEST_TOKEN_TTL_MS = Math.max(
  60 * 60_000,
  Math.min(14 * 24 * 60 * 60_000, Number(process.env.PRINTER_TEST_TOKEN_TTL_MS || 7 * 24 * 60 * 60_000) || 7 * 24 * 60 * 60_000)
);

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const sha256Hex = (value: Buffer | string) => createHash("sha256").update(value).digest("hex");

type RegisteredPrinterWithStatus = Printer & {
  profile?: {
    statusConfig?: unknown;
    activeLanguage?: PrinterLanguageKind | null;
  } | null;
};

const payloadProfile = (printer: RegisteredPrinterWithStatus): PrinterPayloadProfile => ({
  ...printer,
  calibrationProfile: printer.calibrationProfile && typeof printer.calibrationProfile === "object" && !Array.isArray(printer.calibrationProfile)
    ? printer.calibrationProfile as Record<string, unknown> : null,
  capabilitySummary: printer.capabilitySummary && typeof printer.capabilitySummary === "object" && !Array.isArray(printer.capabilitySummary)
    ? printer.capabilitySummary as Record<string, unknown> : null,
  metadata: printer.metadata && typeof printer.metadata === "object" && !Array.isArray(printer.metadata)
    ? printer.metadata as Record<string, unknown> : null,
});

export type PrinterTestLabelResult = {
  outcome: "queued" | "confirmed";
  message: string;
  confirmationMode: PrintConfirmationMode | null;
  connectionType: PrinterConnectionType;
  deliveryMode: PrinterDeliveryMode;
  payloadType: PrintPayloadType | null;
  deviceJobRef: string | null;
  dispatchedAt: string;
  confirmedAt: string;
  diagnosticId?: string;
  dispatchExpiresAt?: string;
  verificationMode?: "OPERATOR_CHALLENGE";
};

type GatewayPrinterTestClaim = {
  executionGeneration?: string | null;
  sealedPayload?: string;
  verificationBinding?: string;
  verificationKeyId?: string;
  testJobId: string;
  connectionType: "NETWORK_DIRECT" | "NETWORK_IPP" | "LOCAL_AGENT";
  code: string;
  scanUrl: string;
  previewLabel: string;
  printer: Record<string, unknown>;
  calibrationProfile: Record<string, unknown> | null;
  jobNumber: string;
  payloadType?: PrintPayloadType | null;
  payloadContent?: string | null;
  payloadHash?: string | null;
  commandLanguage?: string | null;
};

type GatewayPrinterTestJob = {
  id: string;
  leaseRequestId: string;
  printerId: string;
  connectionType: "NETWORK_DIRECT" | "NETWORK_IPP" | "LOCAL_AGENT";
  createdAt: number;
  expiresAt: number;
  status: "PENDING" | "CLAIMED" | "ACKED" | "CONFIRMED" | "FAILED";
  claim: GatewayPrinterTestClaim;
  ackMetadata: Record<string, unknown> | null;
  timer: NodeJS.Timeout;
  resolve: (result: PrinterTestLabelResult) => void;
  reject: (error: Error) => void;
  promise: Promise<PrinterTestLabelResult>;
};

export type PrinterTestConnectorBoundary = {
  executionGeneration?: string;
  sessionId?: string;
  registrationId: string;
  agentId: string;
  deviceFingerprint: string;
  nonce: string;
  issuedAt: Date | string;
  requestId: string;
};

const gatewayPrinterTestJobsById = new Map<string, GatewayPrinterTestJob>();
const gatewayPrinterTestJobIdsByPrinterId = new Map<string, string>();

const resolveTestLanguageKind = (printer: RegisteredPrinterWithStatus): PrinterLanguageKind => {
  const normalized = String(printer.profile?.activeLanguage || printer.commandLanguage || "AUTO").trim().toUpperCase();
  if (normalized === "ZPL") return PrinterLanguageKind.ZPL;
  if (normalized === "EPL") return PrinterLanguageKind.EPL;
  if (normalized === "TSPL") return PrinterLanguageKind.TSPL;
  if (normalized === "DPL") return PrinterLanguageKind.DPL;
  if (normalized === "SBPL") return PrinterLanguageKind.SBPL;
  if (normalized === "HONEYWELL_DP") return PrinterLanguageKind.HONEYWELL_DP;
  if (normalized === "HONEYWELL_FINGERPRINT") return PrinterLanguageKind.HONEYWELL_FINGERPRINT;
  if (normalized === "IPL") return PrinterLanguageKind.IPL;
  if (normalized === "ZSIM") return PrinterLanguageKind.ZSIM;
  if (normalized === "PDF") return PrinterLanguageKind.PDF;
  return PrinterLanguageKind.AUTO;
};

const buildPrinterTestScanContext = (params: {
  printer: RegisteredPrinterWithStatus;
  actorUserId: string;
}) => {
  const now = Date.now();
  const nonce = randomNonce();
  const payload = {
    qr_id: `${PRINTER_TEST_QR_ID_PREFIX}${params.printer.id}:${nonce}`,
    batch_id: null,
    licensee_id: params.printer.licenseeId || `printer-test-${params.printer.id}`,
    manufacturer_id: params.actorUserId,
    iat: Math.floor(now / 1000),
    exp: Math.floor((now + PRINTER_TEST_TOKEN_TTL_MS) / 1000),
    nonce,
  };
  const scanToken = signQrPayload(payload);
  return {
    code: `PRINTER-TEST-${nonce.slice(0, 8).toUpperCase()}`,
    previewLabel: "MSCQR PRINTER TEST LABEL",
    scanToken,
    scanUrl: buildScanUrl(scanToken),
  };
};

const buildDirectTestPayload = (params: {
  printer: RegisteredPrinterWithStatus;
  actorUserId: string;
  context?: ReturnType<typeof buildPrinterTestScanContext>;
}) => {
  const context = params.context || buildPrinterTestScanContext(params);
  const payloadType = resolvePayloadType(payloadProfile(params.printer));
  const calibration = normalizeLabelCalibration((params.printer.calibrationProfile as Record<string, unknown> | null) || null);
  const document = buildCanonicalQrLabel({
    qrId: `${PRINTER_TEST_QR_ID_PREFIX}${params.printer.id}`,
    code: context.code,
    scanUrl: context.scanUrl,
    batchId: "printer-setup-test",
    batchName: "Printer Setup Test",
    printJobId: `printer-test-${params.printer.id}`,
    printItemId: null,
    reissueOfJobId: null,
    labelWidthMm: calibration.labelWidthMm,
    labelHeightMm: calibration.labelHeightMm,
    dpi: calibration.dpi,
  });
  const rendered = resolvePrinterLanguageRenderer(resolveTestLanguageKind(params.printer)).render(document, {
    dpi: calibration.dpi,
  });

  return {
    ...context,
    payloadType: rendered.payloadType || payloadType,
    payloadContent: rendered.payloadContent,
    payloadHash: sha256Hex(rendered.payloadContent),
  };
};

const waitForIppCompletion = async (params: {
  printer: RegisteredPrinterWithStatus;
  ippJobId: number;
  timeoutMs?: number;
}) => {
  const deadline = Date.now() + (params.timeoutMs || PRINTER_TEST_LABEL_TIMEOUT_MS);

  while (Date.now() < deadline) {
    const inspection = await inspectIppJob({
      profile: {
        host: params.printer.host,
        port: params.printer.port,
        resourcePath: params.printer.resourcePath,
        tlsEnabled: params.printer.tlsEnabled,
        printerUri: params.printer.printerUri,
      },
      jobId: params.ippJobId,
    });
    const reasons = inspection.jobStateReasons.map((value) => value.toLowerCase());

    if (inspection.jobState === 9) {
      if (
        reasons.some((reason) =>
          [
            "completed-with-errors",
            "job-completed-with-errors",
            "document-format-error",
            "processing-to-stop-point",
            "job-canceled-at-device",
            "job-canceled-by-operator",
            "job-canceled-by-user",
            "job-aborted-at-device",
          ].some((marker) => reason.includes(marker))
        )
      ) {
        throw new Error(
          `IPP printer reported a terminal completion error: ${inspection.jobStateReasons.join(", ") || "completed with errors"}`
        );
      }
      return inspection;
    }

    if (inspection.jobState === 7 || inspection.jobState === 8) {
      throw new Error(
        `IPP printer rejected the test label: ${
          inspection.jobStateMessage || inspection.jobStateReasons.join(", ") || `job-state ${inspection.jobState}`
        }`
      );
    }

    await sleep(PRINTER_TEST_IPP_CONFIRM_POLL_MS);
  }

  throw new Error("The printer accepted the test label but did not confirm completion before the setup timeout.");
};

const removeGatewayPrinterTestJob = (jobId: string) => {
  const job = gatewayPrinterTestJobsById.get(jobId);
  if (!job) return;
  clearTimeout(job.timer);
  gatewayPrinterTestJobsById.delete(jobId);
  if (gatewayPrinterTestJobIdsByPrinterId.get(job.printerId) === jobId) {
    gatewayPrinterTestJobIdsByPrinterId.delete(job.printerId);
  }
};

const getGatewayPrinterTestJob = (printerId: string) => {
  const jobId = gatewayPrinterTestJobIdsByPrinterId.get(printerId);
  if (!jobId) return null;
  const job = gatewayPrinterTestJobsById.get(jobId) || null;
  if (!job) {
    gatewayPrinterTestJobIdsByPrinterId.delete(printerId);
    return null;
  }
  if (Date.now() > job.expiresAt) {
    removeGatewayPrinterTestJob(job.id);
    job.reject(new Error("The site connector did not complete the printer test before the setup timeout."));
    return null;
  }
  return job;
};

const enqueueGatewayPrinterTestJob = (params: {
  printer: RegisteredPrinterWithStatus;
  actorUserId: string;
  boundary: { capability: string; requestId: string };
}) => {
  const existing = getGatewayPrinterTestJob(params.printer.id);
  if (existing) {
    throw new Error("Another live test label is already running for this printer. Please wait for it to finish.");
  }

  const context = buildPrinterTestScanContext(params);
  const jobId = randomUUID();
  const expiresAt = Date.now() + PRINTER_TEST_LABEL_TIMEOUT_MS;
  const jobNumber = `SETUP-TEST-${context.code}`;
  const directPayload =
    params.printer.connectionType === PrinterConnectionType.NETWORK_DIRECT
      ? buildDirectTestPayload({ ...params, context })
      : params.printer.connectionType === PrinterConnectionType.LOCAL_AGENT
        ? {
            payloadType: PrintPayloadType.ZPL,
            payloadContent: buildKnownGoodDiagnosticZplPayload(),
            payloadHash: sha256Hex(buildKnownGoodDiagnosticZplPayload()),
          }
      : null;

  let resolvePromise!: (result: PrinterTestLabelResult) => void;
  let rejectPromise!: (error: Error) => void;
  const promise = new Promise<PrinterTestLabelResult>((resolve, reject) => {
    resolvePromise = resolve;
    rejectPromise = reject;
  });

  const claim: GatewayPrinterTestClaim =
    params.printer.connectionType === PrinterConnectionType.LOCAL_AGENT
      ? {
          testJobId: jobId,
          connectionType: PrinterConnectionType.LOCAL_AGENT,
          code: context.code,
          scanUrl: context.scanUrl,
          previewLabel: "MSCQR TEST",
          printer: {
            id: params.printer.id,
            name: params.printer.name,
            nativePrinterId: params.printer.nativePrinterId,
            languages: (params.printer.capabilitySummary as any)?.languages || [],
            dpi: (params.printer.capabilitySummary as any)?.dpi || null,
          },
          calibrationProfile: (params.printer.calibrationProfile as Record<string, unknown> | null) || null,
          jobNumber,
          payloadType: directPayload?.payloadType || PrintPayloadType.ZPL,
          payloadContent: directPayload?.payloadContent || null,
          payloadHash: directPayload?.payloadHash || null,
          commandLanguage: PrinterLanguageKind.ZPL,
        }
      : params.printer.connectionType === PrinterConnectionType.NETWORK_DIRECT
      ? {
          testJobId: jobId,
          connectionType: PrinterConnectionType.NETWORK_DIRECT,
          code: context.code,
          scanUrl: context.scanUrl,
          previewLabel: context.previewLabel,
          printer: {
            id: params.printer.id,
            name: params.printer.name,
            ipAddress: params.printer.ipAddress,
            port: params.printer.port,
          },
          calibrationProfile: (params.printer.calibrationProfile as Record<string, unknown> | null) || null,
          jobNumber,
          payloadType: directPayload?.payloadType || null,
          payloadContent: directPayload?.payloadContent || null,
          payloadHash: directPayload?.payloadHash || null,
          commandLanguage: params.printer.commandLanguage,
        }
      : {
          testJobId: jobId,
          connectionType: PrinterConnectionType.NETWORK_IPP,
          code: context.code,
          scanUrl: context.scanUrl,
          previewLabel: context.previewLabel,
          printer: {
            id: params.printer.id,
            name: params.printer.name,
            host: params.printer.host,
            port: params.printer.port,
            resourcePath: params.printer.resourcePath,
            tlsEnabled: params.printer.tlsEnabled,
            printerUri: params.printer.printerUri,
          },
          calibrationProfile: (params.printer.calibrationProfile as Record<string, unknown> | null) || null,
          jobNumber,
        };

  const timer = setTimeout(() => {
    removeGatewayPrinterTestJob(jobId);
    rejectPromise(new Error("The site connector did not claim and confirm the test label before the setup timeout."));
  }, PRINTER_TEST_LABEL_TIMEOUT_MS);

  const job: GatewayPrinterTestJob = {
    id: jobId,
    leaseRequestId: params.boundary.requestId,
    printerId: params.printer.id,
    connectionType: params.printer.connectionType as "NETWORK_DIRECT" | "NETWORK_IPP" | "LOCAL_AGENT",
    createdAt: Date.now(),
    expiresAt,
    status: "PENDING",
    claim,
    ackMetadata: null,
    timer,
    resolve: resolvePromise,
    reject: rejectPromise,
    promise,
  };

  gatewayPrinterTestJobsById.set(jobId, job);
  gatewayPrinterTestJobIdsByPrinterId.set(params.printer.id, jobId);
  return job;
};

const enqueuePersistentLocalAgentPrinterTestJob = async (params: {
  printer: RegisteredPrinterWithStatus;
  actorUserId: string;
  operatorChallenge?: boolean;
  intentId?: string;
  boundary: { capability: string; requestId: string };
  onDispatchStateChange?: (state: "not_dispatched" | "queue_uncertain" | "dispatch_started" | "confirmed") => void;
}): Promise<PrinterTestLabelResult> => {
  const context = buildPrinterTestScanContext(params);
  const now = new Date();
  const testJobId = randomUUID();
  const legacyPayload = params.operatorChallenge ? null : buildKnownGoodDiagnosticZplPayload();
  const payload = legacyPayload === null
    ? createDiagnosticChallenge([testJobId, params.actorUserId, params.printer.orgId || "", params.printer.licenseeId || "",
      params.printer.id, params.printer.printerRegistrationId || ""])
    : { payloadContent: legacyPayload, payloadHash: sha256Hex(legacyPayload) };
  params.onDispatchStateChange?.("queue_uncertain");
  let stored;
  try {
    stored = await mutatePrintingTestLabelJob({
      ...params.boundary,
      operation: "QUEUE",
      printerId: params.printer.id,
      job: {
        testJobId,
        ...(params.operatorChallenge && params.intentId ? { intentId: params.intentId } : {}),
        status: "PENDING",
        createdAt: now.toISOString(),
        expiresAt: new Date(now.getTime() + PRINTER_TEST_LABEL_TIMEOUT_MS).toISOString(),
        actorUserId: params.actorUserId,
        printerProfileId: params.printer.id,
        printerRegistrationId: params.printer.printerRegistrationId || null,
        nativePrinterId: params.printer.nativePrinterId || null,
        code: context.code,
        scanUrl: context.scanUrl,
        previewLabel: "MSCQR TEST",
        printer: {
          id: params.printer.id,
          name: params.printer.name,
          nativePrinterId: params.printer.nativePrinterId,
          languages: (params.printer.capabilitySummary as any)?.languages || [],
          dpi: (params.printer.capabilitySummary as any)?.dpi || null,
        },
        calibrationProfile: (params.printer.calibrationProfile as Record<string, unknown> | null) || null,
        jobNumber: `SETUP-TEST-${context.code}`,
        payloadType: PrintPayloadType.ZPL,
        ...payload,
        commandLanguage: PrinterLanguageKind.ZPL,
      },
    });
  } catch (error) {
    // A PostgreSQL statement rejection rolls back QUEUE; a lost response may not.
    if ((error as { code?: string })?.code === "P2010") params.onDispatchStateChange?.("not_dispatched");
    throw error;
  }
  params.onDispatchStateChange?.("dispatch_started");
  return {
    outcome: "queued",
    message: stored?.idempotent
      ? "A test label is already queued. Wait for the printed verification code."
      : "Test label queued. Keep the connector running while the printer test is in progress.",
    confirmationMode: stored?.verificationMode === "OPERATOR_CHALLENGE" ? null : "LOCAL_QUEUE",
    ...(stored?.verificationMode === "OPERATOR_CHALLENGE" ? {
      diagnosticId: stored.testJobId, dispatchExpiresAt: stored.expiresAt, verificationMode: "OPERATOR_CHALLENGE" as const,
    } : {}),
    connectionType: PrinterConnectionType.LOCAL_AGENT,
    deliveryMode: PrinterDeliveryMode.DIRECT,
    payloadType: (stored?.payloadType || PrintPayloadType.ZPL) as PrintPayloadType,
    deviceJobRef: null,
    dispatchedAt: String(stored?.createdAt || now.toISOString()),
    confirmedAt: "",
  };
};

export const claimGatewayPrinterTestJob = (params: {
  printerId: string;
  connectionType: "NETWORK_DIRECT" | "NETWORK_IPP";
}) => {
  const job = getGatewayPrinterTestJob(params.printerId);
  if (!job || job.connectionType !== params.connectionType || job.status !== "PENDING") {
    return null;
  }
  job.status = "CLAIMED";
  return job.claim;
};

export const pendingGatewayPrinterTestLease = (printerId: string) => {
  const job = getGatewayPrinterTestJob(printerId);
  return job?.status === "PENDING" ? job.leaseRequestId : null;
};

export const claimLocalAgentPrinterTestJob = async (params: {
  printerIds: string[];
  connectorBoundary?: PrinterTestConnectorBoundary & { diagnosticRecoveryVersion?: string; diagnosticRecoveryGeneration?: string };
}) => {
  if (params.connectorBoundary) {
    for (const printerId of params.printerIds) {
      const result = await mutatePrintingTestLabelJob({
        requestId: params.connectorBoundary.requestId,
        operation: "CLAIM",
        printerId,
        connector: params.connectorBoundary,
      });
      if (result?.available) return result as GatewayPrinterTestClaim | {
        recovery: true; testJobId: string; recoveryRequestId: string; payloadHash: string; recoveryGeneration: string;
      };
    }
    return null;
  }
  for (const printerId of params.printerIds) {
    const job = getGatewayPrinterTestJob(printerId);
    if (!job || job.connectionType !== PrinterConnectionType.LOCAL_AGENT || job.status !== "PENDING") continue;
    job.status = "CLAIMED";
    return job.claim;
  }
  return null;
};

export const acknowledgeGatewayPrinterTestJob = (params: {
  printerId: string;
  testJobId: string;
  metadata?: Record<string, unknown> | null;
}) => {
  const job = getGatewayPrinterTestJob(params.printerId);
  if (!job || job.id !== params.testJobId) return false;
  job.status = "ACKED";
  job.ackMetadata = params.metadata || null;
  return true;
};

export const acknowledgeLocalAgentPrinterTestJob = async (params: {
  printerId: string;
  testJobId: string;
  metadata?: Record<string, unknown> | null;
  connectorBoundary?: PrinterTestConnectorBoundary;
}) => {
  if (params.connectorBoundary) {
    const result = await mutatePrintingTestLabelJob({
      requestId: params.connectorBoundary.requestId,
      operation: "ACK",
      printerId: params.printerId,
      connector: params.connectorBoundary,
      job: { testJobId: params.testJobId, metadata: params.metadata || {} },
    });
    return result?.matched === true;
  }
  return acknowledgeGatewayPrinterTestJob(params);
};

export const confirmGatewayPrinterTestJob = (params: {
  printerId: string;
  testJobId: string;
  payloadType?: PrintPayloadType | null;
  deviceJobRef?: string | null;
  confirmationMode?: PrintConfirmationMode | null;
  metadata?: Record<string, unknown> | null;
}) => {
  const job = getGatewayPrinterTestJob(params.printerId);
  if (!job || job.id !== params.testJobId) return false;

  if (job.connectionType !== PrinterConnectionType.LOCAL_AGENT && (
    job.status !== "ACKED" || !params.deviceJobRef || job.ackMetadata?.deviceJobRef !== params.deviceJobRef
  )) return false;

  job.status = "CONFIRMED";
  const now = new Date().toISOString();
  job.resolve({
    outcome: "confirmed",
    message:
      job.connectionType === PrinterConnectionType.NETWORK_IPP
        ? "The site connector printed the live IPP test label and the printer confirmed completion."
        : job.connectionType === PrinterConnectionType.LOCAL_AGENT
          ? "The workstation connector submitted the diagnostic RAW ZPL test label to the printer queue."
        : "The site connector printed the live label test and the printer confirmed completion.",
    confirmationMode: params.confirmationMode || null,
    connectionType: job.connectionType as PrinterConnectionType,
    deliveryMode:
      job.connectionType === PrinterConnectionType.LOCAL_AGENT ? PrinterDeliveryMode.DIRECT : PrinterDeliveryMode.SITE_GATEWAY,
    payloadType: params.payloadType || null,
    deviceJobRef: params.deviceJobRef || null,
    dispatchedAt: now,
    confirmedAt: now,
  });
  removeGatewayPrinterTestJob(job.id);
  return true;
};

export const confirmLocalAgentPrinterTestJob = async (params: {
  printerId: string;
  testJobId: string;
  payloadType?: PrintPayloadType | null;
  deviceJobRef?: string | null;
  confirmationMode?: PrintConfirmationMode | null;
  metadata?: Record<string, unknown> | null;
  connectorBoundary?: PrinterTestConnectorBoundary;
}) => {
  if (params.connectorBoundary) {
    const result = await mutatePrintingTestLabelJob({
      requestId: params.connectorBoundary.requestId,
      operation: "CONFIRM",
      printerId: params.printerId,
      connector: params.connectorBoundary,
      job: {
        testJobId: params.testJobId,
        payloadType: params.payloadType || null,
        deviceJobRef: params.deviceJobRef || null,
        confirmationMode: params.confirmationMode || "LOCAL_QUEUE",
        metadata: params.metadata || {},
      },
    });
    return result?.matched === true;
  }
  return confirmGatewayPrinterTestJob({
    ...params,
    confirmationMode: params.confirmationMode || "LOCAL_QUEUE",
  });
};

export const failGatewayPrinterTestJob = (params: {
  printerId: string;
  testJobId: string;
  reason: string;
  confirmedUnsubmitted?: boolean;
}) => {
  const job = getGatewayPrinterTestJob(params.printerId);
  if (!job || job.id !== params.testJobId) return false;
  const confirmedUnsubmitted = params.confirmedUnsubmitted === true && job.status === "CLAIMED"
    && job.connectionType !== PrinterConnectionType.LOCAL_AGENT;
  job.status = "FAILED";
  job.reject(Object.assign(new Error(params.reason || "The site connector reported a printer test failure."), {
    confirmedUnsubmitted,
  }));
  removeGatewayPrinterTestJob(job.id);
  return true;
};

export const failLocalAgentPrinterTestJob = async (params: {
  printerId: string;
  testJobId: string;
  reason: string;
  connectorBoundary?: PrinterTestConnectorBoundary;
}) => {
  if (params.connectorBoundary) {
    const result = await mutatePrintingTestLabelJob({
      requestId: params.connectorBoundary.requestId,
      operation: "FAIL",
      printerId: params.printerId,
      connector: params.connectorBoundary,
      job: { testJobId: params.testJobId, reason: params.reason },
    });
    return result?.matched === true;
  }
  return failGatewayPrinterTestJob(params);
};

const dispatchGatewayPrinterTestLabel = async (params: {
  printer: RegisteredPrinterWithStatus;
  actorUserId: string;
  boundary: { capability: string; requestId: string };
}, onQueued: () => void) => {
  const job = enqueueGatewayPrinterTestJob(params);
  onQueued();
  return job.promise;
};

const dispatchDirectIppTestLabel = async (params: {
  printer: RegisteredPrinterWithStatus;
  actorUserId: string;
}, onTransportStart: () => void): Promise<PrinterTestLabelResult> => {
  const confirmationMode = resolvePrinterConfirmationMode(params.printer);
  if (confirmationMode !== "IPP_JOB_STATE") {
    throw new Error("This IPP printer route does not expose strict terminal completion confirmation.");
  }

  const context = buildPrinterTestScanContext(params);
  const pdf = await renderPdfLabelBuffer({
    code: context.code,
    scanUrl: context.scanUrl,
    previewLabel: context.previewLabel,
    calibrationProfile: (params.printer.calibrationProfile as Record<string, unknown> | null) || null,
  });
  const dispatchedAt = new Date();
  onTransportStart();
  const result = await submitPdfToIppPrinter({
    profile: {
      host: params.printer.host,
      port: params.printer.port,
      resourcePath: params.printer.resourcePath,
      tlsEnabled: params.printer.tlsEnabled,
      printerUri: params.printer.printerUri,
    },
    pdf,
    jobName: `MSCQR-SETUP-${context.code}`,
    requestingUserName: params.actorUserId,
  });
  if (!result.jobId) {
    throw new Error("The printer accepted the test label but did not return an IPP job id for completion confirmation.");
  }

  await waitForIppCompletion({
    printer: params.printer,
    ippJobId: result.jobId,
    timeoutMs: PRINTER_TEST_LABEL_TIMEOUT_MS,
  });

  return {
    outcome: "confirmed",
    message: "The live IPP test label printed successfully and the printer confirmed completion.",
    confirmationMode,
    connectionType: PrinterConnectionType.NETWORK_IPP,
    deliveryMode: PrinterDeliveryMode.DIRECT,
    payloadType: PrintPayloadType.PDF,
    deviceJobRef: String(result.jobId),
    dispatchedAt: dispatchedAt.toISOString(),
    confirmedAt: new Date().toISOString(),
  };
};

const dispatchDirectRawTestLabel = async (params: {
  printer: RegisteredPrinterWithStatus;
  actorUserId: string;
}, onTransportStart: () => void): Promise<PrinterTestLabelResult> => {
  const confirmationMode = resolvePrinterConfirmationMode(params.printer);
  if (confirmationMode !== "ZEBRA_ODOMETER") {
    throw new Error("This raw printer route is not yet certified for strict terminal completion confirmation.");
  }
  if (!params.printer.ipAddress || !params.printer.port) {
    throw new Error("The saved factory printer is missing its IP address or port.");
  }
  if (!supportsNetworkDirectPayload(payloadProfile(params.printer))) {
    throw new Error("This printer route does not have a certified label-language payload for live testing.");
  }

  const payload = buildDirectTestPayload(params);
  const dispatchedAt = new Date();
  const startingLabelCount = await getZebraTotalLabelCount({
    ipAddress: params.printer.ipAddress,
    port: params.printer.port,
  });
  onTransportStart();
  const socketResult = await sendRawPayloadToNetworkPrinter({
    ipAddress: params.printer.ipAddress,
    port: params.printer.port,
    payload: payload.payloadContent,
  });
  const deviceJobRef = `zebra-odometer:${startingLabelCount}`;

  await waitForZebraLabelConfirmation({
    ipAddress: params.printer.ipAddress,
    port: params.printer.port,
    startingLabelCount,
    expectedIncrement: 1,
    timeoutMs: PRINTER_TEST_LABEL_TIMEOUT_MS,
  });

  return {
    outcome: "confirmed",
    message: "The live raw-label test printed successfully and the printer confirmed completion.",
    confirmationMode,
    connectionType: PrinterConnectionType.NETWORK_DIRECT,
    deliveryMode: PrinterDeliveryMode.DIRECT,
    payloadType: payload.payloadType,
    deviceJobRef: deviceJobRef || String(socketResult.bytesWritten || ""),
    dispatchedAt: dispatchedAt.toISOString(),
    confirmedAt: new Date().toISOString(),
  };
};

export const printTestLabelForRegisteredPrinter = async (params: {
  printer: RegisteredPrinterWithStatus;
  actorUserId: string;
  operatorChallenge?: boolean;
  intentId?: string;
  boundary: { capability: string; requestId: string };
  onDispatchStateChange?: (state: "not_dispatched" | "queue_uncertain" | "dispatch_started" | "confirmed") => void;
}) => {
  if (params.printer.connectionType === PrinterConnectionType.LOCAL_AGENT) {
    const capabilities = params.printer.capabilitySummary && typeof params.printer.capabilitySummary === "object" && !Array.isArray(params.printer.capabilitySummary)
      ? params.printer.capabilitySummary as Record<string, unknown> : {};
    const calibration = params.printer.calibrationProfile && typeof params.printer.calibrationProfile === "object" && !Array.isArray(params.printer.calibrationProfile)
      ? params.printer.calibrationProfile as Record<string, unknown> : {};
    const profile = classifyIndustrialZplPrinterProfile({
      printerName: params.printer.name,
      model: params.printer.model,
      languages: Array.isArray(capabilities.languages) ? capabilities.languages as string[] : [],
      dpi: Number(capabilities.dpi ?? calibration.dpi ?? 0) || null,
    });
    if (!profile.compatible) throw new Error(`PRINTER_ZPL_PROFILE_UNVERIFIED:${profile.reason}`);
    return enqueuePersistentLocalAgentPrinterTestJob(params);
  }
  if (params.printer.connectionType !== PrinterConnectionType.NETWORK_IPP &&
      params.printer.connectionType !== PrinterConnectionType.NETWORK_DIRECT) {
    throw new Error("Unsupported printer route for live test labels.");
  }
  await administerPrintingPrinter({ ...params.boundary, operation: "DIAGNOSTIC_LEASE", printerId: params.printer.id, payload: {} });
  let result: PrinterTestLabelResult;
  let transportStarted = false;
  let gatewayQueued = false;
  try {
    if (params.printer.deliveryMode === PrinterDeliveryMode.SITE_GATEWAY) {
      result = await dispatchGatewayPrinterTestLabel(params, () => { gatewayQueued = true; params.onDispatchStateChange?.("dispatch_started"); });
    } else if (params.printer.connectionType === PrinterConnectionType.NETWORK_IPP) {
      result = await dispatchDirectIppTestLabel(params, () => { transportStarted = true; params.onDispatchStateChange?.("dispatch_started"); });
    } else {
      result = await dispatchDirectRawTestLabel(params, () => { transportStarted = true; params.onDispatchStateChange?.("dispatch_started"); });
    }
  } catch (error) {
    const confirmedUnsubmitted = gatewayQueued && (error as { confirmedUnsubmitted?: boolean } | null)?.confirmedUnsubmitted === true;
    if ((!gatewayQueued && !transportStarted) || confirmedUnsubmitted) {
      try {
        await administerPrintingPrinter({ ...params.boundary, operation: "DIAGNOSTIC_ABORT", printerId: params.printer.id,
          payload: { outcome: "pre_dispatch_rejected", reason: (String(error instanceof Error ? error.message : error || "Diagnostic preparation failed").trim() || "Diagnostic preparation failed").slice(0, 500) } });
      } catch (closureError) {
        throw new AggregateError([error, closureError], "Pre-dispatch diagnostic failed and lease closure is unverified; reconciliation remains required.");
      }
      if (confirmedUnsubmitted) params.onDispatchStateChange?.("not_dispatched");
    }
    throw error;
  }
  // A timeout or lost response retains the accepted lease. Only the actual
  // transport completion path may record completion; no expiry implies retry.
  if (result.outcome === "confirmed") {
    params.onDispatchStateChange?.("confirmed");
    await administerPrintingPrinter({ ...params.boundary, operation: "DIAGNOSTIC_COMPLETE", printerId: params.printer.id,
      payload: { outcome: result.outcome, deviceJobRef: result.deviceJobRef } });
  }
  return result;
};
