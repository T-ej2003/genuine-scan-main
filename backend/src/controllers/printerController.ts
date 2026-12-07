import { randomBytes } from "crypto";
import { PrinterCommandLanguage, PrinterConnectionType, PrinterDeliveryMode, UserRole, type Printer } from "@prisma/client";
import { Response } from "express";

import prisma from "../config/database";
import { AuthRequest } from "../middleware/auth";
import { getEffectiveLicenseeId } from "../middleware/tenantIsolation";
import {
  hashGatewaySecret,
} from "../services/printerRegistryService";
import { resolvePrinterConfirmationMode } from "../services/printConfirmationService";
import { buildPrinterTestLabelFingerprint } from "../services/printerTestLabelGateService";
import { printTestLabelForRegisteredPrinter } from "../services/printerTestLabelService";
import { sanitizePrinterActionError } from "../utils/printerUserFacingErrors";
import { createSensitiveActionApproval, SENSITIVE_ACTION_KEYS } from "../services/sensitiveActionApprovalService";
import {
  extractIdempotencyKey,
} from "../services/idempotencyService";
import { projectDiagnosticRecovery, requestDiagnosticUnknown } from "./printerAgentTestJobController";
import { mapPrinterIdempotencyError } from "./printerIdempotencyResponse";
import { networkPrinterSchema, networkPrinterUpdateSchema, printerIdParamSchema } from "./printerRequestSchemas";
import {
  administerPrintingPrinter,
  abortPrintingIdempotency,
  beginPrintingIdempotency,
  completePrintingIdempotency,
  readPrintingProjection,
} from "../rls-waves/session-c/c02/printingLifecycleRepository";
import { testNetworkPrinterConnectivity } from "../services/networkPrinterSocketService";
import { isVirtualPrinterIdentity } from "../printing/zplCompatibilityContract";
import { inspectIppPrinter } from "../printing/ippClient";
import { supportsNetworkDirectPayload } from "../services/printPayloadService";

const isOpsRole = (role?: UserRole | null) =>
  Boolean(
    role &&
      ([
        UserRole.SUPER_ADMIN,
        UserRole.PLATFORM_SUPER_ADMIN,
        UserRole.LICENSEE_ADMIN,
        UserRole.MANUFACTURER_ADMIN,
      ] as UserRole[]).includes(role)
  );

export const canConfigurePrinterNetworkEndpoint = (role?: UserRole | null) =>
  Boolean(
    role &&
      ([
        UserRole.SUPER_ADMIN,
        UserRole.PLATFORM_SUPER_ADMIN,
        UserRole.LICENSEE_ADMIN,
      ] as UserRole[]).includes(role)
  );

const canManagePrinterProfiles = canConfigurePrinterNetworkEndpoint;

const printingRequestId = (req: AuthRequest) =>
  String((req as AuthRequest & { requestId?: string }).requestId || "").trim();

const printingCapability = (req: AuthRequest) =>
  String(req.databaseSessionCapability || "").trim();

const recordPrinterEvidence = (
  req: AuthRequest,
  printerId: string,
  operation: "AUDIT_TEST" | "AUDIT_TEST_LABEL_ATTENTION" | "AUDIT_TEST_LABEL_CONFIRMED" | "AUDIT_TEST_LABEL_QUEUED" | "AUDIT_DISCOVERY",
  evidence: Record<string, unknown>
) => administerPrintingPrinter({
  capability: printingCapability(req),
  requestId: printingRequestId(req),
  operation,
  printerId,
  payload: { evidence },
});

const resolveScope = (req: AuthRequest) => ({
  userId: req.user!.userId,
  orgId: req.user?.orgId || null,
  licenseeId: getEffectiveLicenseeId(req),
});

const validatePrinterTransport = async (req: AuthRequest, printer: any, operatorRetest = false) => {
  let ok = false;
  let detail = "Printer is not ready.";
  let latencyMs: number | null = null;
  let diagnosticRecoveryRequired = false;
  if (printer.connectionType === PrinterConnectionType.LOCAL_AGENT) {
    const status = await readPrintingProjection({
      capability: printingCapability(req),
      requestId: printingRequestId(req),
      operation: "PRINTER_STATUS",
      subjectId: req.user!.userId,
    });
    const ready = status?.trusted && status?.connected && (status?.eligibleForPrinting ||
      (operatorRetest && status?.eligibleForDiagnostic === true));
    const selected = status?.registrationId && status.registrationId === printer.printerRegistrationId &&
      status?.printerId && [printer.id, printer.nativePrinterId].includes(status.printerId);
    diagnosticRecoveryRequired = Boolean(selected && status.diagnosticRecoveryRequired);
    ok = Boolean(ready && selected);
    detail = diagnosticRecoveryRequired ? "A previous diagnostic still needs reconciliation." : ready ? (ok ? "Trusted connector and selected printer are ready." : "The connector is connected to a different registered printer.") : String(status?.error || "Trusted connector is not ready.");
  } else if (printer.deliveryMode === PrinterDeliveryMode.SITE_GATEWAY) {
    const lastSeen = printer.gatewayLastSeenAt ? new Date(printer.gatewayLastSeenAt).getTime() : NaN;
    ok = printer.gatewayStatus === "ONLINE" && Number.isFinite(lastSeen) && Date.now() - lastSeen < 120_000;
    detail = ok ? "Site gateway is online." : String(printer.gatewayLastError || "Site gateway is offline.");
  } else if (printer.connectionType === PrinterConnectionType.NETWORK_DIRECT) {
    const result = await testNetworkPrinterConnectivity({
      ipAddress: String(printer.ipAddress || ""),
      port: Number(printer.port || 9100),
    });
    latencyMs = result.latencyMs;
    ok = supportsNetworkDirectPayload(printer);
    detail = ok
      ? `TCP connectivity validated in ${result.latencyMs}ms.`
      : "Printer language/profile is not certified for direct dispatch.";
  } else {
    const result = await inspectIppPrinter({
      host: printer.host,
      port: printer.port,
      resourcePath: printer.resourcePath,
      tlsEnabled: printer.tlsEnabled,
      printerUri: printer.printerUri,
    });
    ok = result.pdfSupported;
    detail = ok
      ? `IPP attributes validated at ${result.printerUri}.`
      : "IPP endpoint does not advertise application/pdf.";
  }
  if (req.user!.role !== "MANUFACTURER_ADMIN") {
    await administerPrintingPrinter({
      capability: printingCapability(req),
      requestId: printingRequestId(req),
      operation: "UPDATE",
      printerId: printer.id,
      payload: { lastValidationStatus: ok ? "READY" : "BLOCKED", lastValidationMessage: detail },
    });
  }
  return {
    ok,
    diagnosticRecoveryRequired,
    ...(latencyMs === null ? {} : { latencyMs }),
    registryStatus: { state: ok ? "READY" : "BLOCKED", summary: detail, detail },
  };
};
export const listPrinters = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user || !isOpsRole(req.user.role)) {
      return res.status(403).json({ success: false, error: "Access denied" });
    }

    const includeInactive = String(req.query.includeInactive || "").trim().toLowerCase() === "true";
    const rows = await readPrintingProjection({
      capability: printingCapability(req),
      requestId: printingRequestId(req),
      operation: "PRINTER_LIST",
      subjectId: req.user.userId,
      options: { includeInactive },
    });

    return res.json({ success: true, data: rows.map((printer: Printer) => ({
      ...printer,
      diagnosticRecovery: projectDiagnosticRecovery(printer),
      virtualQueue: printer.connectionType === PrinterConnectionType.LOCAL_AGENT &&
        isVirtualPrinterIdentity(printer.nativePrinterId, printer.name, printer.model),
    })) });
  } catch (error: any) {
    console.error("listPrinters error:", error);
    return res.status(500).json({ success: false, error: "Printer information is temporarily unavailable." });
  }
};

export const createNetworkPrinter = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user || !canManagePrinterProfiles(req.user.role)) {
      return res.status(403).json({ success: false, error: "Access denied" });
    }

    const parsed = networkPrinterSchema.safeParse(req.body || {});
    if (!parsed.success) {
      return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "Invalid printer payload" });
    }

    const licenseeId = getEffectiveLicenseeId(req);
    if (!licenseeId) {
      return res.status(400).json({ success: false, error: "licenseeId is required to register a network printer" });
    }
    const gatewayProvisioningSecret =
      parsed.data.deliveryMode === PrinterDeliveryMode.SITE_GATEWAY
        ? randomBytes(24).toString("base64url")
        : null;
    const printer = await administerPrintingPrinter({
      capability: printingCapability(req),
      requestId: printingRequestId(req),
      operation: "CREATE",
      payload: {
        ...parsed.data,
        licenseeId,
        gatewayId: gatewayProvisioningSecret ? `gw-${randomBytes(9).toString("hex")}` : null,
        gatewaySecretHash: gatewayProvisioningSecret ? hashGatewaySecret(gatewayProvisioningSecret) : null,
      },
    });

    return res.status(201).json({
      success: true,
      data: {
        ...printer,
        gatewayProvisioningSecret,
      },
    });
  } catch (error: any) {
    console.error("createNetworkPrinter error:", error);
    return res.status(400).json({
      success: false,
      error: sanitizePrinterActionError(error?.message, "This printer setup could not be saved."),
    });
  }
};

export const updateNetworkPrinter = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user || !canManagePrinterProfiles(req.user.role)) {
      return res.status(403).json({ success: false, error: "Access denied" });
    }

    const paramsParsed = printerIdParamSchema.safeParse(req.params || {});
    if (!paramsParsed.success) {
      return res.status(400).json({ success: false, error: paramsParsed.error.issues[0]?.message || "Invalid printer id" });
    }
    const printerId = paramsParsed.data.id;

    const parsed = networkPrinterUpdateSchema.safeParse(req.body || {});
    if (!parsed.success) {
      return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "Invalid printer payload" });
    }

    const current = await readPrintingProjection({
      capability: printingCapability(req),
      requestId: printingRequestId(req),
      operation: "PRINTER",
      subjectId: printerId,
    });
    if (!current) return res.status(404).json({ success: false, error: "Printer not found" });
    if (current.connectionType === PrinterConnectionType.LOCAL_AGENT) {
      return res.status(400).json({ success: false, error: "Local-agent printers are managed automatically from the workstation agent." });
    }

    const connectionType = parsed.data.connectionType || current.connectionType;
    const upsertPayload = { ...parsed.data, connectionType };

    if ("rotateGatewaySecret" in parsed.data && parsed.data.rotateGatewaySecret) {
      const approval = await createSensitiveActionApproval({
        actionKey: SENSITIVE_ACTION_KEYS.PRINTER_GATEWAY_SECRET_ROTATION,
        actor: {
          userId: req.user.userId,
          role: req.user.role,
          orgId: req.user.orgId || null,
          licenseeId: req.user.licenseeId || null,
        },
        orgId: req.user.orgId || null,
        licenseeId: getEffectiveLicenseeId(req) || current.licenseeId || null,
        entityType: "Printer",
        entityId: printerId,
        summary: {
          name: upsertPayload.name,
          connectionType: upsertPayload.connectionType,
          deliveryMode: upsertPayload.deliveryMode,
          rotateGatewaySecret: true,
        },
        payload: upsertPayload,
        ipAddress: req.ip,
        userAgent: req.get("user-agent") || null,
        securityContext: {
          databaseSessionCapability: printingCapability(req),
          requestId: printingRequestId(req),
        },
      });

      return res.status(202).json({
        success: true,
        data: {
          approvalRequired: true,
          approvalId: approval.id,
          status: approval.status,
          expiresAt: approval.expiresAt,
        },
      });
    }

    const printer = await administerPrintingPrinter({
      capability: printingCapability(req),
      requestId: printingRequestId(req),
      operation: "UPDATE",
      printerId,
      payload: upsertPayload,
    });

    return res.json({
      success: true,
      data: {
        ...printer,
        gatewayProvisioningSecret: null,
      },
    });
  } catch (error: any) {
    console.error("updateNetworkPrinter error:", error);
    return res.status(400).json({
      success: false,
      error: sanitizePrinterActionError(error?.message, "This printer setup could not be updated."),
    });
  }
};

export const testPrinter = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user || !canManagePrinterProfiles(req.user.role)) {
      return res.status(403).json({ success: false, error: "Access denied" });
    }

    const paramsParsed = printerIdParamSchema.safeParse(req.params || {});
    if (!paramsParsed.success) {
      return res.status(400).json({ success: false, error: paramsParsed.error.issues[0]?.message || "Invalid printer id" });
    }
    const printerId = paramsParsed.data.id;

    const printer = await readPrintingProjection({
      capability: printingCapability(req),
      requestId: printingRequestId(req),
      operation: "PRINTER",
      subjectId: printerId,
    });
    if (!printer) return res.status(404).json({ success: false, error: "Printer not found" });

    const result = await validatePrinterTransport(req, printer);

    await recordPrinterEvidence(req, printer.id, "AUDIT_TEST", {
        connectionType: printer.connectionType,
        result,
    });

    return res.json({ success: true, data: result });
  } catch (error: any) {
    console.error("testPrinter error:", error);
    return res.status(400).json({
      success: false,
      error: sanitizePrinterActionError(error?.message, "This printer could not be checked right now."),
    });
  }
};

export const testPrinterLabel = async (req: AuthRequest, res: Response) => {
  let idempotency;
  const dispatchState = { current: "not_dispatched" as "not_dispatched" | "queue_uncertain" | "dispatch_started" | "confirmed" };
  let outcomeRecorded = false;
  try {
    if (!req.user || !isOpsRole(req.user.role)) {
      return res.status(403).json({ success: false, error: "Access denied" });
    }

    const paramsParsed = printerIdParamSchema.safeParse(req.params || {});
    if (!paramsParsed.success) {
      return res.status(400).json({ success: false, error: paramsParsed.error.issues[0]?.message || "Invalid printer id" });
    }
    const printerId = paramsParsed.data.id;

    if (req.body?.recoveryDiagnosticId !== undefined) return requestDiagnosticUnknown(req, res, printerId);
    const operatorChallenge = req.body?.verificationMode === "OPERATOR_CHALLENGE";
    const scope = resolveScope(req);
    try {
      const key = String(extractIdempotencyKey(req.headers as any, req.body as any) || "").trim();
      if (!key) throw new Error("IDEMPOTENCY_KEY_REQUIRED");
      const context = {
        capability: printingCapability(req),
        requestId: printingRequestId(req),
        action: "PRINTER_TEST_LABEL" as const,
        actorScope: `tenant:${scope.licenseeId || scope.orgId || "none"}:user:${scope.userId}:printer:${printerId}`,
        key,
        payload: operatorChallenge ? { printerId, verificationMode: "OPERATOR_CHALLENGE" } : { printerId },
      };
      idempotency = { ...(await beginPrintingIdempotency(context)), context };
    } catch (error) {
      const mapped = mapPrinterIdempotencyError(error);
      if (mapped) return res.status(mapped.status).json(mapped.payload);
      throw error;
    }

    if (idempotency.replayed) {
      return res.status(idempotency.statusCode || 200).json(idempotency.responsePayload || { success: true });
    }

    const printer = await readPrintingProjection({
      capability: printingCapability(req),
      requestId: printingRequestId(req),
      operation: "PRINTER",
      subjectId: printerId,
    });
    if (!printer) {
      await abortPrintingIdempotency(idempotency.context).catch(() => {
        console.error("testPrinterLabel idempotency abort failed");
      });
      return res.status(404).json({ success: false, error: "Printer not found" });
    }

    const confirmationMode = resolvePrinterConfirmationMode(printer as any);
    const diagnosticContext = idempotency.context;
    const reconciliationRequired = async () => {
      await abortPrintingIdempotency(diagnosticContext).catch(() => {
        console.error("testPrinterLabel idempotency abort failed", { requestId: printingRequestId(req) });
      });
      return res.status(409).json({
        success: false,
        code: "DIAGNOSTIC_RECONCILIATION_REQUIRED",
        error: "A previous diagnostic still needs reconciliation. Verify its outcome before sending another label.",
      });
    };
    const validation = await validatePrinterTransport(req, printer, operatorChallenge);
    if (validation.diagnosticRecoveryRequired) return reconciliationRequired();

    if (!validation.ok) {
      const data = {
        outcome: "needs_attention" as const,
        message: sanitizePrinterActionError(
          validation.registryStatus?.detail || validation.registryStatus?.summary,
          "This printer route still needs attention before a live test label can run."
        ),
        confirmationMode,
        connectionType: printer.connectionType,
        deliveryMode: printer.deliveryMode || PrinterDeliveryMode.DIRECT,
        payloadType: null,
        deviceJobRef: null,
        dispatchedAt: null,
        confirmedAt: null,
      };

      await recordPrinterEvidence(req, printer.id, "AUDIT_TEST_LABEL_ATTENTION", {
          connectionType: printer.connectionType,
          deliveryMode: printer.deliveryMode,
          confirmationMode,
          validation,
          result: data,
      });

      const responsePayload = { success: true, data };
      await abortPrintingIdempotency(idempotency.context);
      return res.json(responsePayload);
    }

    try {
      const result = await printTestLabelForRegisteredPrinter({
        printer: printer as any,
        actorUserId: scope.userId, operatorChallenge,
        intentId: /^printer-test-label:([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/i.exec(diagnosticContext.key)?.[1],
        onDispatchStateChange: (state) => { dispatchState.current = state; },
        boundary: {
          capability: printingCapability(req),
          requestId: printingRequestId(req),
        },
      });
      if (result.outcome === "confirmed" && req.user.role !== "MANUFACTURER_ADMIN") {
        const metadata = printer.metadata && typeof printer.metadata === "object" && !Array.isArray(printer.metadata)
          ? printer.metadata
          : {};
        await administerPrintingPrinter({
          capability: printingCapability(req),
          requestId: printingRequestId(req),
          operation: "UPDATE",
          printerId: printer.id,
          payload: {
            metadata: {
              ...metadata,
              lastTestLabelConfirmedAt: result.confirmedAt,
              lastTestLabelConnectionType: result.connectionType,
              lastTestLabelDeviceJobRef: result.deviceJobRef || null,
              lastTestLabelFingerprint: buildPrinterTestLabelFingerprint(printer),
            },
          },
        });
      }

      if (!(printer.connectionType === PrinterConnectionType.LOCAL_AGENT && result.outcome === "queued")) {
        await recordPrinterEvidence(
          req,
          printer.id,
          result.outcome === "confirmed" ? "AUDIT_TEST_LABEL_CONFIRMED" : "AUDIT_TEST_LABEL_QUEUED",
          {
          connectionType: printer.connectionType,
          deliveryMode: printer.deliveryMode,
          validation,
          result,
          }
        );
      }

      const responsePayload = { success: true, data: result };
      await completePrintingIdempotency({ ...idempotency.context, statusCode: 200, responsePayload });
      outcomeRecorded = true;
      return res.json(responsePayload);
    } catch (error: any) {
      if (outcomeRecorded) throw error;
      const diagnosticRequiresReconciliation = error?.meta?.code === "55000"
        && /\bDIAGNOSTIC_RECONCILIATION_REQUIRED\b/.test(String(error.meta.message || ""));
      if (diagnosticRequiresReconciliation) return reconciliationRequired();
      const data = {
        outcome: "needs_attention" as const,
        message: dispatchState.current === "confirmed"
          ? "The printer confirmed the label, but recording the result needs attention. Do not retry automatically."
          : sanitizePrinterActionError(error?.message, "The live printer test could not complete right now."),
        confirmationMode,
        connectionType: printer.connectionType,
        deliveryMode: printer.deliveryMode || PrinterDeliveryMode.DIRECT,
        payloadType: null,
        deviceJobRef: null,
        dispatchedAt: null,
        confirmedAt: null,
      };

      try {
        await recordPrinterEvidence(req, printer.id, "AUDIT_TEST_LABEL_ATTENTION", {
          connectionType: printer.connectionType,
          deliveryMode: printer.deliveryMode,
          confirmationMode,
          validation,
          error: error?.message || null,
          result: data,
        });
      } catch (auditError: any) {
        console.error("Printer diagnostic attention audit failed", {
          requestId: printingRequestId(req),
          databaseCode: auditError?.meta?.code,
          diagnosticDatabaseCode: error?.meta?.code,
          diagnosticDenial: /^(?:ERROR:\s*)?(PRINTING_[A-Z_]+|DIAGNOSTIC_[A-Z_]+)$/.exec(String(error?.meta?.message || "").trim())?.[1],
        });
        if (dispatchState.current === "not_dispatched") {
          await abortPrintingIdempotency(idempotency.context).catch(() => undefined);
        }
        return res.status(500).json({ success: false, code: "DIAGNOSTIC_ATTENTION_RECORDING_FAILED", error: data.message });
      }

      const responsePayload = { success: true, data };
      if (dispatchState.current === "not_dispatched") {
        await abortPrintingIdempotency(idempotency.context);
      } else {
        await completePrintingIdempotency({ ...idempotency.context, statusCode: 200, responsePayload });
        outcomeRecorded = true;
      }
      return res.json(responsePayload);
    }
  } catch (error: any) {
    if (idempotency && dispatchState.current === "not_dispatched") {
      await abortPrintingIdempotency(idempotency.context).catch(() => {
        console.error("testPrinterLabel idempotency abort failed");
      });
    }
    console.error("testPrinterLabel error:", error);
    return res.status(400).json({
      success: false,
      error: sanitizePrinterActionError(error?.message, "This live printer test could not start right now."),
    });
  }
};

export const discoverPrinter = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user || !canManagePrinterProfiles(req.user.role)) {
      return res.status(403).json({ success: false, error: "Access denied" });
    }

    const paramsParsed = printerIdParamSchema.safeParse(req.params || {});
    if (!paramsParsed.success) {
      return res.status(400).json({ success: false, error: paramsParsed.error.issues[0]?.message || "Invalid printer id" });
    }
    const printerId = paramsParsed.data.id;

    const printer = await readPrintingProjection({
      capability: printingCapability(req),
      requestId: printingRequestId(req),
      operation: "PRINTER",
      subjectId: printerId,
    });
    if (!printer) return res.status(404).json({ success: false, error: "Printer not found" });

    if (printer.connectionType === PrinterConnectionType.LOCAL_AGENT) {
      return res.status(400).json({
        success: false,
        error: "Connector-managed workstation printers refresh their capabilities automatically. Open the standard Printer Setup flow instead of running manual certification here.",
      });
    }

    const validation = await validatePrinterTransport(req, printer);
    const certification = {
      printerId: printer.id,
      printerProfileId: null,
      status: validation.ok ? "CERTIFIED" : "NEEDS_REVIEW",
      summary: validation.ok
        ? "Printer transport discovered and certified."
        : "Printer transport needs review before production print.",
      warnings: validation.ok ? [] : [validation.registryStatus.detail],
      mismatches: validation.ok ? [] : [validation.registryStatus.detail],
      lastVerifiedAt: new Date().toISOString(),
    };

    await recordPrinterEvidence(req, printer.id, "AUDIT_DISCOVERY", {
        connectionType: printer.connectionType,
        commandLanguage: printer.commandLanguage,
        validation,
        certification,
    });

    return res.json({
      success: true,
      data: {
        validation,
        certification,
      },
    });
  } catch (error: any) {
    console.error("discoverPrinter error:", error);
    return res.status(400).json({
      success: false,
      error: sanitizePrinterActionError(error?.message, "This printer could not complete discovery and certification."),
    });
  }
};

export const deleteNetworkPrinter = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user || !canManagePrinterProfiles(req.user.role)) {
      return res.status(403).json({ success: false, error: "Access denied" });
    }

    const paramsParsed = printerIdParamSchema.safeParse(req.params || {});
    if (!paramsParsed.success) {
      return res.status(400).json({ success: false, error: paramsParsed.error.issues[0]?.message || "Invalid printer id" });
    }
    const printerId = paramsParsed.data.id;

    const printer = await readPrintingProjection({
      capability: printingCapability(req),
      requestId: printingRequestId(req),
      operation: "PRINTER",
      subjectId: printerId,
    });
    if (!printer) return res.status(404).json({ success: false, error: "Printer not found" });
    if (printer.connectionType === PrinterConnectionType.LOCAL_AGENT) {
      return res.status(400).json({ success: false, error: "Local-agent printers are managed automatically from the workstation agent." });
    }

    const deletedPrinter = await prisma.$transaction(async (client) => {
      const deleted = await administerPrintingPrinter({
        capability: printingCapability(req),
        requestId: printingRequestId(req),
        operation: "DELETE",
        printerId: printer.id,
        client,
      });
      if (deleted?.id !== printer.id) throw new Error("PRINTER_DELETE_PRESERVED_HISTORY");
      return deleted;
    });

    return res.json({
      success: true,
      data: {
        id: deletedPrinter.id,
        removed: true,
      },
    });
  } catch (error: any) {
    if (error?.message === "PRINTER_DELETE_PRESERVED_HISTORY" ||
        (error?.code === "P2010" && error.meta?.code === "P0001" &&
          /^ERROR:\s+INVALID_STATE_TRANSITION(?:\r?\n|$)/.test(error.meta.message || ""))) {
      return res.status(409).json({ success: false, code: "INVALID_STATE_TRANSITION", error: "This printer is linked to print history and cannot be removed." });
    }
    console.error("deleteNetworkPrinter error:", error);
    return res.status(400).json({
      success: false,
      error: sanitizePrinterActionError(error?.message, "This printer setup could not be removed."),
    });
  }
};
