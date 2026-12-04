import { Response } from "express";
import { AlertSeverity, PolicyAlertType, Prisma, UserRole } from "@prisma/client";
import { z } from "zod";
import prisma from "../config/database";
import { AuthRequest } from "../middleware/auth";
import {
  buildRiskAnalyticsBoundary,
  getBatchSlaAnalytics,
  getRiskAnalytics,
  RiskAnalyticsAccessError,
} from "../services/analyticsService";
import { readRiskAnalyticsSnapshot, RiskAnalyticsBoundaryDenied } from "../rls-waves/session-c/c02/riskAnalyticsRepository";
import { createAuditLog, createAuditLogInTransaction } from "../services/auditService";
import { buildImmutableBatchAuditPackage } from "../services/immutableAuditExportService";
import { announcePolicyAlertAcknowledgement } from "../services/notificationService";
import { installCanonicalDbContext, withCanonicalDbContext } from "../lib/canonicalDbContext";
import { CanonicalAuthDenial, isCanonicalAuthDenial, withDatabaseAuthenticatedSession } from "../rls-waves/session-b/b01/canonicalAuthContext";
import { getAdminStepUpWindowMinutes } from "../services/auth/authService";
import { hashIp } from "../utils/security";
import { getRequestId } from "./authControllerShared";
import { acknowledgePolicyAlert, listPolicyAlerts, patchSecurityPolicy } from "../rls-waves/session-b/b03/repositoryFunctions";
import { b03BoundaryForRequest } from "../rls-waves/session-b/b03/requestBoundary";

const policyUpdateSchema = z
  .object({
    licenseeId: z.string().uuid().optional(),
    autoBlockEnabled: z.boolean().optional(),
    autoBlockBatchOnVelocity: z.boolean().optional(),
    multiScanThreshold: z.number().int().min(2).max(100).optional(),
    geoDriftThresholdKm: z.number().min(1).max(20000).optional(),
    velocitySpikeThresholdPerMin: z.number().int().min(1).max(10000).optional(),
    stuckBatchHours: z.number().int().min(1).max(24 * 365).optional(),
  })
  .strict()
  .refine(
    (d) =>
      d.autoBlockEnabled !== undefined ||
      d.autoBlockBatchOnVelocity !== undefined ||
      d.multiScanThreshold !== undefined ||
      d.geoDriftThresholdKm !== undefined ||
      d.velocitySpikeThresholdPerMin !== undefined ||
      d.stuckBatchHours !== undefined,
    { message: "Provide at least one policy field to update." }
  );

const alertIdParamSchema = z.object({
  id: z.string().uuid("Invalid alert id"),
}).strict();

const batchAuditExportParamSchema = z.object({
  id: z.string().uuid("Invalid batch id"),
}).strict();

const batchSlaQuerySchema = z.object({
  licenseeId: z.string().uuid().optional(),
  limit: z.coerce.number().int().min(1).max(2000).optional(),
  stuckBatchHours: z.coerce.number().int().min(1).max(24 * 365).optional(),
}).strict();

const riskAnalyticsQuerySchema = z.object({
  licenseeId: z.string().uuid().optional(),
  lookbackHours: z.coerce.number().int().min(1).max(24 * 30).optional(),
  limit: z.coerce.number().int().min(1).max(200).optional(),
}).strict();

const policyConfigQuerySchema = z.object({
  licenseeId: z.string().uuid().optional(),
}).strict();

const policyAlertsQuerySchema = z.object({
  licenseeId: z.string().uuid().optional(),
  limit: z.coerce.number().int().min(1).max(500).optional(),
  offset: z.coerce.number().int().min(0).max(100000).optional(),
  alertType: z.nativeEnum(PolicyAlertType).optional(),
  severity: z.nativeEnum(AlertSeverity).optional(),
  acknowledged: z
    .union([z.boolean(), z.enum(["true", "false", "1", "0"])])
    .optional()
    .transform((value) => {
      if (value === undefined) return undefined;
      if (typeof value === "boolean") return value;
      return value === "true" || value === "1";
    }),
}).strict();

const asInt = (value: unknown, fallback: number, min: number, max: number) => {
  const n = Number.parseInt(String(value ?? ""), 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(Math.max(n, min), max);
};

const asOptionalBool = (value: unknown): boolean | undefined => {
  if (typeof value === "boolean") return value;
  if (typeof value !== "string") return undefined;
  const v = value.trim().toLowerCase();
  if (v === "true" || v === "1") return true;
  if (v === "false" || v === "0") return false;
  return undefined;
};

const resolveScopedLicenseeId = (req: AuthRequest, requestedLicenseeId?: string): string | undefined => {
  if (!req.user) return undefined;
  if (req.user.role === UserRole.SUPER_ADMIN || req.user.role === UserRole.PLATFORM_SUPER_ADMIN) {
    return requestedLicenseeId || undefined;
  }
  return req.user.licenseeId || undefined;
};

const requirePolicyLicenseeId = (req: AuthRequest, bodyLicenseeId?: string, queryLicenseeId?: string) => {
  if (!req.user) return null;
  if (req.user.role === UserRole.SUPER_ADMIN || req.user.role === UserRole.PLATFORM_SUPER_ADMIN) {
    return bodyLicenseeId || queryLicenseeId || undefined;
  }
  return req.user.licenseeId || undefined;
};

export const getBatchSlaAnalyticsController = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) return res.status(401).json({ success: false, error: "Not authenticated" });
    const parsed = batchSlaQuerySchema.safeParse(req.query || {});
    if (!parsed.success) {
      return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "Invalid filters" });
    }

    const data = await getBatchSlaAnalytics(b03BoundaryForRequest(req, "batch-sla-read"), {
      ...parsed.data, limit: parsed.data.limit ?? 200,
    });
    return res.json({ success: true, data });
  } catch (e) {
    if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === "P2010" &&
        e.meta?.code === "42501" && String(e.meta.message).includes("B03_TENANT_SCOPE_DENIED")) {
      return res.status(403).json({ success: false, error: "Access denied" });
    }
    console.error("getBatchSlaAnalyticsController error:", e);
    return res.status(500).json({ success: false, error: "Internal server error" });
  }
};

export const getRiskAnalyticsController = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) return res.status(401).json({ success: false, error: "Not authenticated" });
    const parsed = riskAnalyticsQuerySchema.safeParse(req.query || {});
    if (!parsed.success) {
      return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "Invalid filters" });
    }

    const requestId = String((req as AuthRequest & { requestId?: string }).requestId || "").trim();
    const boundary = buildRiskAnalyticsBoundary(req.user, {
      requestedLicenseeId: parsed.data.licenseeId,
      limit: parsed.data.limit ?? 20,
      lookbackHours: parsed.data.lookbackHours ?? 24,
    }, requestId);
    const data = await getRiskAnalytics(
      boundary.query,
      boundary.context,
      String(req.databaseSessionCapability || "")
    );
    return res.json({ success: true, data });
  } catch (e) {
    if (e instanceof RiskAnalyticsAccessError) {
      return res.status(e.statusCode).json({ success: false, error: e.message });
    }
    console.error("getRiskAnalyticsController error:", e);
    return res.status(500).json({ success: false, error: "Internal server error" });
  }
};

export const getPolicyConfigController = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) return res.status(401).json({ success: false, error: "Not authenticated" });
    const parsed = policyConfigQuerySchema.safeParse(req.query || {});
    if (!parsed.success) {
      return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "Invalid filters" });
    }
    const licenseeId = requirePolicyLicenseeId(req, undefined, parsed.data.licenseeId);
    if (!licenseeId) {
      return res.json({
        success: true,
        data: {
          id: "UNSCOPED_DEFAULT",
          licenseeId: null,
          autoBlockEnabled: true,
          autoBlockBatchOnVelocity: false,
          multiScanThreshold: 2,
          geoDriftThresholdKm: 300,
          velocitySpikeThresholdPerMin: 80,
          stuckBatchHours: 24,
          readonly: true,
        },
      });
    }

    const policy = await readRiskAnalyticsSnapshot({
      capability: String(req.databaseSessionCapability || ""),
      requestId: getRequestId(req),
      expectedUserId: req.user.userId,
      licenseeId,
      purpose: "tenant-policy-config-read",
      lookbackHours: 1,
      limit: 1,
      checkedAt: new Date(),
    });
    return res.json({ success: true, data: policy });
  } catch (e) {
    if (e instanceof RiskAnalyticsBoundaryDenied) {
      return res.status(403).json({ success: false, error: "Access denied to the selected policy" });
    }
    console.error("getPolicyConfigController error:", e);
    return res.status(500).json({ success: false, error: "Internal server error" });
  }
};

export const updatePolicyConfigController = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) return res.status(401).json({ success: false, error: "Not authenticated" });

    const parsed = policyUpdateSchema.safeParse(req.body || {});
    if (!parsed.success) {
      return res.status(400).json({ success: false, error: parsed.error.issues[0].message });
    }

    const queryParsed = policyConfigQuerySchema.safeParse(req.query || {});
    if (!queryParsed.success) {
      return res.status(400).json({ success: false, error: queryParsed.error.issues[0]?.message || "Invalid filters" });
    }
    const requestedLicenseeId = parsed.data.licenseeId || queryParsed.data.licenseeId;
    const licenseeId = requestedLicenseeId || req.user.licenseeId;
    if (!licenseeId) {
      return res.status(400).json({ success: false, error: "licenseeId is required for policy updates" });
    }

    const { licenseeId: _ignore, ...patch } = parsed.data;
    const policy = await patchSecurityPolicy(b03BoundaryForRequest(req, "security-policy-update"), {
      licenseeId, patch, ipHash: hashIp(req.ip) || null, mfaAgeMinutes: getAdminStepUpWindowMinutes(),
    });
    return res.json({ success: true, data: policy });
  } catch (e) {
    if (e instanceof CanonicalAuthDenial ||
        (e instanceof Prisma.PrismaClientKnownRequestError && e.code === "P2010" && e.meta?.code === "42501" &&
         /^ERROR:\s+(B03_TENANT_SCOPE_DENIED|RECENT_MFA_DENIED)(?:\r?\n|$)/.test(String(e.meta.message)))) {
      return res.status(403).json({ success: false, error: "Access denied to the selected policy" });
    }
    console.error("updatePolicyConfigController error:", e);
    return res.status(500).json({ success: false, error: "Internal server error" });
  }
};

export const getPolicyAlertsController = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) return res.status(401).json({ success: false, error: "Not authenticated" });
    const parsed = policyAlertsQuerySchema.safeParse(req.query || {});
    if (!parsed.success) {
      return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "Invalid filters" });
    }

    const licenseeId = resolveScopedLicenseeId(req, parsed.data.licenseeId);
    const limit = parsed.data.limit ?? 50;
    const offset = parsed.data.offset ?? 0;
    const acknowledged = parsed.data.acknowledged;
    const alertType = parsed.data.alertType;
    const severity = parsed.data.severity;

    if (req.user.role === UserRole.LICENSEE_ADMIN &&
        parsed.data.licenseeId && parsed.data.licenseeId !== licenseeId) {
      return res.status(403).json({ success: false, error: "Access denied to the selected alerts" });
    }
    const data = await listPolicyAlerts(b03BoundaryForRequest(req, "policy-alert-list"), {
      licenseeId, alertType, severity, acknowledged, limit, offset,
    });
    return res.json({ success: true, data });
  } catch (e) {
    if (e instanceof CanonicalAuthDenial) return res.status(403).json({ success: false, error: "Access denied" });
    if (e instanceof Error && "meta" in e &&
        (e.meta as { code?: string; message?: string })?.code === "42501" &&
        String((e.meta as { message?: string })?.message).includes("B03_TENANT_SCOPE_DENIED")) {
      return res.status(403).json({ success: false, error: "Access denied to the selected alerts" });
    }
    console.error("getPolicyAlertsController error:", e);
    return res.status(500).json({ success: false, error: "Internal server error" });
  }
};

export const acknowledgePolicyAlertController = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) return res.status(401).json({ success: false, error: "Not authenticated" });
    const paramsParsed = alertIdParamSchema.safeParse(req.params || {});
    if (!paramsParsed.success) {
      return res.status(400).json({ success: false, error: paramsParsed.error.issues[0]?.message || "Invalid alert id" });
    }
    const id = paramsParsed.data.id;

    const result = await acknowledgePolicyAlert(b03BoundaryForRequest(req, "policy-alert-ack"), {
      alertId: id, ipHash: hashIp(req.ip) || null, mfaAgeMinutes: getAdminStepUpWindowMinutes(),
    });
    if (!result) return res.status(404).json({ success: false, error: "Alert not found" });
    if (result.changed) announcePolicyAlertAcknowledgement(result.alert.licenseeId, result.alert.incidentId);
    return res.json({ success: true, data: result.alert });
  } catch (e) {
    if (e instanceof CanonicalAuthDenial) return res.status(403).json({ success: false, error: "Access denied" });
    console.error("acknowledgePolicyAlertController error:", e);
    return res.status(500).json({ success: false, error: "Internal server error" });
  }
};

export const exportBatchAuditPackageController = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) return res.status(401).json({ success: false, error: "Not authenticated" });
    const parsed = batchAuditExportParamSchema.safeParse(req.params || {});
    if (!parsed.success) return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "Invalid batch id" });

    const capability = String(req.databaseSessionCapability || "");
    const requestId = getRequestId(req);
    const pkg = await buildImmutableBatchAuditPackage(parsed.data.id, { capability, requestId });
    const licenseeId = String(pkg.metadata.licenseeId || "");
    await withDatabaseAuthenticatedSession(req.user, { capability, requestId, purpose: "batch-audit-package-export" },
      async (tx, context) => {
        const platform = context.role === UserRole.SUPER_ADMIN || context.role === UserRole.PLATFORM_SUPER_ADMIN;
        if (!licenseeId || (platform ? context.authAssurance !== "mfa-verified" : context.licenseeId !== licenseeId)) {
          throw new CanonicalAuthDenial();
        }
        const scope = await installCanonicalDbContext(tx, { ...context, licenseeId });
        return createAuditLogInTransaction(tx, scope, {
          action: "EXPORT_IMMUTABLE_AUDIT_PACKAGE",
          entityType: "Batch",
          entityId: parsed.data.id,
          details: pkg.metadata,
          ipAddress: req.ip,
        });
      }, prisma);

    res.setHeader("Content-Type", "application/zip");
    res.setHeader("Content-Disposition", `attachment; filename="${pkg.fileName}"`);
    res.setHeader("X-Audit-Integrity-Hash", String(pkg.metadata.integrityHash || ""));
    return res.status(200).send(pkg.buffer);
  } catch (e: any) {
    if (isCanonicalAuthDenial(e)) return res.status(403).json({ success: false, error: "Access denied to this batch archive" });
    console.error("exportBatchAuditPackageController error", { requestId: getRequestId(req), code: e?.code });
    return res.status(500).json({ success: false, error: "Failed to export the batch audit package" });
  }
};
