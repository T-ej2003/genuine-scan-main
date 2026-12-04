import { Response } from "express";
import { randomUUID } from "node:crypto";
import { z } from "zod";

import { AuthRequest } from "../middleware/auth";
import { warnStorageUnavailableOnce } from "../utils/prismaStorageGuard";
import { queueSecurityEvent } from "../services/siemOutboxService";
import { persistPublicCspReport } from "../rls-waves/session-b/b02/publicBoundaryRepository";
import { getB01PreAuthPrisma } from "../rls-waves/session-b/b01/runtimeClients";
import { withDatabaseAuthenticatedSession } from "../rls-waves/session-b/b01/canonicalAuthContext";

const routeTransitionSchema = z.object({
  routeFrom: z.string().trim().max(300).optional().nullable(),
  routeTo: z.string().trim().min(1).max(300),
  source: z.string().trim().max(80).optional().nullable(),
  transitionMs: z.number().int().min(0).max(120_000),
  verifyCodePresent: z.boolean().optional().default(false),
  verifyResult: z.string().trim().max(80).optional().nullable(),
  dropped: z.boolean().optional().default(false),
  deviceType: z.string().trim().max(40).optional().nullable(),
  networkType: z.string().trim().max(40).optional().nullable(),
  online: z.boolean().optional().default(true),
}).strict();

const cspReportEnvelopeSchema = z.union([
  z.object({
    "csp-report": z.record(z.string(), z.unknown()),
  }).strict(),
  z.array(z.record(z.string(), z.unknown())).min(1).max(100),
  z.record(z.string(), z.unknown()),
]);

const telemetryUnavailable = (res: Response) => {
  warnStorageUnavailableOnce("route-transition-metric", "[telemetry] TELEMETRY_NOT_PERSISTED: certified storage capability unavailable.");
  return res.status(202).json({
    success: false,
    code: "TELEMETRY_NOT_PERSISTED",
    errorCode: "TELEMETRY_NOT_PERSISTED",
    data: { accepted: false, persisted: false, telemetryAvailable: false, reason: "TELEMETRY_STORAGE_UNAVAILABLE" },
  });
};

export const captureRouteTransitionMetric = async (req: AuthRequest, res: Response) => {
  const parsed = routeTransitionSchema.safeParse(req.body || {});
  if (!parsed.success) {
    return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "Invalid telemetry payload" });
  }
  // No direct protected-table access until a certified persistence boundary exists.
  return telemetryUnavailable(res);
};

export const getRouteTransitionSummary = async (req: AuthRequest, res: Response) => {
  if (!req.user) return res.status(401).json({ success: false, error: "Not authenticated" });
  return telemetryUnavailable(res);
};

export const captureCspViolationReport = async (req: AuthRequest, res: Response) => {
  const requestId = (req as AuthRequest & { requestId?: string }).requestId || randomUUID();
  try {
    const parsed = cspReportEnvelopeSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      return res.status(204).end();
    }

    const frames: Array<Record<string, unknown>> = Array.isArray(parsed.data) ? parsed.data : [parsed.data];
    const reports = frames.flatMap((frame) => {
      if (frame.type && frame.type !== "csp-violation") return [];
      const body = frame["csp-report"] ?? frame.body ?? frame;
      if (!body || typeof body !== "object" || Array.isArray(body)) return [];
      const fields = body as Record<string, unknown>;
      const directive = fields["effective-directive"] ?? fields.effectiveDirective ?? fields["violated-directive"];
      if (typeof directive !== "string" || !/^[a-z][a-z0-9-]{0,63}$/.test(directive)) return [];
      const origin = (value: unknown) => {
        if (typeof value !== "string" || value.length > 2048) return null;
        try {
          const url = new URL(value);
          return ["http:", "https:"].includes(url.protocol) ? url.origin : null;
        } catch { return null; }
      };
      const blocked = fields["blocked-uri"] ?? fields.blockedURL;
      return [{ directive, disposition: fields.disposition === "report" ? "report" : "enforce",
        documentOrigin: origin(fields["document-uri"] ?? fields.documentURL),
        blockedOrigin: origin(blocked), blockedKind: blocked === "inline" || blocked === "eval" ? blocked : null }];
    });
    if (!reports.length) return res.status(204).end();
    if (req.user && req.databaseSessionCapability) {
      await withDatabaseAuthenticatedSession(req.user, {
        requestId, capability: req.databaseSessionCapability, purpose: "csp-report",
      }, (db, context) => queueSecurityEvent("CSP_VIOLATION", {
        report: reports, capturedAt: new Date().toISOString(), ingress: "authenticated-csp-report",
      }, { db, authority: { requestId, organizationId: context.organizationId, licenseeId: context.licenseeId,
        manufacturerId: context.manufacturerId, initiatingUserId: context.userId } }));
    } else {
      if (!(await persistPublicCspReport(getB01PreAuthPrisma(), reports, requestId))?.accepted) {
        return res.status(503).end();
      }
    }

    return res.status(204).end();
  } catch {
    console.error("CSP report persistence unavailable", { requestId });
    return res.status(503).end();
  }
};
