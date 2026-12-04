import { Response } from "express";
import { z } from "zod";
import {
  CustomerTrustReviewState,
  type Incident,
  type Prisma,
  IncidentActorType,
  IncidentEventType,
  IncidentPriority,
  IncidentResolutionOutcome,
  IncidentSeverity,
  IncidentStatus,
  IncidentType,
  UserRole,
} from "@prisma/client";

import prisma from "../config/database";
import { AuthRequest } from "../middleware/auth";
import { createAuditLogInTransaction } from "../services/auditService";
import { recordIncidentEvent, sanitizeResolutionOutcome, sanitizeIncidentStatus, sanitizeIncidentSeverity } from "../services/incidentService";
import { sendIncidentEmail } from "../services/incidentEmailService";
import { notifyIncidentLifecycle } from "../services/notificationService";
import { runIncidentAutoContainment } from "../services/soarService";
import { C03AccessError, type C03VerifiedDbContext, c03CanonicalDbContext, c03DatabaseSessionCapability, c03RequestId, withC03PlatformTransaction, withC03ResourceTransaction } from "../rls-waves/session-c/c03/c03ActorBoundary";
import { readCodes } from "../rls-waves/session-c/c01/qrSystemRepository";
import { b03BoundaryForRequest } from "../rls-waves/session-b/b03/requestBoundary";
import { applyIrIncidentActionInTransaction, createIrIncidentInTransaction, getIncidentDetailInTransaction, listIncidentsInTransaction, patchIncidentInTransaction, reviewIrCustomerTrustInTransaction } from "../rls-waves/session-c/c03/c03IncidentRepository";

const paginationSchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).catch(50),
  offset: z.coerce.number().int().min(0).max(20000).catch(0),
});

const listIncidentsQuerySchema = z.object({
  limit: z.union([z.string(), z.number()]).optional(),
  offset: z.union([z.string(), z.number()]).optional(),
  status: z.string().trim().optional(),
  severity: z.string().trim().optional(),
  priority: z.string().trim().optional(),
  licenseeId: z.string().trim().optional(),
  manufacturerId: z.string().trim().optional(),
  qr: z.string().trim().optional(),
  search: z.string().trim().optional(),
  date_from: z.string().trim().optional(),
  date_to: z.string().trim().optional(),
  assigned_to: z.string().trim().optional(),
}).strict();

const createIncidentSchema = z.object({
  qrCodeValue: z.string().trim().min(2).max(128),
  incidentType: z.nativeEnum(IncidentType),
  severity: z.nativeEnum(IncidentSeverity).optional(),
  priority: z.nativeEnum(IncidentPriority).optional(),
  description: z.string().trim().min(6).max(2000),
  licenseeId: z.string().uuid().optional(),
  tags: z.array(z.string().trim().min(1).max(40)).max(10).optional(),
}).strict();

const patchIncidentSchema = z
  .object({
    status: z.nativeEnum(IncidentStatus).optional(),
    severity: z.nativeEnum(IncidentSeverity).optional(),
    priority: z.nativeEnum(IncidentPriority).optional(),
    assignedToUserId: z.string().uuid().nullable().optional(),
    internalNotes: z.string().trim().max(5000).nullable().optional(),
    tags: z.array(z.string().trim().min(1).max(40)).max(20).optional(),
    resolutionSummary: z.string().trim().max(3000).nullable().optional(),
    resolutionOutcome: z.nativeEnum(IncidentResolutionOutcome).nullable().optional(),
  })
  .strict()
  .refine((val) => Object.keys(val).length > 0, { message: "No fields provided" });

const noteSchema = z.object({
  note: z.string().trim().min(2).max(4000),
}).strict();

const actionSchema = z.object({
  action: z.enum([
    "FLAG_QR_UNDER_INVESTIGATION",
    "UNFLAG_QR_UNDER_INVESTIGATION",
    "SUSPEND_BATCH",
    "REINSTATE_BATCH",
    "SUSPEND_ORG",
    "REINSTATE_ORG",
    "SUSPEND_MANUFACTURER_USERS",
    "REINSTATE_MANUFACTURER_USERS",
  ]),
  reason: z.string().trim().min(3).max(600),
  qrCodeId: z.string().uuid().optional(),
  batchId: z.string().uuid().optional(),
  licenseeId: z.string().uuid().optional(),
  manufacturerUserIds: z.array(z.string().uuid()).max(100).optional(),
}).strict();

const commSchema = z.object({
  recipient: z.enum(["reporter", "org_admin"]).optional(),
  toAddress: z.string().trim().email().optional(),
  subject: z.string().trim().min(3).max(200),
  message: z.string().trim().min(1).max(5000),
  template: z.string().trim().max(80).optional(),
  senderMode: z.enum(["actor", "system"]).optional(),
}).strict();

const customerTrustReviewSchema = z
  .object({
    credentialId: z.string().uuid(),
    reviewState: z.nativeEnum(CustomerTrustReviewState),
    reviewNote: z.string().trim().max(1000).optional(),
  })
  .strict();

const incidentIdParamSchema = z.object({
  id: z.string().uuid("Invalid incident id"),
}).strict();

const irPlatformRoles = [UserRole.SUPER_ADMIN, UserRole.PLATFORM_SUPER_ADMIN] as const;

const runScopedIrAction = async (tx: Prisma.TransactionClient, actor: C03VerifiedDbContext,
  incidentId: string, action: object, ipAddress?: string) => {
  const result = await applyIrIncidentActionInTransaction(tx, incidentId, action);
  if (result.status === "APPLIED") {
    await createAuditLogInTransaction(tx, c03CanonicalDbContext({ ...actor, licenseeId: result.details.licenseeId }, true), {
      action: "IR_" + result.details.action, entityType: result.auditEntityType, entityId: result.auditEntityId,
      details: { incidentId, reason: result.details.reason, userIds: result.details.manufacturerUserIds }, ipAddress,
    });
  }
  return result;
};

const normalizeCode = (value: string) => String(value || "").trim().toUpperCase();

export const listIrIncidents = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) return res.status(401).json({ success: false, error: "Not authenticated" });

    const paged = paginationSchema.safeParse(req.query || {});
    if (!paged.success) return res.status(400).json({ success: false, error: "Invalid pagination" });
    const queryParsed = listIncidentsQuerySchema.safeParse(req.query || {});
    if (!queryParsed.success) return res.status(400).json({ success: false, error: "Invalid filters" });

    const status = sanitizeIncidentStatus(queryParsed.data.status || "") || undefined;
    const severity = sanitizeIncidentSeverity(queryParsed.data.severity || "") || undefined;
    const priorityRaw = String(queryParsed.data.priority || "").trim().toUpperCase();
    const priority = priorityRaw && (priorityRaw in IncidentPriority) ? (priorityRaw as IncidentPriority) : undefined;
    const licenseeId = String(queryParsed.data.licenseeId || "").trim() || undefined;
    const manufacturerId = String(queryParsed.data.manufacturerId || "").trim() || undefined;
    const qr = queryParsed.data.qr ? normalizeCode(queryParsed.data.qr) : undefined;
    const search = queryParsed.data.search ? String(queryParsed.data.search).trim() : undefined;
    const assignedTo = String(queryParsed.data.assigned_to || "").trim() || undefined;

    const dateFromRaw = String(queryParsed.data.date_from || "").trim();
    const dateToRaw = String(queryParsed.data.date_to || "").trim();
    const dateFrom = dateFromRaw ? new Date(dateFromRaw) : undefined;
    const dateTo = dateToRaw ? new Date(dateToRaw) : undefined;

    const { rows: incidents, total } = await withC03PlatformTransaction({
      databaseSessionCapability: c03DatabaseSessionCapability(req),
      requestId: c03RequestId(req),
      purpose: "ir-incident-list",
      allowedRoles: irPlatformRoles,
      requiredAssurance: "password-verified",
    }, tx => listIncidentsInTransaction<{ rows: unknown[]; total: number }>(tx, {
      filters: {
        status, severity, priority, licenseeId, manufacturerId, qr, assignedTo, search: search?.slice(0, 120),
        dateFrom: dateFrom && Number.isFinite(dateFrom.getTime()) ? dateFrom.toISOString() : undefined,
        dateTo: dateTo && Number.isFinite(dateTo.getTime()) ? dateTo.toISOString() : undefined,
      },
      ...paged.data,
    }));
    return res.json({
      success: true,
      data: {
        incidents,
        total,
        limit: paged.data.limit,
        offset: paged.data.offset,
      },
    });
  } catch (e) {
    if (e instanceof C03AccessError) return res.status(e.statusCode).json({ success: false, error: e.message });
    console.error("listIrIncidents error:", e);
    return res.status(500).json({ success: false, error: "Failed to list incidents" });
  }
};

export const createIrIncident = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) return res.status(401).json({ success: false, error: "Not authenticated" });

    const parsed = createIncidentSchema.safeParse(req.body || {});
    if (!parsed.success) {
      return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "Invalid payload" });
    }

    const normalizedCode = normalizeCode(parsed.data.qrCodeValue);
    const result = await withC03PlatformTransaction({
      databaseSessionCapability: c03DatabaseSessionCapability(req),
      requestId: c03RequestId(req),
      purpose: "ir-incident-create",
      allowedRoles: irPlatformRoles,
      requiredAssurance: "mfa-verified",
    }, async (tx, actor) => {
      const result = await createIrIncidentInTransaction<Incident>(tx, { ...parsed.data, qrCodeValue: normalizedCode });
      const created = result.incident;
      if (created) {
        await createAuditLogInTransaction(tx, c03CanonicalDbContext({ ...actor, licenseeId: created.licenseeId }, true), {
          action: "IR_INCIDENT_CREATED", entityType: "Incident", entityId: created.id, ipAddress: req.ip,
          details: { qrCodeValue: normalizedCode, incidentType: created.incidentType,
            severity: created.severity, priority: created.priority },
        });
      }
      return result;
    });
    if (!result.incident) return res.status(400).json({ success: false, error: result.error || "Invalid incident" });
    const created = result.incident;
    const { licenseeId, priority, severity } = created;
    await notifyIncidentLifecycle({
      databaseBoundary: b03BoundaryForRequest(req, "incident-notification"),
      incidentId: created.id,
      licenseeId,
      type: "ir_incident_created",
      title: "IR incident created",
      body: `A new incident was created with priority ${priority} and severity ${severity}.`,
      data: { priority, severity, status: created.status, incidentType: created.incidentType, qrCodeValue: created.qrCodeValue },
    });

    if (severity === IncidentSeverity.HIGH || severity === IncidentSeverity.CRITICAL) {
      try {
        await withC03ResourceTransaction({
          databaseSessionCapability: c03DatabaseSessionCapability(req), requestId: c03RequestId(req),
          purpose: "ir-incident-action", resourceId: created.id, resourceType: "incident",
          allowedRoles: irPlatformRoles, requiredAssurance: "mfa-verified",
        }, (tx, actor) => runIncidentAutoContainment({
          incidentId: created.id, tx, actor, ipAddress: req.ip,
          apply: async action => {
            const result = await runScopedIrAction(tx, actor, created.id, action, req.ip);
            if (result.status !== "APPLIED") throw new Error("Automatic incident action target changed");
          },
        }));
      } catch (autoContainmentError) {
        console.error("runIncidentAutoContainment(ir_create) error:", autoContainmentError);
      }
    }

    return res.status(201).json({ success: true, data: created });
  } catch (e) {
    if (e instanceof C03AccessError) return res.status(e.statusCode).json({ success: false, error: e.message });
    console.error("createIrIncident error:", e);
    return res.status(500).json({ success: false, error: "Failed to create incident" });
  }
};

export const getIrIncident = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) return res.status(401).json({ success: false, error: "Not authenticated" });
    const paramsParsed = incidentIdParamSchema.safeParse(req.params || {});
    if (!paramsParsed.success) {
      return res.status(400).json({ success: false, error: paramsParsed.error.issues[0]?.message || "Invalid incident id" });
    }
    const id = paramsParsed.data.id;

    const databaseSessionCapability = c03DatabaseSessionCapability(req);
    const requestId = c03RequestId(req);
    const incident = await withC03ResourceTransaction({
      databaseSessionCapability, requestId, purpose: "ir-incident-detail",
      resourceId: id, resourceType: "incident", allowedRoles: irPlatformRoles,
      requiredAssurance: "password-verified",
    }, tx => getIncidentDetailInTransaction<Incident & { qrCode: { id: string; code: string } | null }>(tx, id));
    let latestDecision: unknown = null;
    if (incident.qrCode) {
      const { qrCodes } = await readCodes<Array<{ id: string; latestDecision?: unknown }>>({
        capability: databaseSessionCapability, requestId, licenseeId: incident.licenseeId,
        query: incident.qrCode.code, limit: 100, offset: 0, enrichDecisions: true,
      });
      latestDecision = qrCodes.find(qr => qr.id === incident.qrCode?.id)?.latestDecision ?? null;
    }
    return res.json({ success: true, data: { ...incident, latestDecision } });
  } catch (e) {
    if (e instanceof C03AccessError) return res.status(e.statusCode).json({ success: false, error: e.message });
    console.error("getIrIncident error:", e);
    return res.status(500).json({ success: false, error: "Failed to load incident" });
  }
};

export const patchIrIncident = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) return res.status(401).json({ success: false, error: "Not authenticated" });
    const paramsParsed = incidentIdParamSchema.safeParse(req.params || {});
    if (!paramsParsed.success) {
      return res.status(400).json({ success: false, error: paramsParsed.error.issues[0]?.message || "Invalid incident id" });
    }
    const id = paramsParsed.data.id;

    const parsed = patchIncidentSchema.safeParse(req.body || {});
    if (!parsed.success) {
      return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "Invalid payload" });
    }

    const patch = { ...parsed.data };
    if (patch.resolutionOutcome !== undefined) patch.resolutionOutcome = sanitizeResolutionOutcome(patch.resolutionOutcome);
    const { incident: updated, changedFields } = await withC03ResourceTransaction({
      databaseSessionCapability: c03DatabaseSessionCapability(req),
      requestId: c03RequestId(req),
      purpose: "ir-incident-update",
      resourceId: id, resourceType: "incident", allowedRoles: irPlatformRoles,
      requiredAssurance: "mfa-verified",
    }, async (tx, actor) => {
      const result = await patchIncidentInTransaction<{ incident: Incident; changedFields: string[] }>(tx, id, patch);
      if (result.changedFields.length) {
        await createAuditLogInTransaction(tx, c03CanonicalDbContext({ ...actor, licenseeId: result.incident.licenseeId }, true), {
          action: "IR_INCIDENT_UPDATED", entityType: "Incident", entityId: id, ipAddress: req.ip,
          details: { changedFields: result.changedFields },
        });
      }
      return result;
    });
    if (!changedFields.length) return res.json({ success: true, data: updated });

    await notifyIncidentLifecycle({
      databaseBoundary: b03BoundaryForRequest(req, "incident-notification"),
      incidentId: id,
      licenseeId: updated.licenseeId,
      type: "ir_incident_updated",
      title: "IR incident updated",
      body: changedFields.length
        ? `Updated: ${changedFields.map((f) => String(f).replace(/_/g, " ")).join(", ")}.`
        : "Incident details were updated.",
      data: { changedFields },
    });

    return res.json({ success: true, data: updated });
  } catch (e) {
    if (e instanceof C03AccessError) return res.status(e.statusCode).json({ success: false, error: e.message });
    console.error("patchIrIncident error:", e);
    return res.status(500).json({ success: false, error: "Failed to update incident" });
  }
};

export const addIrIncidentEvent = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) return res.status(401).json({ success: false, error: "Not authenticated" });
    const paramsParsed = incidentIdParamSchema.safeParse(req.params || {});
    if (!paramsParsed.success) {
      return res.status(400).json({ success: false, error: paramsParsed.error.issues[0]?.message || "Invalid incident id" });
    }
    const id = paramsParsed.data.id;

    const parsed = noteSchema.safeParse(req.body || {});
    if (!parsed.success) {
      return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "Invalid note payload" });
    }

    const evt = await withC03ResourceTransaction({
      databaseSessionCapability: c03DatabaseSessionCapability(req),
      requestId: c03RequestId(req),
      purpose: "incident-note-add",
      resourceId: id,
      resourceType: "incident",
      allowedRoles: [UserRole.SUPER_ADMIN, UserRole.PLATFORM_SUPER_ADMIN],
      requiredAssurance: "mfa-verified",
    }, async (tx, context) => {
      const event = await recordIncidentEvent({
        incidentId: id,
        actorType: IncidentActorType.ADMIN,
        actorUserId: context.userId,
        eventType: IncidentEventType.NOTE_ADDED,
        eventPayload: { note: parsed.data.note },
      }, tx);
      await createAuditLogInTransaction(tx, c03CanonicalDbContext(context), {
        action: "IR_INCIDENT_NOTE_ADDED",
        entityType: "Incident",
        entityId: id,
        details: { noteLength: parsed.data.note.length },
        ipAddress: req.ip,
      });
      return event;
    });

    return res.status(201).json({ success: true, data: evt });
  } catch (e) {
    if (e instanceof C03AccessError) return res.status(e.statusCode).json({ success: false, error: e.message });
    console.error("addIrIncidentEvent error:", e);
    return res.status(500).json({ success: false, error: "Failed to add event" });
  }
};

export const reviewIrIncidentCustomerTrust = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) return res.status(401).json({ success: false, error: "Not authenticated" });
    const paramsParsed = incidentIdParamSchema.safeParse(req.params || {});
    if (!paramsParsed.success) {
      return res.status(400).json({ success: false, error: paramsParsed.error.issues[0]?.message || "Invalid incident id" });
    }

    const parsed = customerTrustReviewSchema.safeParse(req.body || {});
    if (!parsed.success) {
      return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "Invalid trust review payload" });
    }

    const incidentId = paramsParsed.data.id;
    const reviewed = await withC03ResourceTransaction({
      databaseSessionCapability: c03DatabaseSessionCapability(req),
      requestId: c03RequestId(req), purpose: "ir-incident-trust-review", resourceId: incidentId, resourceType: "incident",
      allowedRoles: irPlatformRoles, requiredAssurance: "mfa-verified",
    }, async (tx, actor) => {
      const result = await reviewIrCustomerTrustInTransaction(tx, incidentId, parsed.data);
      if (result.credential) {
        const credential = result.credential;
        await createAuditLogInTransaction(tx, c03CanonicalDbContext({ ...actor, licenseeId: result.licenseeId }, true), {
          action: "IR_INCIDENT_CUSTOMER_TRUST_REVIEWED", entityType: "CustomerTrustCredential", entityId: credential.id,
          details: { incidentId, qrCodeId: credential.qrCodeId, reviewState: credential.reviewState, reviewNote: parsed.data.reviewNote ?? null },
          ipAddress: req.ip,
        });
      }
      return result;
    });
    if (reviewed.status === "QR_NOT_LINKED") {
      return res.status(409).json({ success: false, error: "This incident is not linked to a QR trust record." });
    }
    if (!reviewed.credential) {
      return res.status(404).json({ success: false, error: "Customer trust credential not found for this incident QR." });
    }
    return res.json({ success: true, data: reviewed.credential });
  } catch (e) {
    if (e instanceof C03AccessError) return res.status(e.statusCode).json({ success: false, error: e.message });
    console.error("reviewIrIncidentCustomerTrust error:", e);
    return res.status(500).json({ success: false, error: "Failed to review customer trust" });
  }
};

export const applyIrIncidentAction = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) return res.status(401).json({ success: false, error: "Not authenticated" });
    const paramsParsed = incidentIdParamSchema.safeParse(req.params || {});
    if (!paramsParsed.success) {
      return res.status(400).json({ success: false, error: paramsParsed.error.issues[0]?.message || "Invalid incident id" });
    }
    const id = paramsParsed.data.id;

    const parsed = actionSchema.safeParse(req.body || {});
    if (!parsed.success) {
      return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "Invalid payload" });
    }

    const result = await withC03ResourceTransaction({
      databaseSessionCapability: c03DatabaseSessionCapability(req), requestId: c03RequestId(req),
      purpose: "ir-incident-action", resourceId: id, resourceType: "incident",
      allowedRoles: irPlatformRoles, requiredAssurance: "mfa-verified",
    }, (tx, actor) => runScopedIrAction(tx, actor, id, parsed.data, req.ip));
    if (result.status === "MISSING_TARGET") return res.status(400).json({ success: false, error: "The incident has no target for this action" });
    if (result.status === "TARGET_NOT_FOUND") return res.status(404).json({ success: false, error: "Incident action target not found" });
    return res.json({ success: true, data: { ok: true, incidentId: result.incidentId, details: result.details } });
  } catch (e) {
    if (e instanceof C03AccessError) return res.status(e.statusCode).json({ success: false, error: e.message });
    console.error("applyIrIncidentAction error:", e);
    return res.status(500).json({ success: false, error: "Failed to apply action" });
  }
};

const resolveOrgAdminEmail = async (licenseeId: string) => {
  const adminUser = await prisma.user.findFirst({
    where: {
      licenseeId,
      role: { in: [UserRole.LICENSEE_ADMIN, UserRole.ORG_ADMIN] },
      isActive: true,
      deletedAt: null,
    },
    orderBy: { createdAt: "asc" },
    select: { email: true },
  });
  if (adminUser?.email) return String(adminUser.email).trim();

  const licensee = await prisma.licensee.findUnique({
    where: { id: licenseeId },
    select: { supportEmail: true },
  });
  return String(licensee?.supportEmail || "").trim() || null;
};

export const sendIrIncidentCommunication = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) return res.status(401).json({ success: false, error: "Not authenticated" });
    const id = String(req.params.id || "").trim();
    if (!id) return res.status(400).json({ success: false, error: "Missing incident id" });

    const parsed = commSchema.safeParse(req.body || {});
    if (!parsed.success) {
      return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "Invalid payload" });
    }

    const incident = await withC03ResourceTransaction(
      {
        databaseSessionCapability: c03DatabaseSessionCapability(req),
        requestId: c03RequestId(req),
        purpose: "incident-customer-notification-read",
        resourceId: id,
        resourceType: "incident",
        allowedRoles: [UserRole.SUPER_ADMIN, UserRole.PLATFORM_SUPER_ADMIN],
        requiredAssurance: "mfa-verified",
      },
      (tx) => getIncidentDetailInTransaction<{ id: string; licenseeId: string | null; customerEmail: string | null }>(tx, id)
    );
    if (!incident) return res.status(404).json({ success: false, error: "Incident not found" });

    let toAddress = parsed.data.toAddress || "";
    const recipient = parsed.data.recipient || "reporter";

    if (!toAddress) {
      if (recipient === "reporter") {
        toAddress = String(incident.customerEmail || "").trim();
      } else if (incident.licenseeId) {
        toAddress = (await resolveOrgAdminEmail(incident.licenseeId)) || "";
      }
    }

    if (!toAddress) {
      return res.status(400).json({ success: false, error: "Recipient email is not available for this incident" });
    }

    const delivery = await sendIncidentEmail({
      databaseBoundary: b03BoundaryForRequest(req, "incident-email-write"),
      incidentId: id,
      licenseeId: incident.licenseeId || null,
      toAddress,
      subject: parsed.data.subject,
      text: parsed.data.message,
      actorUser: { id: req.user.userId, role: req.user.role },
      senderMode: parsed.data.senderMode || "system",
      template: parsed.data.template || "ir_manual",
    });

    return res.status(delivery.delivered ? 200 : 502).json({ success: delivery.delivered, data: delivery });
  } catch (e) {
    if (e instanceof C03AccessError) return res.status(e.statusCode).json({ success: false, error: e.message });
    console.error("sendIrIncidentCommunication error:", e);
    return res.status(500).json({ success: false, error: "Failed to send communication" });
  }
};
