import { Prisma, PrismaClient, UserRole } from "@prisma/client";

import prisma from "../config/database";
import { CanonicalDbContext } from "../lib/canonicalDbContext";
import { AuthenticatedSessionClaims } from "../types";
import { getAdminStepUpWindowMinutes } from "./auth/authService";
import { withDatabaseAuthenticatedSelection } from "../rls-waves/session-b/b01/canonicalAuthContext";
import { isAuditManufacturerUser, isAuditSuperUser } from "./auditExportRedactionService";
import { createAuditLogInTransaction } from "./auditService";

type AuditExportFilters = {
  entityType?: string;
  entityId?: string;
  action?: string;
  licenseeId?: string;
  purpose?: string;
  limit: number;
};

type TransactionRunner = Pick<PrismaClient, "$transaction">;

export class AuditCsvExportAccessError extends Error {
  constructor(message: string, readonly statusCode = 403) {
    super(message);
  }
}

const tenantAdminRoles = new Set<UserRole>([UserRole.LICENSEE_ADMIN, UserRole.ORG_ADMIN]);

const buildBoundary = (
  user: AuthenticatedSessionClaims,
  filters: AuditExportFilters,
  requestId: string
): { context: CanonicalDbContext; isSuper: boolean; requestedPurpose: string } => {
  const userId = String(user.userId || "").trim();
  const normalizedRequestId = String(requestId || "").trim();
  if (!userId || !normalizedRequestId || user.sessionStage !== "ACTIVE") {
    throw new AuditCsvExportAccessError("Authenticated actor context is required", 401);
  }

  const isSuper = isAuditSuperUser(user.role);
  const isManufacturer = isAuditManufacturerUser(user.role);
  const requestedLicenseeId = String(filters.licenseeId || "").trim() || undefined;
  const actorLicenseeId = String(user.licenseeId || "").trim() || undefined;
  let licenseeId: string | undefined;
  let requestedPurpose = "tenant audit export";
  let purpose = "tenant-audit-csv-export";

  if (isSuper) {
    requestedPurpose = String(filters.purpose || "").trim();
    if (user.authAssurance !== "ADMIN_MFA") {
      throw new AuditCsvExportAccessError("Fresh administrator MFA is required");
    }
    const mfaVerifiedAt = Date.parse(String(user.mfaVerifiedAt || ""));
    if (!Number.isFinite(mfaVerifiedAt) || Date.now() - mfaVerifiedAt > getAdminStepUpWindowMinutes() * 60_000) {
      throw new AuditCsvExportAccessError("Fresh administrator MFA is required");
    }
    if (!requestedPurpose) throw new AuditCsvExportAccessError("An explicit audit export purpose is required");
    if (requestedPurpose.length > 240) throw new AuditCsvExportAccessError("Audit export purpose is too long", 400);
    if (!requestedLicenseeId) throw new AuditCsvExportAccessError("A bounded licensee scope is required");
    licenseeId = requestedLicenseeId;
    purpose = "platform-audit-csv-export";
  } else if (tenantAdminRoles.has(user.role)) {
    if (!actorLicenseeId) throw new AuditCsvExportAccessError("A tenant scope is required");
    if (requestedLicenseeId && requestedLicenseeId !== actorLicenseeId) {
      throw new AuditCsvExportAccessError("Access denied to this licensee");
    }
    licenseeId = actorLicenseeId;
  } else if (isManufacturer) {
    const linked = new Set([actorLicenseeId, ...(user.linkedLicenseeIds || [])].filter(Boolean));
    if (requestedLicenseeId && !linked.has(requestedLicenseeId)) {
      throw new AuditCsvExportAccessError("Access denied to this licensee");
    }
    licenseeId = requestedLicenseeId || actorLicenseeId;
    if (!licenseeId) throw new AuditCsvExportAccessError("A tenant scope is required");
    purpose = "manufacturer-audit-csv-export";
  } else {
    throw new AuditCsvExportAccessError("Insufficient permissions");
  }

  return {
    context: {
      userId,
      role: String(user.role),
      organizationId: user.orgId || null,
      licenseeId: licenseeId || null,
      manufacturerId: isManufacturer ? userId : null,
      authAssurance: user.authAssurance === "ADMIN_MFA" ? "mfa-verified" : "password-verified",
      requestId: normalizedRequestId,
      purpose,
    },
    isSuper,
    requestedPurpose,
  };
};

export const readAuditCsvExport = async (
  input: {
    user: AuthenticatedSessionClaims;
    filters: AuditExportFilters;
    requestId: string;
    capability: string;
  },
  options: { transactionRunner?: TransactionRunner } = {}
) => {
  if (options.transactionRunner && process.env.NODE_ENV !== "test") {
    throw new Error("Audit CSV transaction runner injection is test-only");
  }
  const boundary = buildBoundary(input.user, input.filters, input.requestId);
  return withDatabaseAuthenticatedSelection(input.user, {
    capability: input.capability,
    requestId: boundary.context.requestId,
    purpose: boundary.context.purpose,
    context: boundary.context,
  }, async (tx, context) => {
    const logs = await tx.$queryRaw<Array<{
      createdAt: Date; action: string; entityType: string; entityId: string | null;
      userId: string | null; licenseeId: string; userName: string | null;
    }>>`
      SELECT * FROM app_rls.c02_read_audit_csv(
        ${input.filters.entityType ?? null}::text, ${input.filters.entityId ?? null}::text,
        ${input.filters.action ?? null}::text, ${input.filters.limit}::integer
      )
    `;
    const userMap = new Map<string, { id: string; name: string; email: string }>();
    for (const { userId, userName } of logs) {
      if (userId && userName) userMap.set(userId, { id: userId, name: userName, email: "" });
    }
    await createAuditLogInTransaction(tx, context, {
      action: "AUDIT_CSV_EXPORT",
      entityType: "AuditLog",
      entityId: boundary.context.licenseeId || undefined,
      details: {
        purpose: boundary.requestedPurpose,
        purposeCode: boundary.context.purpose,
        requestId: boundary.context.requestId,
        rowCount: logs.length,
        filters: {
          entityType: input.filters.entityType || null,
          entityId: input.filters.entityId || null,
          action: input.filters.action || null,
        },
      },
    });
    return {
      logs,
      userMap,
      isSuper: boundary.isSuper,
    };
  }, options.transactionRunner || prisma, { isolationLevel: Prisma.TransactionIsolationLevel.RepeatableRead });
};
