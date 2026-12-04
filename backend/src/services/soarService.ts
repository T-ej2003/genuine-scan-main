import { Prisma } from "@prisma/client";

import { c03CanonicalDbContext, type C03VerifiedDbContext } from "../rls-waves/session-c/c03/c03ActorBoundary";
import { planIrAutoContainmentInTransaction } from "../rls-waves/session-c/c03/c03IncidentRepository";
import { createAuditLogInTransaction } from "./auditService";

const parseIntEnv = (key: string, fallback: number, min: number, max: number) => {
  const raw = Number(String(process.env[key] || "").trim());
  if (!Number.isFinite(raw)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(raw)));
};

const parseBool = (key: string, fallback: boolean) => {
  const raw = String(process.env[key] || "").trim().toLowerCase();
  if (!raw) return fallback;
  return ["1", "true", "yes", "on"].includes(raw);
};

export const runIncidentAutoContainment = async (input: {
  incidentId: string;
  tx: Prisma.TransactionClient;
  actor: C03VerifiedDbContext;
  ipAddress?: string | null;
  apply: (action: { action: string; reason: string }) => Promise<void>;
}) => {
  if (!parseBool("SOAR_AUTO_CONTAINMENT_ENABLED", true)) return;
  const { incidentId, tx, actor } = input;
  const plan = await planIrAutoContainmentInTransaction(tx, incidentId, {
    lookbackHours: parseIntEnv("SOAR_LOOKBACK_HOURS", 24, 1, 168),
    batchThreshold: parseIntEnv("SOAR_BATCH_SUSPEND_THRESHOLD", 3, 2, 20),
    orgThreshold: parseIntEnv("SOAR_ORG_SUSPEND_THRESHOLD", 10, 3, 100),
    allowOrg: parseBool("SOAR_ALLOW_ORG_SUSPEND", false),
  });

  for (const action of plan.actions) {
    await tx.$queryRaw`SELECT set_config('app.licensee_id','',true)`;
    await input.apply(action);
  }
  if (plan.actions.length) {
    await createAuditLogInTransaction(tx, c03CanonicalDbContext({ ...actor, licenseeId: plan.licenseeId }, true), {
      action: "SOAR_AUTO_CONTAINMENT_APPLIED", entityType: "Incident", entityId: incidentId, ipAddress: input.ipAddress ?? undefined,
      details: { trigger: "IR_CREATE", severity: plan.severity, applied: plan.actions },
    });
  }
};
