import { Prisma } from "@prisma/client";

import type { C03VerifiedDbContext } from "./c03ActorBoundary";

type ComplianceDb = Pick<Prisma.TransactionClient, "$queryRaw">;
type JsonRow = { result: Prisma.JsonValue };

const json = (value: unknown) => JSON.stringify(value ?? {});

const requiredObject = <T>(rows: JsonRow[], operation: string): T => {
  const result = rows[0]?.result;
  if (!result || typeof result !== "object" || Array.isArray(result)) {
    throw new Error(`${operation} returned an invalid database result`);
  }
  return result as T;
};

export type CompliancePackStart = {
  job: Record<string, any> & { id: string; licenseeId: string };
  report: Record<string, any>;
};

export const startCompliancePackJobInTransaction = async (
  tx: ComplianceDb,
  authority: C03VerifiedDbContext,
  input: { triggerType: "MANUAL" | "SCHEDULED"; from?: Date | null; to?: Date | null }
) =>
  requiredObject<CompliancePackStart>(
    await tx.$queryRaw<JsonRow[]>`
      SELECT app_rls.c03_start_compliance_pack_job(
        ${authority.databaseSessionCapability},
        ${authority.purpose},
        ${authority.requestId},
        ${authority.licenseeId},
        ${input.triggerType},
        ${input.from || null}::timestamptz,
        ${input.to || null}::timestamptz
      ) AS result
    `,
    "start compliance pack job"
  );

export const completeCompliancePackJobInTransaction = async <T>(
  tx: ComplianceDb,
  authority: C03VerifiedDbContext,
  jobId: string,
  result: Record<string, unknown>
) =>
  requiredObject<T>(
    await tx.$queryRaw<JsonRow[]>`
      SELECT app_rls.c03_complete_compliance_pack_job(
        ${authority.databaseSessionCapability}, ${authority.purpose}, ${authority.requestId},
        ${jobId}, ${json(result)}::jsonb
      ) AS result
    `,
    "complete compliance pack job"
  );

export const failCompliancePackJobInTransaction = async <T>(
  tx: ComplianceDb,
  authority: C03VerifiedDbContext,
  jobId: string,
  errorCode: string
) =>
  requiredObject<T>(
    await tx.$queryRaw<JsonRow[]>`
      SELECT app_rls.c03_fail_compliance_pack_job(
        ${authority.databaseSessionCapability}, ${authority.purpose}, ${authority.requestId},
        ${jobId}, ${errorCode}
      ) AS result
    `,
    "fail compliance pack job"
  );

export const listCompliancePackJobsInTransaction = async (
  tx: ComplianceDb,
  authority: C03VerifiedDbContext,
  input: { limit: number; offset: number }
) => requiredObject<{ jobs: Prisma.JsonObject[]; total: number }>(
  await tx.$queryRaw<JsonRow[]>`
    SELECT app_rls.c03_list_compliance_pack_jobs(
      ${authority.databaseSessionCapability}, ${authority.requestId}, ${authority.licenseeId},
      ${input.limit}::integer, ${input.offset}::integer
    ) AS result
  `,
  "list compliance pack jobs"
);

export const loadCompliancePackJobInTransaction = async <T>(
  tx: ComplianceDb,
  authority: C03VerifiedDbContext,
  jobId: string
) =>
  requiredObject<T>(
    await tx.$queryRaw<JsonRow[]>`
      SELECT app_rls.c03_get_compliance_pack_job(
        ${authority.databaseSessionCapability}, ${authority.purpose}, ${authority.requestId}, ${jobId}
      ) AS result
    `,
    "load compliance pack job"
  );

export const completeCompliancePackRebuildInTransaction = async <T>(
  tx: ComplianceDb,
  authority: C03VerifiedDbContext,
  jobId: string,
  result: Record<string, unknown>
) =>
  requiredObject<T>(
    await tx.$queryRaw<JsonRow[]>`
      SELECT app_rls.c03_complete_compliance_pack_rebuild(
        ${authority.databaseSessionCapability}, ${authority.purpose}, ${authority.requestId},
        ${jobId}, ${json(result)}::jsonb
      ) AS result
    `,
    "complete compliance pack rebuild"
  );
