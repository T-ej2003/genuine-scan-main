import prisma from "../config/database";
import { Prisma } from "@prisma/client";
import { createTraceEventFromAuditLog } from "./traceEventService";
import { hashIp, normalizeUserAgent } from "../utils/security";
import { queueSecurityEvent } from "./siemOutboxService";
import { appendForensicChainFromAuditLog } from "./forensicChainService";
import { getRedisClient, getRedisInstanceId, publishRedisJson, subscribeRedisJson } from "./redisService";
import { bumpCacheNamespaceVersion } from "./versionedCacheService";
import { buildDateCursorWhere, encodeDateCursor } from "../utils/cursorPagination";
import { queueAuditLogOutbox } from "./auditLogOutboxService";
import { CanonicalDbContext, validateCanonicalDbContext } from "../lib/canonicalDbContext";

export interface AuditLogInput {
  userId?: string;
  orgId?: string;
  licenseeId?: string;
  action: string;
  entityType: string;
  entityId?: string;
  details?: any;
  ipAddress?: string;
  ipHash?: string;
  userAgent?: string;
}

export type TransactionalAuditLogInput = Omit<AuditLogInput, "userId" | "orgId" | "licenseeId">;

type Listener = (log: any) => void;

// Retain IDs once per process, never the event payload or a subscriber reference.
const listeners = new Map<string, Map<number, Listener>>();
let subscriptionId = 0;
const delivered = new Map<string, { through: number; expires: number }>();
const AUDIT_LOG_CHANNEL = "mscqr:realtime:audit-log";
let auditChannelReady = false;
export const onAuditLog = (cb: Listener, licenseeId?: string | null) => {
  if (!auditChannelReady) {
    auditChannelReady = true;
    void subscribeRedisJson(AUDIT_LOG_CHANNEL, (payload) => {
      if (!payload || payload.origin === getRedisInstanceId()) return;
      if (typeof payload.log?.id !== "string" || !payload.log.id.trim()) {
        console.warn("Audit stream received an invalid audit ID");
        return;
      }
      emitAuditLog(payload.log);
    });
  }
  const key = licenseeId?.trim().toLowerCase() || "";
  const bucket = listenerBucket(key);
  const id = ++subscriptionId;
  bucket.set(id, cb);
  return () => {
    if (!bucket.delete(id)) return false;
    if (!bucket.size) listeners.delete(key);
    if (!listeners.size) delivered.clear();
    return true;
  };
};

// Outbox consumption already inserts the audit row; these actions have no trace
// or forensic mapping. Delivery retries reuse the durable audit ID.
export const publishAuditedEventProjection = async (log: any) => {
  const allocation = ["CREATE_QR_ALLOCATION_REQUEST", "REJECT_QR_ALLOCATION_REQUEST"].includes(log.action)
    && log.entityType === "QrAllocationRequest" && Boolean(log.licenseeId);
  const supportReport = ["SUPPORT_ISSUE_REPORTED", "SUPPORT_ISSUE_RESPONDED"].includes(log.action) && log.entityType === "SupportIssueReport";
  if ((!allocation && !supportReport) || !log.id || !log.userId || !log.entityId) {
    throw new Error("AUDIT_PROJECTION_INVALID");
  }
  if (allocation) {
    await Promise.all(["dashboard-snapshot", "attention-queue", "qr-batches", "print-jobs"]
      .map(bumpCacheNamespaceVersion));
  }
  if (!await publishRedisJson(AUDIT_LOG_CHANNEL, { origin: getRedisInstanceId(), log })) {
    throw new Error("AUDIT_PROJECTION_REDIS_UNAVAILABLE");
  }
  emitAuditLog(log);
};

export const publishCommittedQrAuditEvent = async (log: any) => {
  if (!log.id || !log.userId || !log.licenseeId || !["QRRange", "QRCode", "Batch", "QrAllocationRequest"].includes(log.entityType)) {
    throw new Error("QR_AUDIT_PROJECTION_INVALID");
  }
  const redis = await getRedisClient();
  if (!redis) throw new Error("QR_AUDIT_PROJECTION_REDIS_UNAVAILABLE");
  // One Redis operation makes retries safe even when SIEM delivery is delayed or uncertain.
  const applied = await redis.eval(`
    for i = 2, #KEYS do
      local version = redis.call('GET', KEYS[i])
      if version and not string.match(version, '^%d+$') then return redis.error_reply('QR_AUDIT_CACHE_VERSION_INVALID') end
    end
    if not redis.call('SET', KEYS[1], '1', 'NX', 'PX', ARGV[1]) then return 0 end
    for i = 2, #KEYS do redis.call('INCR', KEYS[i]) end
    redis.call('PUBLISH', ARGV[2], ARGV[3])
    return 1
  `, 5, `audit:projection:${log.id}`,
  ...["dashboard-snapshot", "attention-queue", "qr-batches", "print-jobs"].map((name) => `cache:${name}:version`),
  172_800_000, AUDIT_LOG_CHANNEL, JSON.stringify({ origin: getRedisInstanceId(), log }));
  if (applied !== 0 && applied !== 1) throw new Error("QR_AUDIT_PROJECTION_REDIS_INVALID");
  emitAuditLog(log);
};

const resolveOrgId = async (input: { orgId?: string; licenseeId?: string }) => {
  const explicitOrgId = String(input.orgId || "").trim();
  if (explicitOrgId) return explicitOrgId;

  const licenseeId = String(input.licenseeId || "").trim();
  if (!licenseeId) return undefined;

  const licensee = await prisma.licensee.findUnique({
    where: { id: licenseeId },
    select: { orgId: true },
  });
  const derived = String(licensee?.orgId || "").trim();
  return derived || undefined;
};

const resolveAuditPayload = async (data: AuditLogInput) => {
  const storeRawIp = ["1", "true", "yes", "on"].includes(String(process.env.AUDIT_LOG_STORE_RAW_IP || "").trim().toLowerCase());
  const resolvedOrgId = await resolveOrgId({ orgId: data.orgId, licenseeId: data.licenseeId });
  const resolvedIpHash = data.ipHash ?? hashIp(data.ipAddress);
  const resolvedUserAgent = normalizeUserAgent(data.userAgent);

  return {
    ...data,
    orgId: resolvedOrgId,
    ipHash: resolvedIpHash || undefined,
    userAgent: resolvedUserAgent || undefined,
    ipAddress: storeRawIp ? data.ipAddress : undefined,
  } as any;
};

export const createAuditLogInTransaction = async (
  tx: Prisma.TransactionClient,
  inputContext: CanonicalDbContext,
  data: TransactionalAuditLogInput
) => {
  const context = validateCanonicalDbContext(inputContext);
  const action = String(data.action || "").trim();
  const entityType = String(data.entityType || "").trim();
  if (!action || !entityType) throw new Error("Transactional audit log requires action and entityType");

  const storeRawIp = ["1", "true", "yes", "on"].includes(
    String(process.env.AUDIT_LOG_STORE_RAW_IP || "").trim().toLowerCase()
  );
  const [{ createdAt }] = await tx.$queryRaw<Array<{ createdAt: Date }>>`
    SELECT transaction_timestamp() AS "createdAt"
  `;
  const payload = {
    userId: context.userId,
    orgId: context.organizationId || null,
    licenseeId: context.licenseeId || null,
    action,
    entityType,
    entityId: data.entityId || null,
    details: data.details ?? null,
    ipAddress: storeRawIp ? data.ipAddress || null : null,
    ipHash: (data.ipHash ?? hashIp(data.ipAddress)) || null,
    userAgent: normalizeUserAgent(data.userAgent) || null,
    createdAt,
  };
  const outboxId = await queueAuditLogOutbox(payload, undefined, tx, {
    requestId: context.requestId,
    organizationId: context.organizationId,
    licenseeId: context.licenseeId,
    manufacturerId: context.manufacturerId,
    initiatingUserId: context.userId,
    initiatingActorRoleSnapshot: context.role,
  });
  return { ...payload, id: outboxId };
};

export const createAuditLog = async (data: AuditLogInput) => {
  const payload = await resolveAuditPayload(data);
  let log;
  try {
    log = await prisma.auditLog.create({ data: payload });
  } catch (error) {
    // Graceful fallback: never let audit FK inconsistency break business requests.
    if (
      error instanceof Prisma.PrismaClientKnownRequestError &&
      error.code === "P2003" &&
      String(error.message || "").includes("AuditLog_orgId_fkey")
    ) {
      const retryPayload = { ...payload, orgId: undefined };
      log = await prisma.auditLog.create({ data: retryPayload });
    } else {
      throw error;
    }
  }
  try {
    await createTraceEventFromAuditLog({
      id: log.id,
      action: log.action,
      entityType: log.entityType,
      entityId: log.entityId,
      userId: log.userId,
      licenseeId: log.licenseeId,
      details: log.details,
      createdAt: log.createdAt,
    });
  } catch (e) {
    // audit log creation should not fail if trace projection fails
    console.error("createTraceEventFromAuditLog failed:", e);
  }
  try {
    await appendForensicChainFromAuditLog({
      id: log.id,
      action: log.action,
      entityType: log.entityType,
      entityId: log.entityId,
      userId: log.userId,
      orgId: log.orgId,
      licenseeId: log.licenseeId,
      details: log.details,
      createdAt: log.createdAt,
    });
  } catch (e) {
    // forensic projection is best-effort and must not fail request path
    console.error("appendForensicChainFromAuditLog failed:", e);
  }
  emitAuditLog(log);
  void publishRedisJson(AUDIT_LOG_CHANNEL, {
    origin: getRedisInstanceId(),
    log,
  }).catch(() => undefined);
  void Promise.allSettled([
    bumpCacheNamespaceVersion("dashboard-snapshot"),
    bumpCacheNamespaceVersion("attention-queue"),
    bumpCacheNamespaceVersion("qr-batches"),
    bumpCacheNamespaceVersion("print-jobs"),
  ]).catch(() => undefined);
  await queueSecurityEvent("AUDIT_LOG", {
    id: log.id,
    action: log.action,
    entityType: log.entityType,
    entityId: log.entityId,
    userId: log.userId,
    orgId: log.orgId,
    licenseeId: log.licenseeId,
    details: log.details ?? null,
    createdAt: log.createdAt instanceof Date ? log.createdAt.toISOString() : String(log.createdAt || ""),
  });
  return log;
};

export const createAuditLogSafely = async (data: AuditLogInput) => {
  const payload = await resolveAuditPayload(data);

  try {
    const log = await createAuditLog(payload);
    return {
      log,
      persisted: true,
      queued: false,
      outboxId: null as string | null,
    };
  } catch (error) {
    const outboxId = await queueAuditLogOutbox(payload, error);
    return {
      log: null,
      persisted: false,
      queued: Boolean(outboxId),
      outboxId,
      errorMessage: error instanceof Error ? error.message : String(error),
    };
  }
};

export const getAuditLogs = async (opts: {
  userId?: string;
  entityType?: string;
  entityId?: string;
  action?: string;
  excludeActions?: string[];
  licenseeId?: string;
  userIds?: string[];
  limit: number;
  offset: number;
  cursor?: string | null;
}) => {
  const where: any = {};
  if (opts.userId) where.userId = opts.userId;
  if (opts.entityType) where.entityType = opts.entityType;
  if (opts.entityId) where.entityId = opts.entityId;
  if (opts.action) where.action = opts.action;
  if (opts.excludeActions?.length) {
    where.action = opts.action
      ? opts.action
      : {
          notIn: opts.excludeActions,
        };
  }
  if (opts.userIds && opts.userIds.length) {
    const or: any[] = [{ userId: { in: opts.userIds } }];
    if (opts.licenseeId) or.push({ licenseeId: opts.licenseeId });
    where.OR = or;
  } else if (opts.licenseeId) {
    where.licenseeId = opts.licenseeId;
  }

  const cursorWhere = buildDateCursorWhere({
    cursor: opts.cursor,
    createdAtField: "createdAt",
    idField: "id",
  });
  if (cursorWhere) {
    where.AND = [...(Array.isArray(where.AND) ? where.AND : []), cursorWhere];
  }

  const [logs, total] = await Promise.all([
    prisma.auditLog.findMany({
      where,
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: opts.limit,
      skip: opts.cursor ? 0 : opts.offset,
    }),
    opts.cursor ? Promise.resolve<number | null>(null) : prisma.auditLog.count({ where }),
  ]);

  const nextCursor = logs.length === opts.limit ? encodeDateCursor(logs[logs.length - 1]) : null;
  return { logs, total, nextCursor };
};

function listenerBucket(key: string) {
  const bucket = listeners.get(key) ?? new Map<number, Listener>();
  listeners.set(key, bucket);
  return bucket;
}

function* matchingListeners(licenseeId: unknown) {
  const all = listeners.get("");
  if (all) yield* all;
  const key = typeof licenseeId === "string" ? licenseeId.trim().toLowerCase() : "";
  const scoped = key && listeners.get(key);
  if (scoped) yield* scoped;
}

function emitAuditLog(log: any) {
  if (!listeners.size) return;
  const now = Date.now();
  for (const [id, entry] of delivered) {
    if (entry.expires > now) break;
    delivered.delete(id);
  }
  const previous = delivered.get(log.id)?.through ?? 0;
  const through = subscriptionId;
  if (previous === through) return;
  // Renew only when a new subscriber can see this durable ID.
  delivered.delete(log.id);
  delivered.set(log.id, { through, expires: now + 172_800_000 });
  for (const [id, cb] of matchingListeners(log.licenseeId)) {
    if (id <= previous || id > through) continue;
    try {
      const result: unknown = cb(log);
      if (result instanceof Promise) void result.catch(() => console.warn("Audit stream listener failed"));
    } catch {
      console.warn("Audit stream listener failed");
    }
  }
}
