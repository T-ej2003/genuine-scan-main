import { UserRole } from "@prisma/client";
import { Response } from "express";
import { AuthRequest } from "../middleware/auth";
import { DASHBOARD_ACTIVITY_READ_ACTIONS } from "../services/auditLogQueryService";
import { isManufacturerRole } from "../services/manufacturerScopeService";
import { onAuditLog } from "../services/auditService";
import { canUserReceivePrintJobEvent, onPrintJobRealtimeEvent } from "../services/printJobRealtimeService";
import { authorizeDashboardStream, canDeliverDashboardAuditDelta, getDashboardSnapshot, dashboardAuditRoutingKey, matchesDashboardAuditScope } from "../services/dashboardSnapshotService";
import { closeSseAtTokenExpiry, writeSseRealtimeEnvelope } from "../utils/realtime";

// Keep audit delivery from submitting one simultaneous transaction per stream.
// Rotate event tenants, retaining FIFO within each tenant. Routing never grants access.
type Waiter = (admitted: boolean) => void;
const waiting = new Map<unknown, Set<Waiter>>();
// Identical tabs may join a pending admission only before its live check.
// Event object identity excludes replay. Never retain a resolved authorization.
type Audit = Parameters<Parameters<typeof onAuditLog>[0]>[0];
type Admission = {
  capability: string;
  batch: Audit[];
  result: Promise<boolean | null>;
};
const printHint = Symbol("dashboard print invalidation");
// Print listeners receive one event object per publication. Keep its payload out
// of stream queues but preserve its identity for pending same-session checks.
const printInvalidations = new WeakMap<object, Audit>();
const admissions = new WeakMap<object, Map<string, Admission>>();
let queued = 0;
let checking = 0;
const statsEntities = new Set(["QRCode", "QRRange", "Batch", "PrintJob", "PrintItem", "QrAllocationRequest", "Licensee", "Manufacturer"]);

/**
 * SSE stream for dashboard updates.
 * Browser sessions use secure cookies, so EventSource connects without query tokens.
 */
export const dashboardEvents = async (req: AuthRequest, res: Response) => {
  let cleanup: (() => void) | undefined;
  try {
    if (!req.user) {
      return res.status(401).json({ success: false, error: "Not authenticated" });
    }

    // SSE headers
    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache, no-transform");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();

    let closed = false;
    let ready = false;
    let changedWhileLoading = false;
    const closeExpiry = closeSseAtTokenExpiry(req, res, "dashboard");
    const pending: Audit[] = [];
    let draining = false;
    const unavailable = () => {
      if (closed) return true;
      if (!res.writableNeedDrain && !res.writableEnded && !res.destroyed) return false;
      cleanup?.();
      if (!res.writableEnded && !res.destroyed) res.end();
      return true;
    };
    let cancelWait: (() => void) | undefined;
    const authorize = async (batch: Audit[], dequeue?: () => void) => {
      const { licenseeId } = batch[0];
      if (checking < 2) checking++;
      else {
        if (queued >= 520) {
          cleanup?.();
          res.end();
          return false;
        }
        const admitted = await new Promise<boolean>(resolve => {
          const queue = waiting.get(licenseeId) ?? new Set<Waiter>();
          queue.add(resolve);
          waiting.set(licenseeId, queue);
          queued++;
          cancelWait = () => {
            if (!queue.delete(resolve)) return;
            queued--;
            if (!queue.size) waiting.delete(licenseeId);
            resolve(false);
          };
        });
        cancelWait = undefined;
        dequeue?.();
        if (!admitted) return null;
      }
      try {
        if (unavailable()) return null;
        // Freeze this stream's same-tenant hints before checking. Later arrivals need a new check.
        if (isManufacturerRole(req.user!.role)) {
          while (pending.length && pending[0].licenseeId === licenseeId) batch.push(pending.shift()!);
        }
        return await canDeliverDashboardAuditDelta(req, licenseeId);
      } finally {
        const head = waiting.entries().next();
        if (head.done) checking--;
        else {
          const [tenant, queue] = head.value;
          const next = queue.values().next().value!;
          queue.delete(next);
          queued--;
          waiting.delete(tenant);
          if (queue.size) waiting.set(tenant, queue);
          next(true);
        }
      }
    };
    const authorized = async (batch: Audit[]) => {
      const actor = req.user!;
      if (checking < 2 || !isManufacturerRole(actor.role) || actor.sessionStage !== "ACTIVE" ||
          !actor.userId || !actor.sessionId || !req.databaseSessionCapability) return authorize(batch);

      const event = batch[0];
      const key = JSON.stringify([actor.userId, actor.sessionId, actor.role, actor.authAssurance,
        actor.licenseeId, actor.orgId, actor.scopeVersion]);
      const group = admissions.get(event) ?? new Map<string, Admission>();
      const prior = group.get(key);
      if (prior && prior.capability !== req.databaseSessionCapability) return authorize(batch);
      if (prior) {
        const allowed = await prior.result;
        if (unavailable()) return false;
        if (allowed === null) return authorize(batch); // first tab disconnected in queue
        // Consume only this tab's identical prefix frozen before admission.
        while (pending.length && pending[0] === prior.batch[batch.length]) batch.push(pending.shift()!);
        return allowed;
      }
      if (queued >= 520) return authorize(batch);
      admissions.set(event, group);
      const result = authorize(batch, () => group.delete(key));
      group.set(key, { batch, result, capability: req.databaseSessionCapability });
      return result;
    };
    const personal = (log: Audit) => Boolean(req.user?.userId && isManufacturerRole(req.user.role) &&
      log.licenseeId === req.user.licenseeId && log.userId === req.user.userId);
    const deliver = async (log: Audit) => {
      try {
        const batch = [log];
        if (!await authorized(batch) || unavailable()) return;
        if (!ready) { changedWhileLoading = true; return; }
        if (!log[printHint] && (req.user!.role === UserRole.SUPER_ADMIN || req.user!.role === UserRole.PLATFORM_SUPER_ADMIN || req.user!.role === UserRole.LICENSEE_ADMIN || req.user!.role === UserRole.ORG_ADMIN)) {
          writeSseRealtimeEnvelope(res, { channel: "dashboard", type: "audit.delta", payload: { log } });
          if (unavailable()) return;
        }
        for (const hint of batch) {
          if (unavailable()) return;
          writeSseRealtimeEnvelope(res, {
            channel: "dashboard", type: "summary.refresh",
            payload: hint[printHint] ? { reason: "print_job" } : { reason: personal(hint) ? "personal_activity" : "audit", entityType: hint.entityType, action: hint.action },
          });
        }
      } catch {
        // A single audit event must not terminate the stream.
      }
    };
    const enqueue = async (log: Audit) => {
      const tail = pending.at(-1);
      if (tail && tail.licenseeId === log.licenseeId) {
        if (tail[printHint] && log[printHint]) return;
        if (!tail[printHint] && !log[printHint] && isManufacturerRole(req.user!.role) &&
            personal(tail) === personal(log) && tail.action === log.action && tail.entityType === log.entityType) return;
      }
      if (pending.length >= 32) {
        cleanup?.();
        res.end();
        return;
      }
      pending.push(log);
      if (draining) return;
      draining = true;
      try {
        while (pending.length && !unavailable()) await deliver(pending.shift());
      } finally {
        draining = false;
      }
    };
    const offAudit = onAuditLog(async (log) => {
      if (!matchesDashboardAuditScope(req, log.licenseeId) || unavailable()) return;
      // These reads change no counters and are excluded from manufacturer activity.
      if (isManufacturerRole(req.user!.role) && DASHBOARD_ACTIVITY_READ_ACTIONS.includes(log.action)) return;
      // Mirrors Dashboard.scheduleSummaryRefresh. Personal activity can affect any entity.
      if (isManufacturerRole(req.user!.role) && !personal(log) &&
          (log.action === "EXPORT_QR_CODES" || !statsEntities.has(log.entityType))) return;
      return enqueue(log);
    }, dashboardAuditRoutingKey(req));
    const offPrintJob = onPrintJobRealtimeEvent((event) => {
      if (unavailable() || !canUserReceivePrintJobEvent(req, event) ||
          !matchesDashboardAuditScope(req, event.licenseeId)) return;
      // The Dashboard only needs an invalidation. Recheck membership at admission
      // and never retain a printing payload or forward it as an audit record.
      let hint = printInvalidations.get(event);
      if (!hint || hint.licenseeId !== event.licenseeId) {
        hint = { [printHint]: true, licenseeId: event.licenseeId };
        printInvalidations.set(event, hint);
      }
      return enqueue(hint);
    });
    let keepAlive: ReturnType<typeof setInterval> | null = null;
    cleanup = () => {
      if (closed) return;
      closed = true;
      pending.length = 0;
      cancelWait?.();
      if (keepAlive) clearInterval(keepAlive);
      closeExpiry();
      offAudit();
      offPrintJob();
    };
    (typeof res.on === "function" ? res : req).on("close", cleanup);

    if (req.query?.view === "changes") {
      await authorizeDashboardStream(req);
      if (unavailable()) return;
      writeSseRealtimeEnvelope(res, { channel: "dashboard", type: "ready", payload: {} });
    } else {
      // Send initial payload
      const initial = await getDashboardSnapshot(req);
      if (unavailable()) return;
      writeSseRealtimeEnvelope(res, {
        channel: "dashboard",
        type: "snapshot",
        payload: {
          reason: "initial",
          summary: {
            totalQRCodes: initial.totalQRCodes,
            activeLicensees: initial.activeLicensees,
            manufacturers: initial.manufacturers,
            totalBatches: initial.totalBatches,
          },
          qrStats: initial.qr,
        },
      });
    }
    ready = true;
    if (changedWhileLoading) {
      writeSseRealtimeEnvelope(res, { channel: "dashboard", type: "summary.refresh", payload: { reason: "initial_race" } });
    }

    // Keepalive ping (prevents proxies killing connection)
    keepAlive = setInterval(() => {
      if (!unavailable()) res.write(": ping\n\n");
    }, 25000);
  } catch (err) {
    cleanup?.();
    console.error("dashboardEvents error:", err);
    if (res.headersSent) return res.end();
    return res.status(500).end();
  }
};
