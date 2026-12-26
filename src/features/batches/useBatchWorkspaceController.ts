import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { saveAs } from "file-saver";

import type { AllocationMapPayload } from "@/components/batches/BatchAllocationMapDialog";
import apiClient from "@/lib/api-client";
import { clearDashboardReadCache } from "@/lib/api/internal-client-dashboard-request-control";
import { buildStableBatchOverviewRows, type BatchListGroup } from "@/lib/batch-workspace";

import { useBatchAllocationMap } from "./hooks";
import type { AuditLogRow, BatchRow, TraceEventRow, TraceEventType } from "./types";

type ToastLike = (options: {
  title?: string;
  description?: string;
  variant?: "default" | "destructive";
}) => unknown;

type UseBatchWorkspaceControllerParams = {
  rows: BatchRow[];
  stableRows: BatchListGroup[];
  toast: ToastLike;
  isManufacturer: boolean;
  currentLicenseeScope?: string;
  manufacturerActorId?: string;
  initialTab?: "overview" | "operations" | "audit";
  onWorkspaceBatchChange?: (batch: BatchRow | null) => void;
  onWorkspaceDraftReset?: () => void;
};

const inferTraceEventTypeFromAudit = (log: AuditLogRow): TraceEventType | undefined => {
  const action = String(log.action || "").trim().toUpperCase();
  const context = String(log.details?.context || "").trim().toUpperCase();

  if (action === "ALLOCATED" || context.includes("ASSIGN_MANUFACTURER")) return "ASSIGNED";
  if (action.includes("PRINT")) return "PRINTED";
  if (action.includes("REDEEM") || action.includes("SCAN")) return "REDEEMED";
  if (action.includes("BLOCK")) return "BLOCKED";
  if (action.includes("COMMISSION")) return "COMMISSIONED";
  return undefined;
};

const normalizeAuditLogToTraceEvent = (log: AuditLogRow): TraceEventRow => ({
  id: String(log.id || `${log.createdAt}:${log.action || "AUDIT"}`).trim(),
  eventType: inferTraceEventTypeFromAudit(log),
  action: log.action,
  sourceAction: log.action || null,
  createdAt: String(log.createdAt || new Date().toISOString()),
  details: log.details || {},
  user: log.user || null,
  userId: log.userId || log.user?.id || null,
});

const HISTORY_PAGE_SIZE = 200;
const HISTORY_BATCH_SIZE = 100;
const HISTORY_BATCH_CONCURRENCY = 2;
const HISTORY_REFRESH_MS = 10 * 60_000;
const HISTORY_READ_BUDGET = 20; // Leave room in the 30/40 request actor limits for other audit and policy reads.
const historyReadTimes = { audit: [] as number[], trace: [] as number[] };
if (typeof window !== "undefined") window.addEventListener("auth:logout", () => {
  historyReadTimes.audit.length = 0;
  historyReadTimes.trace.length = 0;
});

const reserveHistoryRead = (kind: "audit" | "trace") => {
  const times = historyReadTimes[kind];
  const cutoff = Date.now() - HISTORY_REFRESH_MS;
  while (times[0] <= cutoff) times.shift();
  if (times.length >= HISTORY_READ_BUDGET) {
    throw new Error("History is incomplete because the read budget is exhausted. Try again after ten minutes.");
  }
  times.push(Date.now());
};

type HistoryPage<T> = { rows: T[]; total: number | null; headIds: string[] };

const readHistoryPages = async <T,>(
  fetchPage: (cursor?: string) => Promise<{ success: boolean; data?: unknown; error?: string; degraded?: boolean; code?: string }>,
  rowsFromPayload: (payload: unknown) => T[],
  kind: "audit" | "trace",
  previous?: HistoryPage<T>,
  isCurrent?: () => boolean
): Promise<HistoryPage<T>> => {
  const rows: T[] = [];
  const seenCursors = new Set<string>();
  let cursor: string | undefined;
  let total: number | null = null;
  let headIds: string[] = [];
  while (true) {
    if (isCurrent && !isCurrent()) throw new Error("History request was superseded");
    reserveHistoryRead(kind);
    const response = await fetchPage(cursor);
    if (isCurrent && !isCurrent()) throw new Error("History request was superseded");
    if (!response.success || response.degraded) throw new Error(response.error || "History is incomplete because the latest read was rate limited or unavailable");
    const page = rowsFromPayload(response.data);
    const payload = response.data as { total?: number | null; nextCursor?: string | null } | undefined;
    if (!cursor) {
      total = typeof payload?.total === "number" ? payload.total : payload?.nextCursor ? null : page.length;
      headIds = page.map((row) => String((row as { id?: string }).id || ""));
      if (previous && total !== null && total === previous.total &&
          headIds.length === previous.headIds.length && headIds.every((id, index) => id === previous.headIds[index])) return previous;
    }
    rows.push(...page);
    const nextCursor = payload?.nextCursor || undefined;
    if (!nextCursor) return { rows, total, headIds };
    if (seenCursors.has(nextCursor)) throw new Error("Audit history pagination did not advance");
    seenCursors.add(nextCursor);
    cursor = nextCursor;
  }
};

const traceRows = (payload: unknown): TraceEventRow[] => {
  if (Array.isArray(payload)) return payload as TraceEventRow[];
  const data = payload as { events?: TraceEventRow[]; logs?: TraceEventRow[] } | undefined;
  return data?.events || data?.logs || [];
};

const auditRows = (payload: unknown): AuditLogRow[] => {
  if (Array.isArray(payload)) return payload as AuditLogRow[];
  const data = payload as { logs?: AuditLogRow[]; data?: AuditLogRow[] } | undefined;
  return data?.logs || data?.data || [];
};

export function useBatchWorkspaceController({
  rows,
  stableRows,
  toast,
  isManufacturer,
  currentLicenseeScope,
  manufacturerActorId,
  initialTab = "overview",
  onWorkspaceBatchChange,
  onWorkspaceDraftReset,
}: UseBatchWorkspaceControllerParams) {
  const [allocationMapOpen, setAllocationMapOpen] = useState(false);
  const [allocationMapLoading, setAllocationMapLoading] = useState(false);
  const [allocationMap, setAllocationMap] = useState<AllocationMapPayload | null>(null);
  const [workspaceOpen, setWorkspaceOpen] = useState(false);
  const [workspaceActor, setWorkspaceActor] = useState<string>();
  const [workspaceTab, setWorkspaceTab] = useState<string>(initialTab);
  const [historyNextCursor, setHistoryNextCursor] = useState<string | null>(null);
  const [historyIncomplete, setHistoryIncomplete] = useState(false);
  const [workspaceBatch, setWorkspaceBatch] = useState<BatchListGroup | null>(null);
  const lastPageRows = useRef(stableRows);
  const detailedBatch = workspaceBatch && "manufacturerOperational" in workspaceBatch ? workspaceBatch : null;
  const workspaceTenant = workspaceBatch?.licensee?.id || workspaceBatch?.sourceBatchRow?.licenseeId;
  const scopeMatches = isManufacturer ? workspaceActor === manufacturerActorId
    : currentLicenseeScope === undefined || currentLicenseeScope === workspaceTenant;
  const workspaceMapQuery = useBatchAllocationMap(
    workspaceBatch?.focusBatchId,
    workspaceOpen && !isManufacturer && scopeMatches,
    workspaceTenant
  );
  const completeWorkspace = useMemo(() => {
    const map = workspaceMapQuery.data;
    if (!map?.sourceBatch) return null;
    return buildStableBatchOverviewRows([map.sourceBatch, ...map.allocations] as BatchRow[])[0] || null;
  }, [workspaceMapQuery.data]);
  const historyContext = useRef({ completeWorkspace, scopeMatches, workspaceTab });
  useLayoutEffect(() => {
    historyContext.current = { completeWorkspace, scopeMatches, workspaceTab };
  }, [completeWorkspace, scopeMatches, workspaceTab]);
  const [workspaceHistoryLogs, setWorkspaceHistoryLogs] = useState<TraceEventRow[]>([]);
  const [workspaceHistoryLoading, setWorkspaceHistoryLoading] = useState(false);
  const [workspaceHistoryError, setWorkspaceHistoryError] = useState<string | null>(null);
  const [workspaceHistoryLastUpdatedAt, setWorkspaceHistoryLastUpdatedAt] = useState<Date | null>(null);
  const historyRequest = useRef(0);
  const historyChunks = useRef(new Map<string, { traces: HistoryPage<TraceEventRow>; audits: HistoryPage<AuditLogRow> }>());
  const openWorkspaceSource = useRef<string | null>(null);
  const [exportingBatchId, setExportingBatchId] = useState<string | null>(null);

  useEffect(() => () => { historyRequest.current += 1; }, []);

  const fetchWorkspaceHistory = async (workspace: BatchListGroup, options?: { silent?: boolean; cursor?: string }) => {
    const { completeWorkspace: currentWorkspace, scopeMatches: currentScopeMatches, workspaceTab: currentTab } = historyContext.current;
    if (isManufacturer && currentTab !== "audit") return;
    const selected = !isManufacturer && currentWorkspace?.sourceBatchId === workspace.sourceBatchId
      ? currentWorkspace : isManufacturer ? workspace : null;
    if (!selected || !currentScopeMatches || openWorkspaceSource.current !== selected.sourceBatchId) return;
    if (!options?.silent && historyChunks.current.size) clearDashboardReadCache(["audit:logs:", "trace:timeline:"]);
    const request = ++historyRequest.current;
    if (!options?.silent) {
      setWorkspaceHistoryLoading(true);
    }
    setWorkspaceHistoryError(null);

    try {
      if (isManufacturer) {
        const childId = selected.allocations.find((allocation) => allocation.batchId === selected.focusBatchId)?.batchId ||
          selected.allocations[0]?.batchId || selected.focusBatchId;
        const licenseeId = selected.licensee?.id || rows.find((batch) => batch.id === childId)?.licenseeId;
        if (!childId || !licenseeId) throw new Error("The batch allocation is unavailable.");
        const response = await apiClient.getManufacturerBatchHistory(childId, licenseeId, options?.cursor);
        if (request !== historyRequest.current) return;
        if (!response.success || !response.data || !Array.isArray(response.data.events)) {
          if (response.status === 401 || response.status === 403) {
            setWorkspaceHistoryLogs([]);
            setHistoryIncomplete(false);
            setHistoryNextCursor(null);
            setWorkspaceHistoryLastUpdatedAt(null);
          }
          throw new Error(response.error || "Batch history could not be loaded.");
        }
        const page = response.data;
        setWorkspaceHistoryLogs((previous) => {
          if (!options?.cursor) return page.events;
          const seen = new Set(previous.map((event) => event.id));
          return [...previous, ...page.events.filter((event) => !seen.has(event.id))];
        });
        setHistoryIncomplete(page.incomplete);
        setHistoryNextCursor(page.nextCursor);
        setWorkspaceHistoryLastUpdatedAt(new Date());
        return;
      }
      const batchIds = Array.from(
        new Set(
          [selected.sourceBatchRow?.id || selected.sourceBatchId, ...selected.allocations.map((allocation) => allocation.batchId)]
            .map((value) => String(value || "").trim())
            .filter(Boolean)
        )
      );
      const licenseeId = selected.licensee?.id || selected.sourceBatchRow?.licenseeId;
      const staged = new Map<string, { traces: HistoryPage<TraceEventRow>; audits: HistoryPage<AuditLogRow> }>();
      const chunks = Array.from({ length: Math.ceil(batchIds.length / HISTORY_BATCH_SIZE) }, (_, index) =>
        batchIds.slice(index * HISTORY_BATCH_SIZE, (index + 1) * HISTORY_BATCH_SIZE));
      for (let index = 0; index < chunks.length; index += HISTORY_BATCH_CONCURRENCY) {
        const group = await Promise.all(chunks.slice(index, index + HISTORY_BATCH_CONCURRENCY).map(async (ids) => {
          const key = `${licenseeId}:${ids.join(",")}`;
          const previous = historyChunks.current.get(key);
          const [traces, audits] = await Promise.all([
            readHistoryPages<TraceEventRow>((cursor) => apiClient.getTraceTimeline({ batchIds: ids, limit: HISTORY_PAGE_SIZE, cursor,
              licenseeId, purpose: "batch-workspace-history-review" }), traceRows, "trace", previous?.traces, () => request === historyRequest.current),
            readHistoryPages<AuditLogRow>((cursor) => apiClient.getAuditLogs({ entityType: "Batch", entityIds: ids,
              limit: HISTORY_PAGE_SIZE, cursor, licenseeId, purpose: "batch-workspace-history-review" }), auditRows, "audit", previous?.audits, () => request === historyRequest.current),
          ]);
          return { key, traces, audits };
        }));
        if (request !== historyRequest.current) return;
        for (const { key, traces, audits } of group) staged.set(key, { traces, audits });
      }
      const merged = new Map<string, TraceEventRow>();
      for (const { traces, audits } of staged.values()) {
        for (const item of traces.rows) merged.set(String(item.id), item);
        for (const item of audits.rows) {
          const normalized = normalizeAuditLogToTraceEvent(item);
          if (!merged.has(normalized.id)) merged.set(normalized.id, normalized);
        }
      }
      historyChunks.current = staged;
      setWorkspaceHistoryLogs(
        Array.from(merged.values()).sort(
          (left, right) => new Date(right.createdAt).getTime() - new Date(left.createdAt).getTime() || right.id.localeCompare(left.id)
        )
      );
      setWorkspaceHistoryLastUpdatedAt(new Date());
    } catch (error) {
      if (request === historyRequest.current) setWorkspaceHistoryError(error instanceof Error ? error.message : "Audit history could not be loaded");
    } finally {
      if (request === historyRequest.current) setWorkspaceHistoryLoading(false);
    }
  };

  const openWorkspace = async (workspace: BatchListGroup) => {
    historyRequest.current += 1;
    openWorkspaceSource.current = workspace.sourceBatchId;
    setWorkspaceBatch(workspace);
    setWorkspaceActor(manufacturerActorId);
    setWorkspaceOpen(true);
    setWorkspaceTab(initialTab);
    setHistoryIncomplete(false);
    setHistoryNextCursor(null);
    setWorkspaceHistoryLogs([]);
    historyChunks.current.clear();
    setWorkspaceHistoryLastUpdatedAt(null);
    setWorkspaceHistoryError(null);
    onWorkspaceBatchChange?.(isManufacturer ? workspace.sourceBatchRow || null : null);
    onWorkspaceDraftReset?.();
  };

  const closeWorkspace = () => {
    historyRequest.current += 1;
    openWorkspaceSource.current = null;
    setWorkspaceOpen(false);
    setWorkspaceBatch(null);
    setHistoryIncomplete(false);
    setHistoryNextCursor(null);
    setWorkspaceHistoryLogs([]);
    historyChunks.current.clear();
    setWorkspaceHistoryLastUpdatedAt(null);
    setWorkspaceHistoryLoading(false);
    setWorkspaceHistoryError(null);
    onWorkspaceBatchChange?.(null);
    onWorkspaceDraftReset?.();
  };

  const openAllocationMap = async (batch: BatchRow) => {
    setAllocationMapOpen(true);
    setAllocationMapLoading(true);
    setAllocationMap(null);

    try {
      if (workspaceMapQuery.data && workspaceBatch?.sourceBatchId === (batch.rootBatchId || batch.parentBatchId || batch.id)) {
        setAllocationMap(workspaceMapQuery.data as AllocationMapPayload);
        return;
      }
      const response = await apiClient.getBatchAllocationMap(batch.id, batch.licenseeId);
      if (!response.success || !response.data) {
        toast({
          title: "Allocation map unavailable",
          description: response.error || "Could not load allocation details for this batch.",
          variant: "destructive",
        });
        setAllocationMapOpen(false);
        return;
      }

      setAllocationMap(response.data as AllocationMapPayload);
    } finally {
      setAllocationMapLoading(false);
    }
  };

  const closeAllocationMap = () => {
    setAllocationMapOpen(false);
    setAllocationMap(null);
    setAllocationMapLoading(false);
  };

  const openBatchContextFromAllocationMap = async (batchId: string) => {
    const targetBatchId = String(batchId || "").trim();
    const mapSnapshot = (allocationMap || {}) as AllocationMapPayload;
    const sourceBatchIdFromMap = String(mapSnapshot.sourceBatchId || mapSnapshot.sourceBatch?.id || "").trim();

    closeAllocationMap();
    if (!targetBatchId && !sourceBatchIdFromMap) return;

    const currentWorkspaceMatches =
      workspaceBatch &&
      (workspaceBatch.sourceBatchId === targetBatchId ||
        workspaceBatch.sourceBatchRow?.id === targetBatchId ||
        workspaceBatch.allocations.some((allocation) => allocation.batchId === targetBatchId));
    if (currentWorkspaceMatches) return;

    const matchWorkspaceByBatchId = (candidateId: string) =>
      stableRows.find(
        (row) =>
          row.sourceBatchId === candidateId ||
          row.sourceBatchRow?.id === candidateId ||
          row.allocations.some((allocation) => allocation.batchId === candidateId)
      ) || null;

    const matchedWorkspace =
      (targetBatchId ? matchWorkspaceByBatchId(targetBatchId) : null) ||
      (sourceBatchIdFromMap ? matchWorkspaceByBatchId(sourceBatchIdFromMap) : null);

    if (matchedWorkspace) {
      await openWorkspace(matchedWorkspace);
      return;
    }

    const fallbackRow =
      (targetBatchId ? rows.find((row) => row.id === targetBatchId) : undefined) ||
      (sourceBatchIdFromMap ? rows.find((row) => row.id === sourceBatchIdFromMap) : undefined);

    if (fallbackRow) {
      onWorkspaceBatchChange?.(fallbackRow);
    }
  };

  useEffect(() => {
    if (!workspaceOpen || isManufacturer || !scopeMatches || !completeWorkspace) return;
    onWorkspaceBatchChange?.(completeWorkspace.sourceBatchRow || null);
    void fetchWorkspaceHistory(completeWorkspace);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [completeWorkspace, isManufacturer, scopeMatches, workspaceOpen]);

  useEffect(() => {
    if (workspaceOpen && !scopeMatches) closeWorkspace();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [currentLicenseeScope, scopeMatches]);

  useEffect(() => {
    if (!isManufacturer || !workspaceOpen || !workspaceBatch || !scopeMatches || workspaceTab !== "audit") return;
    void fetchWorkspaceHistory(workspaceBatch);
    return () => { historyRequest.current += 1; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isManufacturer, workspaceOpen, workspaceBatch, workspaceTab, scopeMatches]);

  useEffect(() => {
    const currentWorkspace = isManufacturer ? detailedBatch : completeWorkspace;
    if (!workspaceOpen || !currentWorkspace || (isManufacturer && workspaceTab !== "audit")) return;
    const timer = window.setInterval(() => {
      void fetchWorkspaceHistory(currentWorkspace, { silent: true });
    }, HISTORY_REFRESH_MS);

    return () => window.clearInterval(timer);
  }, [completeWorkspace, isManufacturer, workspaceBatch, workspaceOpen, workspaceTab]);

  useEffect(() => {
    if (lastPageRows.current === stableRows) return;
    lastPageRows.current = stableRows;
    if (!workspaceOpen || !workspaceBatch) return;
    const refreshed = stableRows.find((row) => row.sourceBatchId === workspaceBatch.sourceBatchId) || null;
    if (!refreshed) {
      if (!isManufacturer) {
        void workspaceMapQuery.refetch();
        return;
      }
      closeWorkspace();
      return;
    }

    if (isManufacturer) {
      setWorkspaceBatch(refreshed);
      onWorkspaceBatchChange?.(refreshed.sourceBatchRow || null);
    } else {
      void workspaceMapQuery.refetch();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stableRows, workspaceOpen]);

  const downloadAuditPackage = async (batch: BatchRow) => {
    if (exportingBatchId) return;
    setExportingBatchId(batch.id);
    try {
      const blob = await apiClient.exportBatchAuditPackage(batch.id);
      saveAs(blob, `batch-${batch.id}-audit-package.zip`);
      toast({
        title: "Audit package downloaded",
        description: "The package includes the manifest, event chain, and signatures.",
      });
    } catch (error) {
      toast({
        title: "Audit package failed",
        description: error instanceof Error ? error.message : "Could not download the package.",
        variant: "destructive",
      });
    } finally {
      setExportingBatchId(null);
    }
  };

  return {
    allocationMapOpen,
    allocationMapLoading,
    allocationMap,
    workspaceOpen,
    workspaceBatch: scopeMatches ? (isManufacturer ? detailedBatch : completeWorkspace) : null,
    workspaceLoading: !isManufacturer && workspaceOpen && workspaceMapQuery.isPending,
    workspaceError: !isManufacturer && workspaceOpen ? workspaceMapQuery.error?.message || null : null,
    workspaceHistoryLogs,
    workspaceHistoryLoading,
    workspaceHistoryError,
    workspaceHistoryLastUpdatedAt,
    workspaceTab,
    setWorkspaceTab,
    historyIncomplete,
    historyNextCursor,
    exportingBatchId,
    setWorkspaceOpen,
    setAllocationMapOpen,
    openWorkspace,
    closeWorkspace,
    fetchWorkspaceHistory,
    openAllocationMap,
    closeAllocationMap,
    openBatchContextFromAllocationMap,
    downloadAuditPackage,
  };
}

export type BatchWorkspaceController = ReturnType<typeof useBatchWorkspaceController>;
