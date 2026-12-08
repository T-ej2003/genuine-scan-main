import { PrintingRecoveryLink } from "@/components/printing/PrintingRecoveryLink";
import { useEffect, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router";

import { BatchAllocationMapDialog } from "@/components/batches/BatchAllocationMapDialog";
import { LicenseeBatchWorkspaceDialog } from "@/components/batches/LicenseeBatchWorkspaceDialog";
import { OperationProgressDialog } from "@/components/feedback/OperationProgressDialog";
import { PrintProgressDialog } from "@/components/printing/PrintProgressDialog";
import { DashboardLayout } from "@/components/layout/DashboardLayout";
import { useAuth } from "@/contexts/AuthContext";
import { useBatchPrintWorkflow } from "@/features/batches/useBatchPrintWorkflow";
import { useBatchOperationsController } from "@/features/batches/useBatchOperationsController";
import { useBatchWorkspaceController } from "@/features/batches/useBatchWorkspaceController";
import {
  BatchPrintJobDialog,
  DeleteBatchDialog,
  RenameBatchDialog,
} from "@/features/batches/components/BatchDialogs";
import { BatchesWorkspaceTable } from "@/features/batches/components/BatchesWorkspaceTable";
import { useOperationProgress } from "@/hooks/useOperationProgress";
import { useToast } from "@/hooks/use-toast";
import { APP_PATHS } from "@/app/route-metadata";
import { usePrintJobs } from "@/features/printing/hooks";
import apiClient from "@/lib/api-client";
import { queryClient } from "@/lib/query-client";
import { queryKeys } from "@/lib/query-keys";
import type { PrintJobRow } from "@/features/batches/types";
import { licenseeSummarySchema } from "../../../shared/contracts/runtime/common";

type ManufacturerRecoveryContext = {
  printJobId: string;
  jobNumber?: string | null;
  rangeLabel?: string | null;
};

const formatRecoveryRange = (job: PrintJobRow) => {
  const range = job.session?.recoveryRange || job.session?.pendingRange || null;
  const start = String(range?.startCode || job.session?.nextPrintableIndex || "").trim();
  const end = String(range?.endCode || start || "").trim();
  if (!start && !end) return null;
  if (!end || start === end) return `Recovery label ${start}`;
  return `Recovery labels ${start} to ${end}`;
};

export default function BatchesPage() {
  const { toast } = useToast();
  const { user } = useAuth();
  const progress = useOperationProgress();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const [licenseeOptions, setLicenseeOptions] = useState<Array<{ id: string; name: string }>>([]);
  const selectedLicenseeId = searchParams.get("licenseeId") || "";
  useEffect(() => {
    if (user?.role !== "super_admin") return;
    let active = true;
    void apiClient.getLicensees().then((response) => {
      const parsed = licenseeSummarySchema.pick({ id: true, name: true }).array().safeParse(response.data);
      if (active && response.success && parsed.success) setLicenseeOptions(parsed.data);
    }).catch(() => { if (active) setLicenseeOptions([]); });
    return () => { active = false; };
  }, [user?.role]);

  const role = user?.role;
  const canDelete = role === "super_admin" || role === "licensee_admin";
  const canAssignManufacturer = role === "licensee_admin";
  const canRequestReissue = role === "super_admin" || role === "licensee_admin" || role === "manufacturer";
  const isManufacturer = role === "manufacturer";
  const [reissueReason, setReissueReason] = useState("");
  const [reissuingJobId, setReissuingJobId] = useState<string | null>(null);
  const [reissueRequests, setReissueRequests] = useState<any[]>([]);
  const [reissueRequestsLoading, setReissueRequestsLoading] = useState(false);
  const [reissueDecisionNote, setReissueDecisionNote] = useState("");
  const [decidingReissueRequestId, setDecidingReissueRequestId] = useState<string | null>(null);
  const [printingReissueRequestId, setPrintingReissueRequestId] = useState<string | null>(null);
  const [reissuePrintRecoveryById, setReissuePrintRecoveryById] = useState<Record<string, string>>({});
  const [manufacturerRecoveryContext, setManufacturerRecoveryContext] = useState<ManufacturerRecoveryContext | null>(null);
  const openedDeepLinkRef = useRef("");

  const operations = useBatchOperationsController({
    role,
    userLicenseeId: user?.licenseeId,
    selectedLicenseeId,
    searchParams,
    canAssignManufacturer,
    canDelete,
    progress,
    toast,
  });

  const requestedTab = searchParams.get("tab");
  const initialWorkspaceTab = requestedTab === "audit" ? "audit" : requestedTab === "reissue" ? "operations" : "overview";
  const workspace = useBatchWorkspaceController({
    initialTab: initialWorkspaceTab,
    manufacturerActorId: isManufacturer ? user?.id : undefined,
    rows: operations.rows,
    stableRows: operations.stableRows,
    isManufacturer,
    currentLicenseeScope: role === "super_admin" ? selectedLicenseeId : user?.licenseeId,
    toast,
    onWorkspaceBatchChange: operations.setAssignBatch,
    onWorkspaceDraftReset: operations.resetAssignDraft,
  });

  const [reviewAllocationId, setReviewAllocationId] = useState<string>();
  const reviewAllocations = role === "licensee_admin" ? workspace.workspaceBatch?.allocations : undefined;
  const reviewAllocation = reviewAllocations?.find((allocation) => allocation.batchId === reviewAllocationId) || reviewAllocations?.[0];
  const workspacePrintJobsBatchId = isManufacturer
    ? workspace.workspaceBatch?.focusBatchId || workspace.workspaceBatch?.allocations[0]?.batchId
    : reviewAllocation?.batchId || workspace.workspaceBatch?.sourceBatchRow?.id;
  const workspacePrintJobsQuery = usePrintJobs(
    workspacePrintJobsBatchId,
    12,
    workspace.workspaceOpen && canRequestReissue && Boolean(workspacePrintJobsBatchId)
  );

  const printWorkflow = useBatchPrintWorkflow({
    isManufacturer,
    userId: user?.id,
    toast,
    getAvailableInventory: operations.getAvailableInventory,
    onBatchesChanged: operations.fetchBatches,
    onPrintRunConflict: (jobId) => {
      if (!workspace.workspaceOpen || !canRequestReissue) return;
      queryClient.setQueryData<PrintJobRow[]>(queryKeys.printing.jobs(workspacePrintJobsBatchId, 12), (jobs) =>
        jobs?.map((job) => job.id === jobId && job.runSummary
          ? { ...job, runSummary: { ...job.runSummary, allowedActions: [] } }
          : job));
      return workspacePrintJobsQuery.refetch();
    },
  });
  const securePrinterReady = Boolean(printWorkflow.dialogProps.securePrintReadiness?.ready);

  const fetchReissueRequests = async (options?: { force?: boolean }) => {
    if (!canRequestReissue) return;
    setReissueRequestsLoading(true);
    try {
      const response = await apiClient.listPrintReissueRequests({
        status: isManufacturer ? undefined : "PENDING",
        limit: 25,
        force: Boolean(options?.force),
      });
      setReissueRequests(response.success && Array.isArray(response.data) ? response.data : []);
    } finally {
      setReissueRequestsLoading(false);
    }
  };

  useEffect(() => {
    if (!workspace.workspaceOpen || !canRequestReissue) return;
    void fetchReissueRequests({ force: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [workspace.workspaceOpen, canRequestReissue, role]);

  const requestPrintJobReissue = async (jobId: string) => {
    const reason = reissueReason.trim();
    if (!reason) {
      toast({
        title: "Reason required",
        description: "Enter a clear authorization reason before creating a controlled reissue.",
        variant: "destructive",
      });
      return;
    }

    setReissuingJobId(jobId);
    try {
      const response =
        role === "super_admin"
          ? await apiClient.requestPrintJobReissue(jobId, { reason })
          : await apiClient.createPrintReissueRequest(jobId, { reason });
      if (!response.success) {
        toast({
          title: "Reissue not submitted",
          description: response.error || "MSCQR could not submit the replacement label request.",
          variant: "destructive",
        });
        return;
      }

      setReissueReason("");
      toast({
        title: role === "super_admin" ? "Reissue authorized" : "Reissue request submitted",
        description:
          role === "super_admin"
            ? "A controlled replacement print job was created and added to the audit trail."
            : "The request is waiting for the required approval before replacement labels can be printed.",
      });

      await Promise.allSettled([
        fetchReissueRequests({ force: true }),
        workspacePrintJobsQuery.refetch(),
        operations.fetchBatches(),
        workspace.workspaceBatch ? workspace.fetchWorkspaceHistory(workspace.workspaceBatch) : Promise.resolve(),
      ]);
    } finally {
      setReissuingJobId(null);
    }
  };

  const decideReissueRequest = async (requestId: string, decision: "approve" | "reject") => {
    const decisionNote = reissueDecisionNote.trim();
    if (decisionNote.length < 8) {
      toast({
        title: "Decision note required",
        description: "Enter a clear approval or rejection note for the audit trail.",
        variant: "destructive",
      });
      return;
    }
    setDecidingReissueRequestId(requestId);
    try {
      const response = await apiClient.decidePrintReissueRequest(requestId, decision, decisionNote);
      if (!response.success) {
        toast({
          title: "Review not saved",
          description: response.error || "MSCQR could not update the reissue request.",
          variant: "destructive",
        });
        return;
      }
      setReissueDecisionNote("");
      const forwardedToSuperAdmin = response.data?.request?.targetApproverRole === "SUPER_ADMIN" && response.data?.request?.status === "PENDING";
      toast({
        title: decision === "approve" ? (forwardedToSuperAdmin ? "Forwarded to super admin" : "Reissue approved") : "Reissue rejected",
        description:
          decision === "approve"
            ? forwardedToSuperAdmin
              ? "MSCQR recorded your review and forwarded the replacement request for final approval."
              : "Reissue is approved. Printing still requires eligible original labels and a verified printer."
            : "MSCQR recorded the rejection and notified the requester.",
      });
      await Promise.allSettled([fetchReissueRequests({ force: true }), workspacePrintJobsQuery.refetch(), operations.fetchBatches()]);
    } finally {
      setDecidingReissueRequestId(null);
    }
  };

  useEffect(() => {
    const targetBatchId = String(searchParams.get("batchId") || "").trim();
    const targetReissueRequestId = String(searchParams.get("reissueRequestId") || "").trim();
    if (!targetBatchId || operations.loading || operations.stableRows.length === 0) return;

    const deepLinkKey = `${targetBatchId}:${searchParams.get("tab") || ""}:${targetReissueRequestId}`;
    if (openedDeepLinkRef.current === deepLinkKey) return;

    const matchedWorkspace =
      operations.stableRows.find(
        (row) =>
          row.sourceBatchId === targetBatchId ||
          row.sourceBatchRow?.id === targetBatchId ||
          row.allocations.some((allocation) => allocation.batchId === targetBatchId)
      ) || null;

    openedDeepLinkRef.current = deepLinkKey;
    if (!matchedWorkspace) {
      toast({
        title: "Item unavailable",
        description: "This item is unavailable or outside your access scope.",
        variant: "destructive",
      });
      return;
    }

    void workspace.openWorkspace(matchedWorkspace);
    if (targetReissueRequestId) void fetchReissueRequests({ force: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [operations.loading, operations.stableRows, searchParams]);

  const printApprovedReissueRequest = async (requestId: string) => {
    setPrintingReissueRequestId(requestId);
    try {
      const response = await apiClient.printApprovedReissueRequest(requestId);
      if (!response.success) {
        const code = String(response.errorCode || response.code || "").toUpperCase();
        const stalePrinter = code === "PRINTER_ATTESTATION_STALE" || code === "MISSING_PRINTER_SESSION";
        const message = stalePrinter
          ? "Printer verification expired. Refresh printer helper before printing."
          : response.error || "Replacement labels could not be printed.";
        if (stalePrinter) {
          setReissuePrintRecoveryById((current) => ({ ...current, [requestId]: message }));
        }
        toast({
          title: stalePrinter ? "Refresh printer helper" : "Replacement print not started",
          description: message,
          variant: "destructive",
        });
        return;
      }

      const replacementPrintJobId = response.data?.result?.replacementPrintJobId;
      if (replacementPrintJobId) {
        printWorkflow.dialogProps.onOpenExistingPrintProgress?.(
          replacementPrintJobId,
          "Replacement labels queued. Waiting for connector confirmation."
        );
      }
      setReissuePrintRecoveryById((current) => {
        const next = { ...current };
        delete next[requestId];
        return next;
      });
      toast({
        title: "Replacement print started",
        description: "MSCQR created the replacement print job. Physical confirmation still comes from the connector.",
      });
      await Promise.allSettled([fetchReissueRequests({ force: true }), workspacePrintJobsQuery.refetch(), operations.fetchBatches()]);
    } finally {
      setPrintingReissueRequestId(null);
    }
  };

  const continuePrintRecovery = (job: PrintJobRow) => {
    if (!securePrinterReady) {
      toast({
        title: "Refresh printer helper",
        description: "Refresh printer helper before starting this print run.",
        variant: "destructive",
      });
      return;
    }
    const targetBatchId = String(job.batch?.id || workspace.workspaceBatch?.focusBatchId || "").trim();
    const batch =
      operations.rows.find((row) => row.id === targetBatchId) ||
      operations.rows.find((row) => row.id === workspace.workspaceBatch?.focusBatchId) ||
      null;
    if (!batch) {
      toast({
        title: "Recovery unavailable",
        description: "Refresh batches, then reopen this recovery run.",
        variant: "destructive",
      });
      return;
    }
    setManufacturerRecoveryContext({
      printJobId: job.id,
      jobNumber: job.jobNumber || null,
      rangeLabel: formatRecoveryRange(job),
    });
    printWorkflow.openPrintPack(batch);
    toast({
      title: "Recovery print ready",
      description: "MSCQR will continue from the pending recovery labels. It will not mark labels printed from the browser.",
    });
  };

  return (
    <DashboardLayout>
      {isManufacturer && <PrintingRecoveryLink />}
      {role === "super_admin" && <label className="mb-4 block">
        Brand scope
        <select className="ml-3 rounded border p-2" value={selectedLicenseeId} onChange={(event) => {
          const next = new URLSearchParams(searchParams);
          if (event.target.value) next.set("licenseeId", event.target.value); else next.delete("licenseeId");
          workspace.closeWorkspace();
          setSearchParams(next);
        }}>
          <option value="">Select a brand</option>
          {licenseeOptions.map((licensee) => <option key={licensee.id} value={licensee.id}>{licensee.name}</option>)}
        </select>
      </label>}
      <nav aria-label="Batch pages" className="flex items-center gap-3 text-sm">
        <button type="button" disabled={operations.loading || operations.batchOffset === 0} onClick={() => {
          workspace.closeWorkspace();
          operations.setBatchOffset(operations.batchOffset - operations.batchPageSize);
        }}>Previous page</button>
        <span>Page {Math.floor(operations.batchOffset / operations.batchPageSize) + 1}
          {operations.batchTotal !== undefined ? ` · ${operations.batchTotal} batches` : ""}. Filters and summaries apply to this page.</span>
        <button type="button" disabled={operations.loading || operations.batchTotal === undefined || operations.batchOffset + operations.batchPageSize >= operations.batchTotal} onClick={() => {
          workspace.closeWorkspace();
          operations.setBatchOffset(operations.batchOffset + operations.batchPageSize);
        }}>Next page</button>
      </nav>
      <BatchesWorkspaceTable
        role={role}
        isManufacturer={isManufacturer}
        loading={operations.loading}
        error={operations.error}
        allocationHint={operations.allocationHint}
        q={operations.q}
        assignmentFilter={operations.assignmentFilter}
        printFilter={operations.printFilter}
        rows={operations.rows}
        filteredRows={operations.filteredRows}
        stableRows={operations.stableRows}
        filteredStableRows={operations.filteredStableRows}
        printerDiagnostics={
          printWorkflow.dialogProps.selectedPrinterReadinessDisplay
        }
        onDismissAllocationHint={() => operations.setAllocationHint(null)}
        onSearchChange={operations.setQ}
        onAssignmentFilterChange={operations.setAssignmentFilter}
        onPrintFilterChange={operations.setPrintFilter}
        onRefreshPrinterStatus={printWorkflow.dialogProps.onRefreshPrinters}
        onRefreshBatches={() => {
          void operations.fetchBatches({ force: true });
        }}
        onOpenPrintPack={(batch) => {
          setManufacturerRecoveryContext(null);
          printWorkflow.openPrintPack(batch);
        }}
        onOpenWorkspace={(stableWorkspace) => {
          void workspace.openWorkspace(stableWorkspace);
        }}
        getAvailableInventory={operations.getAvailableInventory}
        getAvailabilityTone={operations.getAvailabilityTone}
        getAvailabilityTitle={operations.getAvailabilityTitle}
      />

      <LicenseeBatchWorkspaceDialog
        open={workspace.workspaceOpen}
        onOpenChange={(open) => {
          if (!open) {
            workspace.closeWorkspace();
            setReissueReason("");
          }
        }}
        role={role}
        workspace={workspace.workspaceBatch}
        workspaceLoading={workspace.workspaceLoading}
        workspaceError={workspace.workspaceError}
        manufacturers={operations.manufacturers}
        manufacturerPageControls={<nav aria-label="Assignable manufacturer pages" className="flex gap-3 text-sm">
          <button type="button" disabled={operations.manufacturersLoading || operations.manufacturerOffset === 0} onClick={() => operations.setManufacturerOffset(operations.manufacturerOffset - 100)}>Previous manufacturers</button>
          <span>Page {operations.manufacturerOffset / 100 + 1}</span>
          <button type="button" disabled={operations.manufacturersLoading || operations.manufacturerTotal === undefined || operations.manufacturerOffset + 100 >= operations.manufacturerTotal} onClick={() => operations.setManufacturerOffset(operations.manufacturerOffset + 100)}>Next manufacturers</button>
        </nav>}
        assignManufacturerId={operations.assignManufacturerId}
        assignQuantity={operations.assignQuantity}
        assigning={operations.loading}
        onAssignManufacturerChange={operations.setAssignManufacturerId}
        onAssignQuantityChange={operations.setAssignQuantity}
        onSubmitAssign={operations.submitAssign}
        onOpenRename={() => {
          if (workspace.workspaceBatch?.sourceBatchRow) {
            operations.openRename(workspace.workspaceBatch.sourceBatchRow);
          }
        }}
        onOpenAllocationMap={() => {
          if (workspace.workspaceBatch?.sourceBatchRow) {
            void workspace.openAllocationMap(workspace.workspaceBatch.sourceBatchRow);
          }
        }}
        onDownloadAudit={() => {
          if (workspace.workspaceBatch?.sourceBatchRow) {
            void workspace.downloadAuditPackage(workspace.workspaceBatch.sourceBatchRow);
          }
        }}
        onDelete={() => {
          if (workspace.workspaceBatch?.sourceBatchRow) {
            operations.requestDelete(workspace.workspaceBatch.sourceBatchRow);
          }
        }}
        canAssignManufacturer={canAssignManufacturer}
        canDelete={canDelete}
        exportingAudit={workspace.exportingBatchId === workspace.workspaceBatch?.sourceBatchRow?.id}
        historyLoading={workspace.workspaceHistoryLoading}
        historyError={workspace.workspaceHistoryError}
        historyLogs={workspace.workspaceHistoryLogs}
        historyLastUpdatedAt={workspace.workspaceHistoryLastUpdatedAt}
        retirementActorId={user?.id}
        onRetirementChanged={() => {
          void Promise.allSettled([workspacePrintJobsQuery.refetch(), operations.fetchBatches()]);
        }}
        onTabChange={workspace.setWorkspaceTab}
        historyIncomplete={workspace.historyIncomplete}
        onLoadMoreHistory={workspace.historyNextCursor ? () => {
          if (workspace.workspaceBatch && workspace.historyNextCursor) {
            void workspace.fetchWorkspaceHistory(workspace.workspaceBatch, { cursor: workspace.historyNextCursor });
          }
        } : undefined}
        onRefreshHistory={() => {
          if (workspace.workspaceBatch) {
            void workspace.fetchWorkspaceHistory(workspace.workspaceBatch);
          }
        }}
        recentPrintJobs={workspacePrintJobsQuery.data || []}
        printJobsAllocationId={reviewAllocation?.batchId}
        onPrintJobsAllocationChange={setReviewAllocationId}
        printJobsLoading={workspacePrintJobsQuery.isLoading || workspacePrintJobsQuery.isFetching}
        canRequestReissue={canRequestReissue}
        reissueReason={reissueReason}
        onReissueReasonChange={setReissueReason}
        onRequestReissue={(jobId) => {
          void requestPrintJobReissue(jobId);
        }}
        reissuingJobId={reissuingJobId}
        reissueRequests={reissueRequests}
        reissueRequestsMode={isManufacturer ? "print" : "review"}
        reissueRequestsLoading={reissueRequestsLoading}
        reissueDecisionNote={reissueDecisionNote}
        decidingReissueRequestId={decidingReissueRequestId}
        printingReissueRequestId={printingReissueRequestId}
        reissuePrintRecoveryById={reissuePrintRecoveryById}
        securePrinterReady={securePrinterReady}
        onReissueDecisionNoteChange={setReissueDecisionNote}
        onRefreshReissueRequests={() => {
          void fetchReissueRequests({ force: true });
        }}
        onDecideReissueRequest={(requestId, decision) => {
          void decideReissueRequest(requestId, decision);
        }}
        onPrintApprovedReissueRequest={(requestId) => {
          void printApprovedReissueRequest(requestId);
        }}
        onContinuePrintRecovery={(job) => {
          continuePrintRecovery(job);
        }}
        onRefreshPrinterStatus={printWorkflow.dialogProps.onRefreshPrinters}
        initialTab={initialWorkspaceTab}
        highlightedReissueRequestId={searchParams.get("reissueRequestId")}
      />

      <RenameBatchDialog
        open={operations.renameOpen}
        onOpenChange={(open) => {
          if (!open) {
            operations.resetRenameState();
          }
        }}
        batch={operations.renameBatch}
        value={operations.renameValue}
        onValueChange={operations.setRenameValue}
        onSubmit={operations.submitRename}
        saving={operations.loading}
      />

      <DeleteBatchDialog
        open={operations.deleteOpen}
        onOpenChange={(open) => {
          if (!open) {
            operations.resetDeleteState();
          }
        }}
        batch={operations.deleteBatch}
        deleting={operations.loading}
        onConfirm={() => {
          void operations.confirmDelete();
        }}
      />

      <BatchPrintJobDialog
        {...printWorkflow.dialogProps}
        isManufacturerMode={isManufacturer}
        manufacturerRecoveryContext={isManufacturer ? manufacturerRecoveryContext : null}
      />

      <BatchAllocationMapDialog
        open={workspace.allocationMapOpen}
        onOpenChange={(open) => {
          if (!open) {
            workspace.closeAllocationMap();
          }
        }}
        loading={workspace.allocationMapLoading}
        payload={workspace.allocationMap}
        onOpenBatches={(batchId) => {
          void workspace.openBatchContextFromAllocationMap(batchId);
        }}
      />

      <OperationProgressDialog
        open={progress.state.open}
        title={progress.state.title}
        description={progress.state.description}
        phaseLabel={progress.state.phaseLabel}
        detail={progress.state.detail}
        speedLabel={progress.state.speedLabel}
        value={progress.state.value}
        indeterminate={progress.state.indeterminate}
      />

      <PrintProgressDialog {...printWorkflow.progressDialogProps} />
    </DashboardLayout>
  );
}
