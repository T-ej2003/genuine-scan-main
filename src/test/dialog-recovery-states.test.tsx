import React from "react";
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";

import { PrintProgressDialog } from "@/components/printing/PrintProgressDialog";
import { PrintRetirementPanel } from "@/components/batches/PrintRetirementPanel";
import apiClient from "@/lib/api-client";
import { LicenseeBatchWorkspaceDialog } from "@/components/batches/LicenseeBatchWorkspaceDialog";
import { BatchPrintJobDialog, DeleteBatchDialog, RenameBatchDialog } from "@/features/batches/components/BatchDialogs";
import { LicenseeDialogs } from "@/features/licensees/components/LicenseeDialogs";
import type { PrintJobRow } from "@/features/batches/types";
import { ManufacturerDetailsDialog } from "@/features/manufacturers/components/ManufacturerDetailsDialog";

describe("dialog recovery states", () => {
  it("shows a prior-run fence on a queued print run without showing it as running", () => {
    const job: PrintJobRow = {
      id: "job-queued", createdAt: "2026-12-07T15:38:10Z", status: "PENDING",
      printMode: "LOCAL_AGENT", quantity: 5, priorJobRecoveryRequired: true,
    };
    const props = { open: true, phase: "Waiting for connector", total: 5, printed: 0, remaining: 5 };
    const { rerender } = render(<PrintProgressDialog {...props} activeJob={job} confirmedJob={job} />);
    expect(screen.getByRole("heading", { name: "Print run blocked" })).toBeInTheDocument();
    expect(screen.getByText(/keeps its reserved labels/)).toBeInTheDocument();
    expect(screen.getByText(/If its original signed receipt can be used to settle it, a queued run can stay in place/i)).toBeInTheDocument();
    expect(screen.getByText(/If recovery requires a signed printer check, resolve any competing active or queued runs first/i)).toBeInTheDocument();
    expect(screen.getByText(/Contact Support if you are unsure which applies/i)).toBeInTheDocument();
    expect(screen.queryByText(/automatically continue|continue automatically|abandon|identities released/i)).not.toBeInTheDocument();
    expect(screen.queryByText("Waiting for connector")).not.toBeInTheDocument();
    expect(screen.queryByText(/print is still running/i)).not.toBeInTheDocument();
    const recovered = { ...job, priorJobRecoveryRequired: false };
    rerender(<PrintProgressDialog {...props} activeJob={recovered} confirmedJob={recovered} />);
    expect(screen.getByText("Waiting for connector")).toBeInTheDocument();
    expect(screen.queryByText(/original signed receipt/i)).not.toBeInTheDocument();
  });

  it("shows only the retirement decisions allowed by the scoped response", async () => {
    const list = vi.spyOn(apiClient, "getPrintRetirements").mockResolvedValueOnce({
      success: true,
      data: [
        { itemId: "item-1", serial: "QR-01", status: "PENDING", requestReason: "Interrupted print run",
          canRequest: false, canApprove: true, canReject: true },
        { itemId: "item-2", serial: "QR-02", status: "EXECUTED", requestReason: null,
          canRequest: false, canApprove: false, canReject: false },
      ],
    }).mockResolvedValue({ success: true, data: [] });
    const decide = vi.spyOn(apiClient, "decidePrintRetirement").mockResolvedValue({ success: true });
    try {
      const onChanged = vi.fn();
      render(<PrintRetirementPanel jobId="job-1" onChanged={onChanged} />);
      const details = screen.getByText("Retire affected labels").parentElement as HTMLDetailsElement;
      expect(list).not.toHaveBeenCalled();
      details.open = true;
      fireEvent(details, new Event("toggle"));
      expect(await screen.findByText("Interrupted print run")).toBeInTheDocument();
      const approval = screen.getByRole("button", { name: "Approve retirement" });
      expect(approval).toBeDisabled();
      expect(screen.queryByRole("button", { name: "Request retirement" })).not.toBeInTheDocument();
      fireEvent.change(screen.getByRole("textbox", { name: "Reason" }), { target: { value: "Confirmed approval reason" } });
      fireEvent.click(approval);
      await waitFor(() => expect(decide).toHaveBeenCalledWith("job-1", {
        itemId: "item-1", action: "APPROVE", reason: "Confirmed approval reason",
      }));
      expect(onChanged).toHaveBeenCalledOnce();
    } finally {
      list.mockRestore();
      decide.mockRestore();
    }
  });

  const runSummary = (jobId: string, status: string, requestedCount: number, overrides: Partial<NonNullable<PrintJobRow["runSummary"]>> = {}): NonNullable<PrintJobRow["runSummary"]> => ({
    jobId, jobNumber: null, batchId: "batch-1", requestedCount,
    confirmedCount: 0, pendingCount: 0, failedCount: 0, uncertainCount: 0, cancelledOrRetiredCount: 0,
    serialRange: { startCode: null, endCode: null }, printer: null, operator: null,
    operationalStatus: status, recoveryReason: null, allowedActions: [], complete: true,
    ...overrides,
  });
  const manufacturerOperational = (overrides: Record<string, unknown> = {}) => ({
    assignedLabelCount: 0,
    confirmedPrintedCount: 0,
    scannedCount: 0,
    blockedCount: 0,
    remainingLabelCount: 0,
    originalAssignedRangeStart: null,
    originalAssignedRangeEnd: null,
    remainingPrintableRangeStart: null,
    remainingPrintableRangeEnd: null,
    nextPrintableLabelCode: null,
    ...overrides,
  });
  const readyBatch = {
    id: "batch-1",
    name: "Smoke batch",
    totalCodes: 10,
    printedCodes: 0,
    allocatedCodes: 10,
    availableToPrint: 10,
  };
  const readyLocalPrinterProfile = {
    id: "printer-profile-1",
    name: "E2E Local Agent Printer",
    connectionType: "LOCAL_AGENT",
    isActive: true,
    nativePrinterId: "e2e-local-printer",
  };
  const readyLocalPrinter = {
    printerId: "e2e-local-printer",
    printerName: "E2E Local Agent Printer",
    online: true,
  };
  const renderPrintDialog = (overrides: Partial<React.ComponentProps<typeof BatchPrintJobDialog>> = {}) =>
    render(
      <MemoryRouter>
        <BatchPrintJobDialog
          open
          onOpenChange={() => undefined}
          printBatch={readyBatch as any}
          selectedPrinterNotice={{
            title: "Printer is ready",
            summary: "E2E Local Agent Printer is ready.",
            detail: "This printer is ready for approved MSCQR printing.",
            tone: "success",
          }}
          printQuantity="1"
          onPrintQuantityChange={() => undefined}
          readyToPrintCount={10}
          maxRunQuantity={10}
          registeredPrinters={[readyLocalPrinterProfile as any]}
          onRefreshPrinters={() => undefined}
          selectedPrinterProfileId="printer-profile-1"
          onSelectedPrinterProfileIdChange={() => undefined}
          selectedPrinterProfile={readyLocalPrinterProfile as any}
          detectedPrinters={[readyLocalPrinter as any]}
          selectedPrinterId="e2e-local-printer"
          onSelectedPrinterIdChange={() => undefined}
          switchingPrinter={false}
          onSwitchSelectedPrinter={() => undefined}
          relinkingPrinter={false}
          selectedLocalProfileRegistrationStale={false}
          onRelinkSelectedPrinter={() => undefined}
          onPrintDiagnosticTestLabel={() => undefined}
          printing={false}
          onStartPrint={() => undefined}
          selectedPrinterCanPrint
          printJobId={null}
          printProgressPrinterName={null}
          printProgressDispatchMode={null}
          formatDispatchModeLabel={() => "Local connector"}
          directRemainingToPrint={null}
          onRefreshPrintStatus={() => undefined}
          recentPrintJobs={[]}
          onAbandonPrintJob={() => undefined}
          onClose={() => undefined}
          {...overrides}
        />
      </MemoryRouter>,
    );

  it("explains conditional recovery in the Start Print Run dialog's current run", () => {
    renderPrintDialog({
      printJobId: "job-queued",
      authoritativeProgressJob: {
        id: "job-queued", createdAt: "2026-12-07T15:38:10Z", status: "PENDING",
        printMode: "LOCAL_AGENT", quantity: 5, priorJobRecoveryRequired: true,
      },
    });

    expect(screen.getByText("Previous print recovery required")).toBeInTheDocument();
    expect(screen.getByText(/If its original signed receipt can be used/i)).toBeInTheDocument();
    expect(screen.getByText(/resolve any competing active or queued runs first/i)).toBeInTheDocument();
    expect(screen.queryByText(/waiting for connector acceptance|continue automatically|identities released/i)).not.toBeInTheDocument();
  });

  it("shows max per-run print quantity and constrains the quantity input", () => {
    renderPrintDialog({ readyToPrintCount: 919, maxRunQuantity: 919, printQuantity: "919" });

    const input = screen.getByTestId("print-job-quantity-input");
    expect(input).toHaveAttribute("max", "919");
    expect(screen.getByText("Maximum per run: 919 labels")).toBeInTheDocument();
    expect(screen.getByText("QR labels ready to print: 919")).toBeInTheDocument();
  });

  it("allows 2000 labels when more than 2000 remain", () => {
    renderPrintDialog({ readyToPrintCount: 5000, maxRunQuantity: 2000, printQuantity: "2000" });

    const input = screen.getByTestId("print-job-quantity-input");
    expect(input).toHaveAttribute("max", "2000");
    expect(input).toHaveValue(2000);
    expect(screen.getByText("Maximum per run: 2,000 labels")).toBeInTheDocument();
  });

  it("passes typed quantity changes through the caller clamp", () => {
    const onPrintQuantityChange = vi.fn();
    renderPrintDialog({ readyToPrintCount: 5000, maxRunQuantity: 2000, printQuantity: "2000", onPrintQuantityChange });

    fireEvent.change(screen.getByTestId("print-job-quantity-input"), { target: { value: "2001" } });
    expect(onPrintQuantityChange).toHaveBeenCalledWith("2001");
  });

  const noop = () => undefined;

  it("enables print start when an E2E local helper-ready printer is selected", () => {
    renderPrintDialog();

    expect(screen.getByTestId("print-job-start-button")).toBeEnabled();
    expect(screen.getByText("Stop and refresh appear after a print run starts.")).toBeInTheDocument();
  });

  it("keeps print start disabled when backend lifecycle readiness blocks the batch", () => {
    renderPrintDialog({
      printBatch: {
        ...readyBatch,
        lifecycleState: "DRAFT",
        printReadiness: {
          printable: false,
          batchId: "batch-1",
          currentLifecycleState: "DRAFT",
          requiredPreviousStep: "Allocate QR labels to this manufacturer before printing.",
          userMessage: "This batch needs to be allocated before printing.",
          recoveryAction: "complete_previous_batch_step",
          canRetry: false,
          canRepairAutomatically: false,
          reasonCode: "batch_lifecycle_blocked",
          availableToPrint: 10,
        },
      } as any,
      readyToPrintCount: 10,
    });

    expect(screen.getByText("QR labels ready to print: 10")).toBeInTheDocument();
    expect(screen.getAllByText("This batch needs to be allocated before printing.").length).toBeGreaterThan(0);
    expect(screen.getByTestId("print-job-start-button")).toBeDisabled();
  });

  it("keeps print start disabled when the local helper is unavailable", () => {
    renderPrintDialog({
      selectedPrinterCanPrint: false,
      selectedPrinterNotice: {
        title: "Printer helper is not available",
        summary: "MSCQR could not reach the printer helper on this computer.",
        detail: "The printer helper is not available on this computer right now.",
        tone: "danger",
      },
    });

    expect(screen.getByTestId("print-job-start-button")).toBeDisabled();
    expect(screen.getByTestId("print-job-start-button")).toHaveAttribute(
      "aria-description",
      "The printer helper is not available on this computer right now.",
    );
  });

  it("shows relink CTA and keeps print start disabled when saved local printer registration is stale", () => {
    const onRelink = vi.fn();
    renderPrintDialog({
      selectedPrinterCanPrint: false,
      selectedLocalProfileRegistrationStale: true,
      onRelinkSelectedPrinter: onRelink,
      selectedPrinterNotice: {
        title: "Printer is ready",
        summary: "The printer is ready on this computer, but the saved printer link belongs to an older connector install.",
        detail: "Relink this saved printer to the current connector before starting the print run.",
        tone: "warning",
      },
    });

    expect(screen.getByText("Saved printer link is stale")).toBeInTheDocument();
    expect(screen.getByTestId("print-job-start-button")).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Relink saved printer" }));
    expect(onRelink).toHaveBeenCalled();
  });

  it("offers Abandon only for a failed run the server confirms is unused", () => {
    const onAbandon = vi.fn();
    renderPrintDialog({
      recentPrintJobs: [
        {
          id: "job-failed",
          status: "FAILED",
          printMode: "LOCAL_AGENT",
          quantity: 1,
          createdAt: new Date().toISOString(),
          failureReason: "pre_dispatch_failure",
          runSummary: runSummary("job-failed", "FAILED", 1, { failedCount: 1, allowedActions: ["abandon"] }),
          printer: { name: "E2E Local Agent Printer" },
          session: { confirmedItems: 0, remainingToPrint: 1 },
        } as any,
      ],
      onAbandonPrintJob: onAbandon,
    });

    fireEvent.click(screen.getByRole("button", { name: "Abandon unused run" }));
    expect(onAbandon).toHaveBeenCalledWith("job-failed");
  });

  it("keeps supply chain release available separately from customer QR eligibility", () => {
    const onReleaseBatch = vi.fn();
    const onVerifySampleScan = vi.fn();
    renderPrintDialog({
      printBatch: { ...readyBatch, lifecycleState: "SAMPLE_VERIFIED" } as any,
      recentPrintJobs: [{
        id: "job-confirmed", status: "CONFIRMED", printMode: "LOCAL_AGENT", quantity: 1,
        createdAt: new Date().toISOString(), session: { status: "COMPLETED", confirmedItems: 1, remainingToPrint: 0 },
      } as any],
      onReleaseBatch,
      onVerifySampleScan,
    });
    expect(screen.getByText("Supply chain batch release")).toBeInTheDocument();
    expect(screen.getByText(/separate from customer verification/i)).toBeInTheDocument();
    const release = screen.getByRole("button", { name: "Release batch" });
    expect(release).toBeEnabled();
    fireEvent.click(release);
    expect(onReleaseBatch).toHaveBeenCalledTimes(1);
    expect(onVerifySampleScan).not.toHaveBeenCalled();
  });

  it("explains why supply chain release awaits sample proof while customer verification stays independent", () => {
    const onReleaseBatch = vi.fn();
    renderPrintDialog({
      printBatch: { ...readyBatch, lifecycleState: "PRINT_CONFIRMED" } as any,
      recentPrintJobs: [{
        id: "job-confirmed", status: "CONFIRMED", printMode: "LOCAL_AGENT", quantity: 1,
        createdAt: new Date().toISOString(), session: { status: "COMPLETED", confirmedItems: 1, remainingToPrint: 0 },
      } as any],
      onReleaseBatch,
    });
    expect(screen.getByText(/Supply chain release requires completed sample scan proof/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Release batch" })).toBeDisabled();
    expect(onReleaseBatch).not.toHaveBeenCalled();
  });

  it("keeps legacy batch release out of the ordinary manufacturer print flow", () => {
    renderPrintDialog({
      isManufacturerMode: true,
      printBatch: { ...readyBatch, lifecycleState: "PRINT_CONFIRMED" } as any,
      recentPrintJobs: [{
        id: "job-confirmed", status: "CONFIRMED", printMode: "LOCAL_AGENT", quantity: 1,
        createdAt: new Date().toISOString(), session: { status: "COMPLETED", confirmedItems: 1, remainingToPrint: 0 },
      } as any],
    });
    expect(screen.getByText("Optional quality scan")).toBeInTheDocument();
    expect(screen.queryByText("Supply chain batch release")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Release batch" })).not.toBeInTheDocument();
  });

  it("shows pause, resume, stop, cooldown, and reissue controls for print operations", () => {
    const onOpenControl = vi.fn();
    const onResume = vi.fn();
    const onOpenReissue = vi.fn();
    renderPrintDialog({
      printCooldownRemainingSeconds: 90,
      recentPrintJobs: [
        {
          id: "job-active",
          jobNumber: "PJ-ACTIVE",
          runSummary: runSummary("job-active", "SENT", 12, { confirmedCount: 4, pendingCount: 7, failedCount: 1, allowedActions: ["pause", "stop"] }),
          status: "SENT",
          printMode: "LOCAL_AGENT",
          quantity: 12,
          itemCount: 12,
          awaitingConfirmation: true,
          createdAt: new Date().toISOString(),
          printer: { name: "E2E Local Agent Printer" },
          session: { status: "ACTIVE", confirmedItems: 4, remainingToPrint: 8, failedItems: 1 },
        } as any,
        {
          id: "job-paused",
          jobNumber: "PJ-PAUSED",
          runSummary: runSummary("job-paused", "PAUSED", 10, { confirmedCount: 5, pendingCount: 5, allowedActions: ["resume", "stop"] }),
          status: "PAUSED",
          printMode: "LOCAL_AGENT",
          quantity: 10,
          itemCount: 10,
          createdAt: new Date().toISOString(),
          printer: { name: "E2E Local Agent Printer" },
          session: { status: "PAUSED", confirmedItems: 5, remainingToPrint: 5 },
        } as any,
        {
          id: "job-confirmed",
          jobNumber: "PJ-CONFIRMED",
          runSummary: runSummary("job-confirmed", "CONFIRMED", 10, { confirmedCount: 10, allowedActions: ["requestReissue"] }),
          status: "CONFIRMED",
          pipelineState: "LOCKED",
          printMode: "LOCAL_AGENT",
          quantity: 10,
          itemCount: 10,
          createdAt: new Date().toISOString(),
          printer: { name: "E2E Local Agent Printer" },
          session: { confirmedItems: 10, remainingToPrint: 0 },
        } as any,
      ],
      onOpenPrintControlDialog: onOpenControl,
      onResumePrintJob: onResume,
      onOpenPrintReissueDialog: onOpenReissue,
    });

    expect(screen.getByText(/Printing is cooling down/i)).toBeInTheDocument();
    expect(screen.getByText(/Try again after 90 seconds/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Pause printing" }));
    fireEvent.click(screen.getAllByRole("button", { name: "Stop printing" })[0]);
    expect(onOpenControl).toHaveBeenCalledWith("pause", expect.objectContaining({ id: "job-active" }));
    expect(onOpenControl).toHaveBeenCalledWith("stop", expect.objectContaining({ id: "job-active" }));
    expect(screen.getByRole("button", { name: "Resume printing" })).toBeDisabled();
    expect(screen.queryByRole("button", { name: /Labels physically printed/i })).not.toBeInTheDocument();
    expect(screen.getByText(/Waiting for connector physical confirmation/i)).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Stop printing" })).toHaveLength(2);
    fireEvent.click(screen.getByRole("button", { name: "Request reissue" }));
    expect(onOpenReissue).toHaveBeenCalledWith(expect.objectContaining({ id: "job-confirmed" }));
  });

  it("shows exact recovery range and captured operator in the batch operations modal", () => {
    render(
      <MemoryRouter>
        <LicenseeBatchWorkspaceDialog
          open
          onOpenChange={noop}
          workspace={{
            sourceBatchId: "batch-1",
            focusBatchId: "batch-1",
            sourceBatchName: "Launch batch",
            sourceBatchRow: null,
            licensee: { id: "lic-1", name: "Acme", prefix: "ACM" },
            sourceCreatedAt: "2026-06-18T10:00:00.000Z",
            sourceUpdatedAt: "2026-06-18T10:00:00.000Z",
            sourceOriginalRangeStart: "QR-000001",
            sourceOriginalRangeEnd: "QR-000100",
            originalTotalCodes: 100,
            remainingUnassignedCodes: 0,
            remainingRangeStart: null,
            remainingRangeEnd: null,
            assignedCodes: 100,
            pendingPrintableCodes: 95,
            printedCodes: 5,
            redeemedCodes: 0,
            blockedCodes: 0,
            manufacturerCount: 1,
            allocations: [],
            manufacturerSummary: [],
            manufacturerOperational: manufacturerOperational({
              assignedLabelCount: 100,
              confirmedPrintedCount: 5,
              remainingLabelCount: 95,
              originalAssignedRangeStart: "QR-000001",
              originalAssignedRangeEnd: "QR-000100",
              remainingPrintableRangeStart: "QR-000006",
              remainingPrintableRangeEnd: "QR-000100",
              nextPrintableLabelCode: "QR-000006",
            }),
            printedAt: null,
          }}
          manufacturers={[]}
          assignManufacturerId=""
          assignQuantity=""
          assigning={false}
          onAssignManufacturerChange={noop}
          onAssignQuantityChange={noop}
          onSubmitAssign={noop}
          onOpenRename={noop}
          onOpenAllocationMap={noop}
          onDownloadAudit={noop}
          onDelete={noop}
          canAssignManufacturer={false}
          canDelete={false}
          exportingAudit={false}
          historyLoading={false}
          historyLogs={[]}
          historyLastUpdatedAt={null}
          onRefreshHistory={noop}
          recentPrintJobs={[
            {
              id: "job-1",
              jobNumber: "PJ-1",
              status: "PARTIALLY_COMPLETED",
              pipelineState: "STOPPED",
              printMode: "LOCAL_AGENT",
              quantity: 10,
              itemCount: 10,
              createdAt: "2026-06-18T10:01:00.000Z",
              printer: { name: "ZDesigner" },
              operator: { name: "Priya Operator" },
              session: {
                confirmedItems: 5,
                pendingUnconfirmedItems: 5,
                failedItems: 0,
                remainingToPrint: 5,
                recoveryNeeded: true,
                recoveryRange: { startCode: "QR-000006", endCode: "QR-000010", count: 5 },
                nextPrintableIndex: "QR-000006",
              },
            } as any,
          ]}
          printJobsLoading={false}
          canRequestReissue
          reissueReason="Damaged stock"
          onReissueReasonChange={noop}
          onRequestReissue={noop}
          reissuingJobId={null}
          initialTab="operations"
        />
      </MemoryRouter>
    );

    expect(screen.getByText("Continue from label QR-000006.")).toBeInTheDocument();
    expect(screen.getByText("Recover unconfirmed label range QR-000006 to QR-000010. Do not start a later range until this recovery is resolved.")).toBeInTheDocument();
    expect(screen.getByText("Pending/unconfirmed 5")).toBeInTheDocument();
    expect(screen.getByText("Operator: Priya Operator")).toBeInTheDocument();
  });

  it("renders manufacturer batch modal with available labels, requested range, and no source-batch sample proof", () => {
    render(
      <MemoryRouter>
        <LicenseeBatchWorkspaceDialog
          open
          onOpenChange={noop}
          role="manufacturer"
          workspace={{
            sourceBatchId: "batch-mfg",
            focusBatchId: "batch-mfg",
            sourceBatchName: "Manufacturer Launch Batch",
            sourceBatchRow: null,
            licensee: { id: "lic-1", name: "Acme", prefix: "ACM" },
            sourceCreatedAt: "2026-06-18T10:00:00.000Z",
            sourceUpdatedAt: "2026-06-18T10:00:00.000Z",
            sourceOriginalRangeStart: "QR-000001",
            sourceOriginalRangeEnd: "QR-001000",
            originalTotalCodes: 1000,
            remainingUnassignedCodes: 0,
            remainingRangeStart: "QR-000075",
            remainingRangeEnd: "QR-001000",
            assignedCodes: 1000,
            pendingPrintableCodes: 925,
            printedCodes: 74,
            redeemedCodes: 1,
            blockedCodes: 0,
            manufacturerCount: 1,
            allocations: [
              {
                batchId: "batch-mfg",
                batchName: "Manufacturer Launch Batch",
                manufacturerId: "mfg-1",
                manufacturerName: "Factory",
                printAccounting: {
                  totalAllocated: 900, available: 825, confirmedPrinted: 74, retiredBlocked: 1,
                  reservedInProgress: 0, awaitingRecovery: 0, needsReconciliation: 0,
                  scanned: 1, redeemed: 0, activePrintRun: false, complete: true,
                },
                allocatedCodes: 900,
                printableCodes: 825,
                printedCodes: 74,
                redeemedCodes: 1,
                blockedCodes: 0,
                createdAt: "2026-06-18T10:00:00.000Z",
                batchRangeStart: "QR-000001",
                batchRangeEnd: "QR-000900",
                currentRangeStart: "QR-000075",
                currentRangeEnd: "QR-000900",
              },
              {
                batchId: "batch-mfg-newer",
                batchName: "Second allocation",
                manufacturerId: "mfg-1",
                manufacturerName: "Factory",
                printAccounting: {
                  totalAllocated: 100, available: 100, confirmedPrinted: 0, retiredBlocked: 0,
                  reservedInProgress: 0, awaitingRecovery: 0, needsReconciliation: 0,
                  scanned: 0, redeemed: 0, activePrintRun: false, complete: true,
                },
                allocatedCodes: 100,
                printableCodes: 100,
                printedCodes: 0,
                redeemedCodes: 0,
                blockedCodes: 0,
                createdAt: "2026-06-19T10:00:00.000Z",
                batchRangeStart: "QR-000901",
                batchRangeEnd: "QR-001000",
              },
            ],
            manufacturerSummary: [],
            manufacturerOperational: manufacturerOperational({
              assignedLabelCount: 1000,
              confirmedPrintedCount: 74,
              scannedCount: 1,
              blockedCount: 0,
              remainingLabelCount: 925,
              originalAssignedRangeStart: "QR-000001",
              originalAssignedRangeEnd: "QR-001000",
              remainingPrintableRangeStart: "QR-000075",
              remainingPrintableRangeEnd: "QR-001000",
              nextPrintableLabelCode: "QR-000075",
            }),
            printedAt: null,
          }}
          manufacturers={[]}
          assignManufacturerId=""
          assignQuantity=""
          assigning={false}
          onAssignManufacturerChange={noop}
          onAssignQuantityChange={noop}
          onSubmitAssign={noop}
          onOpenRename={noop}
          onOpenAllocationMap={noop}
          onDownloadAudit={noop}
          onDelete={noop}
          canAssignManufacturer={false}
          canDelete={false}
          exportingAudit={false}
          historyLoading={false}
          historyLogs={[]}
          historyLastUpdatedAt={null}
          onRefreshHistory={noop}
          recentPrintJobs={[
            {
              id: "job-retired-unknown",
              jobNumber: "PJ-RETIRED",
              runSummary: runSummary("job-retired-unknown", "STOPPED", 1, {
                cancelledOrRetiredCount: 1, recoveryReason: "QR retired. Historical physical output remains unknown.",
              }),
              status: "STOPPED",
              pipelineState: "STOPPED",
              failureReason: "historical_physical_outcome_unknown_qr_retired",
              printMode: "LOCAL_AGENT",
              quantity: 1,
              itemCount: 1,
              createdAt: "2026-06-18T10:00:00.000Z",
              session: { status: "STOPPED", confirmedItems: 0, remainingToPrint: 1, recoveryNeeded: true },
            } as any,
            {
              id: "job-range",
              jobNumber: "PJ-RANGE",
              runSummary: runSummary("job-range", "CONFIRMED", 10, {
                confirmedCount: 10, serialRange: { startCode: "QR-000065", endCode: "QR-000074" },
              }),
              status: "CONFIRMED",
              pipelineState: "PRINT_CONFIRMED",
              printMode: "LOCAL_AGENT",
              quantity: 10,
              itemCount: 10,
              rangeStart: "QR-000065",
              rangeEnd: "QR-000074",
              createdAt: "2026-06-18T10:01:00.000Z",
              printer: { name: "ZDesigner" },
              operator: { name: "Priya Operator" },
              session: { confirmedItems: 10, remainingToPrint: 0 },
            } as any,
            {
              id: "job-sparse",
              jobNumber: "PJ-SPARSE",
              status: "CONFIRMED",
              printMode: "LOCAL_AGENT",
              quantity: 2,
              createdAt: "2026-06-18T10:02:00.000Z",
              runSummary: runSummary("job-sparse", "CONFIRMED", 2, {
                confirmedCount: 2, serialRange: { kind: "sparse", startCode: null, endCode: null },
              }),
            },
          ]}
          printJobsLoading={false}
          canRequestReissue
          reissueReason="Damaged labels"
          onReissueReasonChange={noop}
          onRequestReissue={noop}
            reissuingJobId={null}
            reissueRequests={[
              {
                id: "reissue-ready",
                status: "APPROVED",
                reason: "Damaged labels",
                printJobId: "job-range",
                printJob: { jobNumber: "PJ-RANGE" },
              },
            ]}
            reissueRequestsMode="print"
            initialTab="operations"
            securePrinterReady={false}
          />
      </MemoryRouter>
    );

    expect(screen.getAllByText(/available to print/i).length).toBeGreaterThan(0);
    expect(screen.getByText((_, element) => element?.textContent === "925 available to print")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Confirmed prints/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Stopped prints/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Replacement labels/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Pending re-issue requests/i })).toBeInTheDocument();
    expect(screen.queryByText("Recovery required before next range")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Stopped prints/i }));
    expect(screen.getByText("QR retired. Historical physical output remains unknown.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Request re-issue" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Back to operations/i }));

    fireEvent.click(screen.getByRole("button", { name: /Confirmed prints/i }));
    expect(screen.getByText("Range QR-000065 to QR-000074")).toBeInTheDocument();
    expect(screen.getByText("Range Non-contiguous")).toBeInTheDocument();
    expect(screen.getAllByText("Operator Not recorded").length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole("button", { name: /Back to operations/i }));
    fireEvent.click(screen.getByRole("button", { name: /Replacement labels/i }));
    expect(screen.queryByText(/source batch/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Sample scan proof/i)).not.toBeInTheDocument();
    expect(screen.getByText(/Printer verification expired\. Refresh printer helper before printing\./)).toBeInTheDocument();
  });

  it("renders super-admin governance modal without manufacturer-local print controls", () => {
    const onDecide = vi.fn();
    render(
      <MemoryRouter>
        <LicenseeBatchWorkspaceDialog
          open
          onOpenChange={noop}
          role="super_admin"
          workspace={{
            sourceBatchId: "batch-super",
            focusBatchId: "batch-super",
            sourceBatchName: "Platform Batch",
            sourceBatchRow: null,
            licensee: { id: "lic-1", name: "Acme", prefix: "ACM" },
            sourceCreatedAt: "2026-06-18T10:00:00.000Z",
            sourceUpdatedAt: "2026-06-18T10:00:00.000Z",
            sourceOriginalRangeStart: "QR-000001",
            sourceOriginalRangeEnd: "QR-000100",
            originalTotalCodes: 100,
            remainingUnassignedCodes: 0,
            remainingRangeStart: "QR-000076",
            remainingRangeEnd: "QR-000100",
            assignedCodes: 100,
            pendingPrintableCodes: 25,
            printedCodes: 75,
            redeemedCodes: 0,
            blockedCodes: 2,
            manufacturerCount: 1,
            allocations: [],
            manufacturerSummary: [],
            manufacturerOperational: manufacturerOperational({
              assignedLabelCount: 100,
              confirmedPrintedCount: 75,
              blockedCount: 2,
              remainingLabelCount: 25,
              originalAssignedRangeStart: "QR-000001",
              originalAssignedRangeEnd: "QR-000100",
              remainingPrintableRangeStart: "QR-000076",
              remainingPrintableRangeEnd: "QR-000100",
              nextPrintableLabelCode: "QR-000076",
            }),
            printedAt: null,
          }}
          manufacturers={[]}
          assignManufacturerId=""
          assignQuantity=""
          assigning={false}
          onAssignManufacturerChange={noop}
          onAssignQuantityChange={noop}
          onSubmitAssign={noop}
          onOpenRename={noop}
          onOpenAllocationMap={noop}
          onDownloadAudit={noop}
          onDelete={noop}
          canAssignManufacturer={false}
          canDelete={false}
          exportingAudit={false}
          historyLoading={false}
          historyLogs={[]}
          historyLastUpdatedAt={null}
          onRefreshHistory={noop}
          recentPrintJobs={[]}
          printJobsLoading={false}
          canRequestReissue
          reissueReason=""
          onReissueReasonChange={noop}
          onRequestReissue={noop}
          reissuingJobId={null}
          reissueDecisionNote="Approved after review"
          onReissueDecisionNoteChange={noop}
          onDecideReissueRequest={onDecide}
          reissueRequests={[
            {
              id: "reissue-1",
              status: "PENDING",
              targetApproverRole: "SUPER_ADMIN",
              quantity: 2,
              reason: "Damaged confirmed labels",
              requestedBy: { name: "Licensee Admin" },
              batch: { name: "Platform Batch" },
            },
          ]}
          initialTab="operations"
        />
      </MemoryRouter>
    );

    expect(screen.getByText(/Super admin gives final approval/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Approve reissue" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Print replacement labels" })).not.toBeInTheDocument();
    expect(screen.queryByText(/Sample scan proof/i)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Approve reissue" }));
    expect(onDecide).toHaveBeenCalledWith("reissue-1", "approve");
  });

  it("shows active local-agent print controls without waiting for recent jobs", () => {
    const onOpenControl = vi.fn();
    const onRefresh = vi.fn();
    const props = {
      printJobId: "job-live",
      printProgressPhase: "Local print session active",
      printProgressTotal: 30,
      printProgressPrinted: 5,
      printProgressPrinterName: "ZDesigner ZT410-300dpi ZPL",
      printProgressDispatchMode: "LOCAL_AGENT",
      directRemainingToPrint: 25,
      recentPrintJobs: [],
      onOpenPrintControlDialog: onOpenControl,
      onRefreshPrintStatus: onRefresh,
    };

    const pending = renderPrintDialog(props);
    expect(screen.queryByRole("button", { name: "Stop print run" })).not.toBeInTheDocument();
    pending.unmount();
    renderPrintDialog({ ...props, authoritativeProgressJob: {
      id: "job-live", status: "SENT", printMode: "LOCAL_AGENT", quantity: 30,
      createdAt: "2026-11-26T21:00:00Z",
      runSummary: runSummary("job-live", "SENT", 30, { confirmedCount: 5, pendingCount: 25, allowedActions: ["stop"] }),
    } });
    expect(screen.getByText("5 printed")).toBeInTheDocument();
    expect(screen.getByText("25 remaining")).toBeInTheDocument();
    expect(screen.getByText("30 total labels")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Stop print run" }));
    fireEvent.click(screen.getByRole("button", { name: "Refresh status" }));
    expect(onOpenControl).toHaveBeenCalledWith("stop", expect.objectContaining({ id: "job-live" }));
    expect(onRefresh).toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: "Pause print run" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resume print run" })).not.toBeInTheDocument();
  });

  it("shows manufacturer recovery context in start print without release checklist", () => {
    renderPrintDialog({
      isManufacturerMode: true,
      manufacturerRecoveryContext: {
        printJobId: "job-recovery",
        jobNumber: "PJ-RECOVERY",
        rangeLabel: "Recovery labels QR-000006 to QR-000010",
      },
      selectedPrinterCanPrint: false,
      selectedPrinterNotice: {
        title: "Printer verification expired",
        summary: "Printer verification expired. Refresh printer helper before printing.",
        detail: "Refresh printer helper before starting this print run.",
        tone: "danger",
      },
    });

    expect(screen.getByText("Manufacturer print readiness")).toBeInTheDocument();
    expect(screen.getByText(/PJ-RECOVERY/)).toBeInTheDocument();
    expect(screen.getByText(/Recovery labels QR-000006 to QR-000010/)).toBeInTheDocument();
    expect(screen.queryByText("Batch release checklist")).not.toBeInTheDocument();
    expect(screen.queryByText("Sample verified")).not.toBeInTheDocument();
    expect(screen.getByTestId("print-job-start-button")).toBeDisabled();
    expect(screen.getAllByText("Refresh printer helper before starting this print run.").length).toBeGreaterThan(0);
  });

  it.each([0, 1, 6])("shows only stop and refresh in the progress modal at %i/10 confirmed labels", (printed) => {
    const onStop = vi.fn();
    const onRefresh = vi.fn();
    const activeJob = {
      id: `job-${printed}`,
      status: "SENT",
      pipelineState: printed === 0 ? "QUEUED" : "PRINT_CONFIRMED",
      printMode: "LOCAL_AGENT",
      quantity: 10,
      itemCount: 10,
      createdAt: new Date().toISOString(),
      printer: { name: "ZDesigner ZT410-300dpi ZPL" },
      session: { status: "ACTIVE", totalItems: 10, confirmedItems: printed, remainingToPrint: 10 - printed },
    } as any;

    render(
      <PrintProgressDialog
        open
        phase={printed === 0 ? "Waiting for connector to claim job" : "Local print session active"}
        total={10}
        printed={printed}
        remaining={10 - printed}
        printerName="ZDesigner ZT410-300dpi ZPL"
        modeLabel="Printer on this computer"
        activeJob={activeJob}
        onStop={onStop}
        onRefresh={onRefresh}
      />,
    );

    expect(screen.queryByRole("button", { name: "Pause print run" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resume print run" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Stop print run" }));
    fireEvent.click(screen.getByRole("button", { name: "Refresh status" }));
    expect(onStop).toHaveBeenCalledWith(expect.objectContaining({ id: activeJob.id }));
    expect(onRefresh).toHaveBeenCalled();
  });

  it("shows progress modal controls while waiting for printer confirmation", () => {
    render(
      <PrintProgressDialog
        open
        phase="Waiting for printer confirmation"
        total={10}
        printed={6}
        remaining={4}
        printerName="ZDesigner ZT410-300dpi ZPL"
        modeLabel="Printer on this computer"
        activeJob={{
          id: "job-confirming",
          status: "SENT",
          pipelineState: "PRINTER_ACKNOWLEDGED",
          printMode: "LOCAL_AGENT",
          quantity: 10,
          itemCount: 10,
          createdAt: new Date().toISOString(),
          printer: { name: "ZDesigner ZT410-300dpi ZPL" },
          awaitingConfirmation: true,
          session: { status: "ACTIVE", totalItems: 10, confirmedItems: 6, remainingToPrint: 4 },
        } as any}
      />,
    );

    expect(screen.queryByRole("button", { name: "Pause print run" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resume print run" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Stop print run" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Refresh status" })).toBeInTheDocument();
  });

  it("shows committed confirmation and lets the user close the dialog", () => {
    const onOpenChange = vi.fn();
    render(
      <PrintProgressDialog
        open phase="Print job completed" total={10} printed={10} remaining={0}
        confirmedJob={{
          id: "job-confirmed", status: "CONFIRMED", printMode: "LOCAL_AGENT", quantity: 10,
          createdAt: new Date().toISOString(), printer: { name: "Zebra ZT410" },
          session: { status: "COMPLETED", totalItems: 10, confirmedItems: 10, remainingToPrint: 0 },
        } as any}
        onOpenChange={onOpenChange}
      />,
    );
    expect(screen.getByText("Print completed")).toBeInTheDocument();
    expect(screen.getByText(/Job job-confirmed · CONFIRMED · 10 confirmed/)).toBeInTheDocument();
    expect(screen.getByText(/Customer eligibility: confirmed QR labels are checked individually/)).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "Close" })[0]);
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it("shows payload rejection as a failed-before-print state with recoverable labels", () => {
    render(
      <PrintProgressDialog
        open
        phase="Failed before print"
        total={10}
        printed={0}
        remaining={10}
        printerName="ZDesigner ZT410-300dpi ZPL"
        modeLabel="Printer on this computer"
        error="The print payload was blocked before reaching the printer. No labels were printed. Use diagnostic test label or contact admin."
        activeJob={{
          id: "job-rejected",
          status: "FAILED",
          pipelineState: "NEEDS_OPERATOR_ACTION",
          printMode: "LOCAL_AGENT",
          quantity: 10,
          itemCount: 10,
          failureReason: "Generated ZPL looks unsafe for this Zebra profile.",
          createdAt: new Date().toISOString(),
          printer: { name: "ZDesigner ZT410-300dpi ZPL" },
          session: { status: "FAILED", totalItems: 10, confirmedItems: 0, remainingToPrint: 10 },
        } as any}
      />,
    );

    expect(screen.getByText("Print did not start")).toBeInTheDocument();
    expect(screen.getByText("Failed before print")).toBeInTheDocument();
    expect(screen.getByText("0 printed")).toBeInTheDocument();
    expect(screen.getByText("10 remaining")).toBeInTheDocument();
    expect(screen.getByText(/10 labels remain recoverable after the payload fix/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Stop print run" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open printer setup" })).toHaveAttribute("href", "/printer-setup");
    expect(screen.getByRole("button", { name: "Refresh connector" })).toBeInTheDocument();
  });

  it("shows stopped partially completed progress without promising recovery", () => {
    render(
      <PrintProgressDialog
        open
        phase="Partially completed"
        total={10}
        printed={4}
        remaining={6}
        printerName="ZDesigner ZT410-300dpi ZPL"
        modeLabel="Printer on this computer"
        activeJob={{
          id: "job-stopped",
          status: "PARTIALLY_COMPLETED",
          pipelineState: "STOPPED",
          printMode: "LOCAL_AGENT",
          quantity: 10,
          itemCount: 10,
          createdAt: new Date().toISOString(),
          printer: { name: "ZDesigner ZT410-300dpi ZPL" },
          session: { status: "STOPPED", totalItems: 10, confirmedItems: 4, remainingToPrint: 6 },
        } as any}
      />,
    );

    expect(screen.getByText("Print run stopped")).toBeInTheDocument();
    expect(screen.getByText("4 of 10 labels confirmed. Only items proven unissued can be recovered.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Pause print run" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resume print run" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Stop print run" })).not.toBeInTheDocument();
  });

  it("shows stopped partially completed current print run without promising recovery", () => {
    renderPrintDialog({
      printJobId: "job-stopped",
      printProgressPhase: "Partially completed",
      printProgressTotal: 10,
      printProgressPrinted: 4,
      printProgressPrinterName: "ZDesigner ZT410-300dpi ZPL",
      printProgressDispatchMode: "LOCAL_AGENT",
      directRemainingToPrint: 6,
      recentPrintJobs: [
        {
          id: "job-stopped",
          status: "PARTIALLY_COMPLETED",
          pipelineState: "STOPPED",
          printMode: "LOCAL_AGENT",
          quantity: 10,
          itemCount: 10,
          createdAt: new Date().toISOString(),
          printer: { name: "ZDesigner ZT410-300dpi ZPL" },
          session: { status: "STOPPED", totalItems: 10, confirmedItems: 4, remainingToPrint: 6 },
        } as any,
      ],
    });

    expect(screen.getByText("Print run stopped")).toBeInTheDocument();
    expect(screen.getByText("Confirmed labels stay recorded. Review item evidence before requesting recovery.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Pause print run" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resume print run" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Stop print run" })).not.toBeInTheDocument();
  });

  it("offers the guarded reissue request for a stopped run without starting another print", () => {
    const onOpenPrintReissueDialog = vi.fn();
    const onStartPrint = vi.fn();
    renderPrintDialog({
      recentPrintJobs: [{
        id: "job-stopped-before-dispatch",
        runSummary: runSummary("job-stopped-before-dispatch", "STOPPED", 1, {
          cancelledOrRetiredCount: 1, allowedActions: ["requestReissue"],
        }),
        status: "STOPPED",
        pipelineState: "STOPPED",
        printMode: "LOCAL_AGENT",
        quantity: 1,
        itemCount: 1,
        createdAt: new Date().toISOString(),
        session: { status: "STOPPED", totalItems: 1, confirmedItems: 0 },
      } as any],
      onOpenPrintReissueDialog,
      onStartPrint,
    });

    fireEvent.click(screen.getByRole("button", { name: "Request reissue" }));
    expect(onOpenPrintReissueDialog).toHaveBeenCalledWith(expect.objectContaining({ id: "job-stopped-before-dispatch" }));
    expect(onStartPrint).not.toHaveBeenCalled();
  });

  it("uses backend completed session state for active local-agent progress", () => {
    renderPrintDialog({
      printJobId: "job-live",
      printProgressPhase: "Print job completed",
      printProgressTotal: 10,
      printProgressPrinted: 7,
      printProgressPrinterName: "ZDesigner ZT410-300dpi ZPL",
      printProgressDispatchMode: "LOCAL_AGENT",
      directRemainingToPrint: 3,
      recentPrintJobs: [
        {
          id: "job-live",
          status: "SENT",
          printMode: "LOCAL_AGENT",
          quantity: 10,
          itemCount: 10,
          createdAt: new Date().toISOString(),
          printer: { name: "ZDesigner ZT410-300dpi ZPL" },
          session: { status: "COMPLETED", totalItems: 10, confirmedItems: 10, remainingToPrint: 0 },
        } as any,
      ],
    });

    expect(screen.getByText("Print run completed")).toBeInTheDocument();
    expect(screen.getByText("10 printed")).toBeInTheDocument();
    expect(screen.getByText("0 remaining")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Pause print run" })).not.toBeInTheDocument();
  });

  it("requires audit reasons before submitting pause and reissue dialogs", () => {
    renderPrintDialog({
      printControlDialog: {
        action: "pause",
        job: {
          id: "job-active",
          status: "SENT",
          printMode: "LOCAL_AGENT",
          quantity: 3,
          createdAt: new Date().toISOString(),
          session: { confirmedItems: 1, remainingToPrint: 2 },
        } as any,
        reason: "",
        submitting: false,
      },
      printReissueDialog: {
        job: {
          id: "job-confirmed",
          status: "CONFIRMED",
          printMode: "LOCAL_AGENT",
          quantity: 3,
          createdAt: new Date().toISOString(),
        } as any,
        reason: "",
        submitting: false,
      },
    });

    expect(screen.getByRole("button", { name: "Pause print run", hidden: true })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Submit request", hidden: true })).toBeDisabled();
    expect(screen.getAllByText(/reason is required|enter a clear/i).length).toBeGreaterThan(0);
  });

  it("shows queue confirmation unavailable without stale compatible-setup copy", () => {
    renderPrintDialog({
      recentPrintJobs: [
        {
          id: "job-awaiting",
          runSummary: runSummary("job-awaiting", "NEEDS_OPERATOR_ACTION", 1, {
            uncertainCount: 1, recoveryReason: "The outcome of a previous print attempt is unresolved.",
          }),
          status: "SENT",
          pipelineState: "NEEDS_OPERATOR_ACTION",
          printMode: "LOCAL_AGENT",
          quantity: 1,
          createdAt: new Date().toISOString(),
          failureReason:
            "Sent to printer queue, but local queue confirmation is unavailable. Operator confirmation is required before labels are treated as printed.",
          printer: { name: "E2E Local Agent Printer" },
          awaitingConfirmation: true,
          session: { confirmedItems: 0, remainingToPrint: 0, awaitingConfirmationCount: 1 },
        } as any,
      ],
    });

    expect(screen.getByText("Needs operator review")).toBeInTheDocument();
    expect(screen.getByText("The outcome of a previous print attempt is unresolved.")).toBeInTheDocument();
    expect(screen.getByText("Uncertain 1")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resume printing" })).not.toBeInTheDocument();
    expect(screen.queryByText(/compatible setup/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Remaining 0/i)).not.toBeInTheDocument();
  });

  it("offers a diagnostic test label action for local-agent printers", () => {
    const onDiagnostic = vi.fn();
    renderPrintDialog({ onPrintDiagnosticTestLabel: onDiagnostic });

    fireEvent.click(screen.getByRole("button", { name: "Print diagnostic test label" }));
    expect(onDiagnostic).toHaveBeenCalled();
  });

  it("does not submit another diagnostic while recovery is required", () => {
    const onDiagnostic = vi.fn();
    renderPrintDialog({ diagnosticRecoveryRequired: true, onPrintDiagnosticTestLabel: onDiagnostic });

    const button = screen.getByRole("button", { name: "Print diagnostic test label" });
    expect(button).toBeDisabled();
    fireEvent.click(button);
    expect(onDiagnostic).not.toHaveBeenCalled();
  });

  it("keeps an unresolved label separate from verified printer recovery", () => {
    renderPrintDialog({
      recentPrintJobs: [{
        id: "stopped-verified", status: "STOPPED", pipelineState: "NEEDS_OPERATOR_ACTION",
        printMode: "LOCAL_AGENT", quantity: 1, createdAt: new Date().toISOString(),
        runSummary: runSummary("stopped-verified", "NEEDS_OPERATOR_ACTION", 1, {
          uncertainCount: 1, executionSafety: "VERIFIED", allowedActions: [],
        }),
      }],
    });
    expect(screen.getByText("Uncertain 1")).toBeInTheDocument();
    expect(screen.getByText("Printer recovery verified. Other eligible labels can be printed.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resume printing" })).not.toBeInTheDocument();
  });

  it("lets users close the rename dialog when batch context is missing", () => {
    const onOpenChange = vi.fn();

    render(
      <RenameBatchDialog
        open
        onOpenChange={onOpenChange}
        batch={null}
        value=""
        onValueChange={() => undefined}
        onSubmit={() => undefined}
        saving={false}
      />,
    );

    expect(screen.getByText("Choose a batch to rename")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Close dialog" }));
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it("lets users close the delete dialog when batch context is missing", () => {
    const onOpenChange = vi.fn();

    render(
      <DeleteBatchDialog
        open
        onOpenChange={onOpenChange}
        batch={null}
        deleting={false}
        onConfirm={() => undefined}
      />,
    );

    expect(screen.getByText("Choose a batch to delete")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Close dialog" }));
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it("lets users exit the print dialog when no batch is selected", () => {
    const onClose = vi.fn();

    render(
      <MemoryRouter>
        <BatchPrintJobDialog
          open
          onOpenChange={() => undefined}
          printBatch={null}
          selectedPrinterNotice={{
            title: "Printer status unavailable",
            summary: "No printer selected.",
            detail: "Choose a printer before continuing.",
            tone: "warning",
          }}
          printQuantity=""
          onPrintQuantityChange={() => undefined}
          readyToPrintCount={0}
          maxRunQuantity={0}
          registeredPrinters={[]}
          onRefreshPrinters={() => undefined}
          selectedPrinterProfileId=""
          onSelectedPrinterProfileIdChange={() => undefined}
          selectedPrinterProfile={null}
          detectedPrinters={[]}
          selectedPrinterId=""
          onSelectedPrinterIdChange={() => undefined}
          switchingPrinter={false}
          onSwitchSelectedPrinter={() => undefined}
          relinkingPrinter={false}
          selectedLocalProfileRegistrationStale={false}
          onRelinkSelectedPrinter={() => undefined}
          onPrintDiagnosticTestLabel={() => undefined}
          printing={false}
          onStartPrint={() => undefined}
          selectedPrinterCanPrint={false}
          printJobId={null}
          printProgressPrinterName={null}
          printProgressDispatchMode={null}
          formatDispatchModeLabel={() => "Local connector"}
          directRemainingToPrint={null}
          onRefreshPrintStatus={() => undefined}
          recentPrintJobs={[]}
          onAbandonPrintJob={() => undefined}
          onClose={onClose}
        />
      </MemoryRouter>,
    );

    expect(screen.getByText("Choose a batch before starting a print run")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Close dialog" }));
    expect(onClose).toHaveBeenCalled();
  });

  it("lets users close the allocate range dialog when licensee context is missing", () => {
    const onRangeDialogOpenChange = vi.fn();

    render(
      <LicenseeDialogs
        isCreateOpen={false}
        onCreateDialogOpenChange={() => undefined}
        creating={false}
        latestInviteLink=""
        onCopyInviteLink={() => undefined}
        createForm={{
          name: "",
          prefix: "",
          description: "",
          isActive: true,
          brandName: "",
          location: "",
          website: "",
          supportEmail: "",
          supportPhone: "",
          adminName: "",
          adminEmail: "",
          rangeStart: "",
          rangeEnd: "",
          createManufacturerNow: false,
          manufacturerName: "",
          manufacturerEmail: "",
        }}
        onCreateFormChange={() => undefined}
        onCreateSubmit={() => undefined}
        isEditOpen={false}
        onEditDialogOpenChange={() => undefined}
        savingEdit={false}
        editForm={null}
        onEditFormChange={() => undefined}
        onEditSubmit={() => undefined}
        isUserOpen={false}
        onUserDialogOpenChange={() => undefined}
        creatingUser={false}
        userForm={null}
        onUserFormChange={() => undefined}
        onUserSubmit={() => undefined}
        rangeOpen
        onRangeDialogOpenChange={onRangeDialogOpenChange}
        rangeLoading={false}
        rangeForm={null}
        onRangeFormChange={() => undefined}
        onRangeSubmit={() => undefined}
        progressState={{ open: false }}
      />,
    );

    expect(screen.getByText("Select a brand before adding QR labels")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Close dialog" }));
    expect(onRangeDialogOpenChange).toHaveBeenCalledWith(false);
  });

  it("lets users close the manufacturer dialog when no manufacturer is selected", () => {
    const onOpenChange = vi.fn();

    render(
      <ManufacturerDetailsDialog
        open
        onOpenChange={onOpenChange}
        manufacturer={null}
        stats={undefined}
        onOpenBatches={() => undefined}
      />,
    );

    expect(screen.getByText("Choose a manufacturer to review")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Close dialog" }));
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });
});
