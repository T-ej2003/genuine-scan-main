import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { PrintingRecoveryCentre } from "@/components/printing/PrintingRecoveryCentre";
import apiClient from "@/lib/api-client";
import { defaultPrinterStatus } from "@/features/layout/manufacturerPrinterConnectionUtils";

const ids = {
  job: "87a624b8-0a41-4a52-8a5f-89b94e4166bc",
  batch: "c47ebea7-4ee1-4934-912e-a5fe7e67747c",
  printer: "f6ea6b35-82c7-40a5-8f4e-d30d982f35e5",
};
const observedAt = "2026-12-07T15:00:00.000Z";
vi.mock("@/features/printing/manufacturer-printer-runtime", () => ({ useManufacturerPrinterRuntime: vi.fn() }));
vi.mock("@/lib/api-client", () => ({ default: {
  listPrintJobs: vi.fn(), streamPrintJobStatus: vi.fn(), stopPrintJob: vi.fn(), operateLegacyPrinterRecovery: vi.fn(),
} }));
import { useManufacturerPrinterRuntime } from "@/features/printing/manufacturer-printer-runtime";

const runFixture = {
  id: ids.job, jobNumber: "PJ-TEST-001", createdAt: observedAt, status: "PAUSED", printMode: "LOCAL_AGENT",
  quantity: 1, session: { status: "PAUSED" }, batch: { id: ids.batch },
  recoveryQualification: "INELIGIBLE", missingExecutionReferenceCount: 1, protectedCount: 1,
  runSummary: {
    jobId: ids.job, jobNumber: "PJ-TEST-001", batchId: ids.batch, requestedCount: 1, confirmedCount: 0,
    pendingCount: 0, failedCount: 0, uncertainCount: 1, cancelledOrRetiredCount: 0,
    serialRange: { startCode: null, endCode: null }, printer: null, operator: null,
    operationalStatus: "NEEDS_OPERATOR_ACTION", recoveryReason: "The original outcome remains unknown.",
    allowedActions: ["stop"], complete: true,
  },
};
function renderCentre() {
  return render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <MemoryRouter initialEntries={[`/printer-setup?recovery=1&jobId=${ids.job}`]}><PrintingRecoveryCentre /></MemoryRouter>
  </QueryClientProvider>);
}

describe("Printing Recovery Centre", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.mocked(useManufacturerPrinterRuntime).mockReturnValue({
      scope: "manufacturer-scope",
      snapshot: { remoteStatus: { ...defaultPrinterStatus, connected: false, eligibleForPrinting: false },
        registeredPrinters: [], detectedPrinters: [], preferredPrinterId: null },
      refresh: vi.fn(),
    } as unknown as NonNullable<ReturnType<typeof useManufacturerPrinterRuntime>>);
    vi.mocked(apiClient.listPrintJobs).mockResolvedValue({ success: true, data: [runFixture] });
    vi.mocked(apiClient.streamPrintJobStatus).mockReturnValue(vi.fn());
  });

  it("opens scoped history while the connector is offline and explains unavailable signed recovery", async () => {
    renderCentre();
    expect(await screen.findByText("Affected identities: 1")).toBeInTheDocument();
    expect(screen.getByText(/earlier work requires reconciliation/i)).toHaveTextContent(/keep the original connector records/i);
    expect(screen.getByText(/earlier work requires reconciliation/i)).toHaveTextContent(/checking the current printer status cannot settle the earlier work/i);
    expect(screen.queryByRole("button", { name: "Recover this printer" })).not.toBeInTheDocument();
    expect(screen.getByText(/unavailable for this printer registration/i)).toBeInTheDocument();
    expect(screen.getByText(/New print work: Blocked/i)).toBeInTheDocument();
    expect(screen.getByText("Blocked by earlier work")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /signed recovery/i })).not.toBeInTheDocument();
    expect(apiClient.listPrintJobs).toHaveBeenCalledWith(expect.objectContaining({ recovery: true, jobId: ids.job, limit: 1 }));
  });

  it("shows durable clearance pending activation and keeps the original identity protected", async () => {
    vi.mocked(apiClient.listPrintJobs).mockResolvedValue({ success: true, data: [{
      ...runFixture, status: "STOPPED", legacyClearanceConfigured: true,
      runSummary: { ...runFixture.runSummary, executionSafety: "ACTIVATION_PENDING", allowedActions: [] },
    }] });
    renderCentre();
    expect(await screen.findByText(/waiting for the connector to activate/i)).toBeInTheDocument();
    expect(screen.getByText("Affected identities: 1")).toBeInTheDocument();
    expect(screen.getByText(/a qualified profile is configured/i)).toBeInTheDocument();
    expect(screen.getByText("Waiting for verification")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /signed recovery/i })).not.toBeInTheDocument();
  });

  it("requires backend preparation before acknowledging maintenance and keeps readiness blocked while verifying", async () => {
    const requestId = "d455af35-52a8-4b9f-af34-a9e6daab4b73";
    let phase = "AVAILABLE";
    vi.mocked(apiClient.listPrintJobs).mockImplementation(async () => ({ success: true, data: [{
      ...runFixture, status: "STOPPED", legacyClearanceConfigured: true,
      operatorRecovery: { phase, requestId, procedure: "ZEBRA_LINK_OS_USB_DRIVER" },
    }] }));
    vi.mocked(apiClient.operateLegacyPrinterRecovery).mockImplementation(async (_jobId, acknowledgement) => {
      phase = acknowledgement ? "VERIFYING" : "PREPARING";
      return { success: true };
    });
    renderCentre();
    fireEvent.click(await screen.findByRole("button", { name: "Recover this printer" }));
    expect(await screen.findByText("Preparing printer recovery.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "I finished printer maintenance" })).not.toBeInTheDocument();
    phase = "AWAITING_OPERATOR";
    vi.mocked(apiClient.streamPrintJobStatus).mock.calls[0][1]({ type: "execution_safety_changed" });
    fireEvent.click(await screen.findByRole("button", { name: "I finished printer maintenance" }));
    expect(await screen.findByText("Verifying printer clearance.")).toBeInTheDocument();
    expect(apiClient.operateLegacyPrinterRecovery).toHaveBeenLastCalledWith(ids.job, requestId);
    expect(screen.getByText("Waiting for verification")).toBeInTheDocument();
    expect(screen.queryByText("Ready to continue")).not.toBeInTheDocument();
    expect(screen.getByText("Affected identities: 1")).toBeInTheDocument();
  });

  it.each([
    { samePrinter: true, priorJobRecoveryRequired: false, status: "Ready to continue" },
    { samePrinter: true, priorJobRecoveryRequired: false, status: "Ready to continue", terminal: true },
    { samePrinter: false, priorJobRecoveryRequired: false, status: "Waiting for verification" },
    { samePrinter: true, priorJobRecoveryRequired: true, status: "Blocked by earlier work" },
  ])("shows $status for the reconciled run and current printer", async ({ samePrinter, priorJobRecoveryRequired, status, terminal }) => {
    vi.mocked(useManufacturerPrinterRuntime).mockReturnValue({
      scope: "manufacturer-scope",
      snapshot: {
        remoteStatus: { ...defaultPrinterStatus, connected: true, trusted: true, eligibleForPrinting: true, stale: false,
          eligiblePrinter: true, securePrinterSession: true, freshHelperHeartbeat: true, helperConnection: true,
          registrationId: "registered", selectedPrinterId: "native", connectionClass: "TRUSTED",
          persistentSessionDisconnected: false },
        registeredPrinters: [{ id: ids.printer, isActive: true, printerRegistrationId: "registered", nativePrinterId: "native" }],
        detectedPrinters: [], preferredPrinterId: null,
      },
      refresh: vi.fn(),
    } as unknown as NonNullable<ReturnType<typeof useManufacturerPrinterRuntime>>);
    vi.mocked(apiClient.listPrintJobs).mockResolvedValue({ success: true, data: [{
      ...runFixture, status: "STOPPED", printer: samePrinter ? { id: ids.printer } : undefined, priorJobRecoveryRequired,
      operatorRecovery: terminal ? undefined : { phase: "ACTIVATED" },
      runSummary: { ...runFixture.runSummary, executionSafety: terminal ? "TERMINAL_RECONCILED" : "BOUNDED_ACTIVATED", allowedActions: [] },
    }] });
    renderCentre();
    expect(await screen.findByText(status, { exact: true })).toBeInTheDocument();
    if (terminal) {
      expect(screen.getByText(/earlier label outcomes remain unknown/i)).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "Recover this printer" })).not.toBeInTheDocument();
    }
  });

  it("keeps an unknown physical recovery procedure separate from ordinary printer readiness", async () => {
    vi.mocked(apiClient.listPrintJobs).mockResolvedValue({ success: true, data: [{
      ...runFixture, status: "STOPPED",
      operatorRecovery: { phase: "AWAITING_OPERATOR", procedure: "OTHER", requestId: ids.job },
    }] });
    renderCentre();
    expect(await screen.findByText(/no approved maintenance instructions/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "I finished printer maintenance" })).toBeDisabled();
    expect(screen.queryByText(/hold CANCEL/i)).not.toBeInTheDocument();
  });

  it("uses the existing Stop mutation only after a reason and refreshes the scoped run", async () => {
    vi.mocked(apiClient.stopPrintJob).mockResolvedValue({ success: true });
    renderCentre();
    const stop = await screen.findByRole("button", { name: "Stop run" });
    expect(stop).toBeDisabled();
    fireEvent.change(screen.getByRole("textbox", { name: "Reason for recovery action" }), { target: { value: "Stop this queued run" } });
    fireEvent.click(stop);
    expect(await screen.findByText(/action recorded/i)).toBeInTheDocument();
    expect(apiClient.stopPrintJob).toHaveBeenCalledOnce();
    expect(apiClient.stopPrintJob).toHaveBeenCalledWith(ids.job, "Stop this queued run");
    await waitFor(() => expect(apiClient.listPrintJobs).toHaveBeenCalledTimes(4));
  });

  it("refetches from a redacted event and ignores keepalives", async () => {
    renderCentre();
    await screen.findByText("Affected identities: 1");
    const callback = vi.mocked(apiClient.streamPrintJobStatus).mock.calls[0][1];
    expect(apiClient.streamPrintJobStatus).toHaveBeenCalledWith(ids.job, expect.any(Function), { recovery: true });
    callback({ type: "keepalive" });
    expect(apiClient.listPrintJobs).toHaveBeenCalledTimes(2);
    callback({ type: "invalidated" });
    await waitFor(() => expect(apiClient.listPrintJobs).toHaveBeenCalledTimes(3));
  });
});
