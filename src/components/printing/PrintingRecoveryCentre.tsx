import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router";
import { APP_PATHS } from "@/app/route-metadata";
import { ManufacturerPrintRunFacts } from "@/components/batches/ManufacturerPrintRunFacts";
import { PrintRetirementPanel } from "@/components/batches/PrintRetirementPanel";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Textarea } from "@/components/ui/textarea";
import { useManufacturerPrinterRuntime } from "@/features/printing/manufacturer-printer-runtime";
import apiClient from "@/lib/api-client";
import { unwrapParsedApiResponse } from "@/lib/api/query-utils";
import { sanitizePrinterUiError } from "@/lib/printer-user-facing";
import { useBatchAllocationMap } from "@/features/batches/hooks";
import { PrinterMaintenanceHold } from "@/features/connector/PrinterMaintenanceHold";
import { buildSecurePrintReadiness } from "@/lib/secure-printer-readiness";
import { printJobArraySchema, type PrintJobDTO } from "../../../shared/contracts/runtime/printing";
import { batchSchema } from "../../../shared/contracts/runtime/batches";
import { PrinterDiagnosticRecovery } from "./PrinterDiagnosticRecovery";
import { PrinterReplacementActions } from "./PrinterReplacementActions";

const pageSize = 20;
const isUuid = (value: string | null): value is string =>
  Boolean(value && /^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/i.test(value));
const reissueReasons = {
  BATCH_NOT_ELIGIBLE: "The batch lifecycle or suspension prevents reissue.",
  EXECUTION_UNRESOLVED: "The original run still has an unresolved execution obligation.",
  ORIGINAL_IDENTITIES_NOT_PROVEN_REUSABLE: "All original identities must still be bound, valid and proven unissued.",
  REQUEST_ALREADY_EXISTS: "An open reissue request already exists.",
};
const recoveryInstructions = {
  ZEBRA_LINK_OS_USB_DRIVER: "Inspect previously printed labels. On the Zebra ZT410, pause the printer, then hold CANCEL for two seconds to clear pending formats. Leave it paused for Connector verification.",
};
const actions = { pause: "Pause run", resume: "Resume run", stop: "Stop run", abandon: "Abandon unissued run", requestReissue: "Request full-run reissue" };

export function PrintingRecoveryCentre() {
  const [params, setParams] = useSearchParams();
  const runtime = useManufacturerPrinterRuntime();
  if (params.get("recovery") !== "1" || !runtime) return null;
  const jobId = params.get("jobId");
  const printerId = params.get("printerId");

  function context(field: "jobId" | "printerId", value: string) {
    const next = new URLSearchParams(params);
    if (field === "printerId") next.delete("jobId");
    if (value) next.set(field, value); else next.delete(field);
    setParams(next);
  }

  return <Dialog open onOpenChange={(open) => {
    if (open) return;
    const next = new URLSearchParams(params);
    ["recovery", "jobId", "printerId"].forEach((name) => next.delete(name));
    setParams(next, { replace: true });
  }}>
    <DialogContent className="max-h-[85dvh] overflow-y-auto sm:max-w-3xl">
      <DialogHeader>
        <DialogTitle>Printing Recovery Centre</DialogTitle>
        <DialogDescription>Review printer health and print runs, then use the recovery actions available for your account.</DialogDescription>
      </DialogHeader>
      <RecoveryContent key={`${runtime.scope}:${printerId || ""}`} {...{ runtime, context }}
        printerId={isUuid(printerId) ? printerId : undefined} jobId={isUuid(jobId) ? jobId : undefined} />
    </DialogContent>
  </Dialog>;
}

function RecoveryContent({ runtime, context, printerId, jobId }: {
  runtime: NonNullable<ReturnType<typeof useManufacturerPrinterRuntime>>;
  context: (field: "jobId" | "printerId", value: string) => void;
  printerId?: string;
  jobId?: string;
}) {
  const { snapshot, scope, refresh } = runtime;
  const status = snapshot.remoteStatus;
  const readiness = buildSecurePrintReadiness(status);
  const [cursor, setCursor] = useState<PrintJobDTO | undefined>();
  const printers = snapshot.registeredPrinters.filter((row) => row.isActive);
  const activePrinter = printers.find((row) => row.printerRegistrationId && row.printerRegistrationId === status.registrationId &&
    row.nativePrinterId === status.selectedPrinterId);
  const printer = printerId ? printers.find((row) => row.id === printerId) : activePrinter;
  const list = useQuery({
    queryKey: ["printing-recovery", scope, "runs", printerId, cursor?.id],
    queryFn: async () => unwrapParsedApiResponse(
      await apiClient.listPrintJobs({
        limit: pageSize + 1, recovery: true, printerId, force: true,
        beforeAt: cursor ? cursor.createdAt : undefined, beforeId: cursor?.id,
      }), printJobArraySchema, "Recovery runs could not be loaded."
    ),
  });
  const rows = list.data?.slice(0, pageSize) || [];
  return <>
    <section className="space-y-2 rounded-md border p-3 text-sm" aria-label="Printer health">
      <p>Connector connection: {status.connected && !status.stale ? "Connected" : "Unavailable"}</p>
      <label className="block">Saved printer{" "}
        <select className="rounded border bg-background p-1" value={printerId || ""} onChange={(event) => context("printerId", event.target.value)}>
          <option value="">All printers</option>
          {printers.map(row => <option key={row.id} value={row.id}>{row.name}</option>)}
          {printerId && !printer && <option value={printerId}>Unavailable printer</option>}
        </select>
      </label>
      <p>Current saved profile: {printer?.name || "No matching saved printer"}</p>
      <p>Selected queue: {status.selectedPrinterName || snapshot.preferredPrinterId || "Unavailable"}</p>
      <p>Setup verification: {printer?.diagnosticVerification?.status === "OPERATOR_VERIFIED" ? "Verified" : "Unverified or unavailable"}</p>
      <p>New print work: {printerId && printer?.id !== activePrinter?.id ? "Check the selected printer" : readiness.ready ? "Ready" : "Blocked"}</p>
      <p>{readiness.summary}</p>
      {snapshot.inventoryDisplay?.stale ? <p>Discovery {snapshot.inventoryDisplay.state}. Showing last-known printers from {snapshot.inventoryDisplay.lastSuccessfulAt}. These readings cannot authorize dispatch.</p> : null}
      {status.lastHeartbeatAt ? <p>Last trusted status timestamp: {status.lastHeartbeatAt}</p> : null}
      <Button variant="outline" onClick={() => void refresh({ force: true })} disabled={runtime.checking}>Refresh printer status</Button>
    </section>
    <details className="space-y-2 rounded-md border p-3 text-sm">
      <summary className="cursor-pointer font-medium">Recover an interrupted printer</summary>
      <ol className="list-decimal space-y-1 pl-5">
        <li>Find the interrupted run below and stop it when Stop is available. Keep any labels already produced.</li>
        <li>Inspect the physical labels and the printer queue. Record uncertain results on the run.</li>
        <li>Prepare a maintenance hold and wait for the connector to verify the drain. Follow the printer’s supported procedure for clearing jams or changing media or ribbon.</li>
        <li>Release the hold after maintenance. Reconnect and refresh printer status. A separate unresolved print run can still block printing.</li>
      </ol>
      {activePrinter && printer?.id === activePrinter.id && status.connected && !status.stale &&
        <PrinterMaintenanceHold printers={[activePrinter]} selectedPrinterId={status.selectedPrinterId || ""} />}
      {printer?.connectionType === "LOCAL_AGENT" && printer.printerRegistrationId &&
        <PrinterReplacementActions key={printer.id} printer={printer} onRetired={() => { void refresh({ force: true }); }} />}
    </details>
    {printers.filter(row => row.diagnosticRecovery || ["WAITING_FOR_ACK", "AWAITING_OPERATOR", "ATTEMPTS_EXHAUSTED", "EXPIRED", "RECOVERY_REQUIRED", "RECOVERY_REQUESTED"].includes(row.diagnosticVerification?.status || ""))
      .map(row => <p className="text-sm" key={row.id}>{row.name} has a diagnostic to review. Reconnect its registered connector if it is offline.</p>)}
    <PrinterDiagnosticRecovery status={status} currentPrinters={printers} refresh={() => refresh({ force: true })} />
    <section aria-label="Paused and stopped runs" className="space-y-2">
      <h3 className="font-semibold">Print runs to review</h3>
      {list.isPending && <p role="status">Loading print runs…</p>}
      {list.isError && <p role="alert">Recovery runs could not be loaded. <Button variant="outline" onClick={() => void list.refetch()}>Retry</Button></p>}
      {list.data && rows.length === 0 && <p>No further recovery runs in this scope.</p>}
      {rows.map(run => <Button key={run.id} variant={run.id === jobId ? "default" : "outline"} onClick={() => context("jobId", run.id)}>
        {run.jobNumber || "Print run"} · {run.status}
      </Button>)}
      {cursor && <Button variant="ghost" onClick={() => setCursor(undefined)}>First page</Button>}
      {list.data && list.data.length > pageSize && <Button variant="ghost" onClick={() => setCursor(rows[rows.length - 1])}>Next runs</Button>}
    </section>
    {jobId && <RecoveryRun key={jobId} jobId={jobId} scope={scope} printers={printers} printerReady={(printJob) =>
      readiness.ready && Boolean(activePrinter && (printJob.printer?.id ?? printJob.runSummary?.printer?.id) === activePrinter.id)} onChanged={() => {
      void list.refetch();
      void refresh({ force: true });
    }} />}
    <p className="text-sm">A run can keep protected identities after it stops. Once printer recovery is complete, check Batches for independently eligible labels. Current printer and batch checks still apply.</p>
    <div className="flex flex-wrap gap-2">
      <Button asChild variant="outline"><Link to={APP_PATHS.batches}>Review batches and eligible inventory</Link></Button>
      <Button asChild variant="outline"><Link to={APP_PATHS.support}>Contact support</Link></Button>
    </div>
  </>;
}

function RecoveryRun({ jobId, scope, onChanged, printerReady, printers }: {
  jobId: string; scope: string; onChanged: () => void; printerReady: (job: PrintJobDTO) => boolean;
  printers: Parameters<typeof PrinterMaintenanceHold>[0]["printers"];
}) {
  const queryClient = useQueryClient();
  const [reason, setReason] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const job = useQuery({
    queryKey: ["printing-recovery", scope, "job", jobId],
    queryFn: async () => (await unwrapParsedApiResponse(
      await apiClient.listPrintJobs({ recovery: true, jobId, limit: 1, force: true }),
      printJobArraySchema, "Print run information unavailable."
    ))[0] || null,
  });
  const run = job.data;
  const history = useQuery({
    queryKey: ["printing-recovery", scope, "audit", run?.batch?.id, run?.batch?.licenseeId],
    enabled: Boolean(showHistory && run?.batch?.id && run.batch.licenseeId),
    queryFn: async () => {
      const result = await apiClient.getManufacturerBatchHistory(run!.batch!.id!, run!.batch!.licenseeId!);
      if (!result.success) throw new Error("Batch history could not be loaded.");
      return result.data;
    },
  });
  useEffect(() => {
    if (!run?.id) return;
    return apiClient.streamPrintJobStatus(jobId, (event) => {
      if (event?.type !== "keepalive") void job.refetch({ cancelRefetch: false });
      if (event?.type === "execution_safety_changed") {
        onChanged();
        void queryClient.invalidateQueries({ queryKey: ["batches"] });
        void queryClient.invalidateQueries({ queryKey: ["printing-recovery", scope, "audit"] });
      }
    }, { recovery: true });
    // Keep one subscription for the selected, authorized job.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [jobId, scope, run?.id]);

  async function act(action: keyof typeof actions) {
    if (busy || !run?.runSummary?.allowedActions.includes(action)) return;
    if ((action === "resume" || action === "abandon") && !window.confirm(action === "resume"
      ? "Resume this print run? Eligible work may print immediately."
      : "Abandon this run? This does not make its reserved identities available.")) return;
    setBusy(true);
    setMessage("");
    try {
      const note = reason.trim();
      const result = await ({
        pause: () => apiClient.pausePrintJob(jobId, note),
        resume: () => apiClient.resumePrintJob(jobId),
        stop: () => apiClient.stopPrintJob(jobId, note),
        abandon: () => apiClient.abandonPrintJob(jobId),
        requestReissue: () => apiClient.createPrintReissueRequest(jobId, { reason: note }),
      }[action])();
      setMessage(result.success ? "Action recorded. Review the current status below." : sanitizePrinterUiError(result.error, "The action was declined. Review the current status."));
      if (result.success) setReason("");
    } catch {
      setMessage("The result could not be verified. Review the current run before retrying.");
    } finally {
      await job.refetch();
      onChanged();
      setBusy(false);
    }
  }

  async function requestRecovery(acknowledgement?: string) {
    if (busy || job.isError) return;
    setBusy(true);
    setMessage("");
    try {
      const result = await apiClient.operateLegacyPrinterRecovery(jobId, acknowledgement);
      if (!result.success) setMessage(sanitizePrinterUiError(result.error, "The recovery request was declined."));
    } catch {
      setMessage("The recovery request could not be verified. Refresh this run before retrying.");
    } finally {
      await job.refetch();
      setBusy(false);
    }
  }

  if (job.isPending) return <p role="status">Loading run details…</p>;
  if (!run) return <p role="alert">This print run could not be opened in your current scope.</p>;
  const allowed = job.isError ? [] : run.runSummary?.allowedActions || [];
  const needsRecovery = run.runSummary?.operationalStatus === "NEEDS_OPERATOR_ACTION";
  const missingReference = run.missingExecutionReferenceCount || 0;
  const phase = run.operatorRecovery?.phase;
  const executionSafety = run.runSummary?.executionSafety;
  const terminalReconciled = executionSafety === "TERMINAL_RECONCILED";
  const activated = terminalReconciled || phase === "ACTIVATED" || executionSafety === "VERIFIED" || executionSafety === "BOUNDED_ACTIVATED";
  const recoveryStatus = run.priorJobRecoveryRequired || phase === "FAILED" ? "Blocked by earlier work"
    : activated && printerReady(run) ? "Ready to continue"
    : activated || phase === "PREPARING" || phase === "VERIFYING" || phase === "ACTIVATING" ||
        executionSafety === "VERIFICATION_PENDING" || executionSafety === "ACTIVATION_PENDING"
      ? "Waiting for verification"
      : "Blocked by earlier work";
  const procedure = run.operatorRecovery?.procedure;
  const instructions = procedure === "ZEBRA_LINK_OS_USB_DRIVER" ? recoveryInstructions[procedure] : undefined;
  const terminalPrinter = import.meta.env.DEV && import.meta.env.VITE_TERMINAL_PRINT_RECONCILIATION === "true" &&
    !job.isError && run.status === "STOPPED" && needsRecovery && missingReference > 0 && !activated
    ? printers.find(printer => printer.id === (run.printer?.id ?? run.runSummary?.printer?.id)) : undefined;
  return <section className="space-y-3 rounded-md border p-3" aria-label="Selected print run">
    <h3 className="font-semibold">{run.jobNumber || "Print run"} · {run.status}</h3>
    {run.session?.status && <p className="text-sm">Session: {run.session.status}</p>}
    {job.isError && <p role="alert">Current recovery status is unavailable. Previously loaded details may be out of date.</p>}
    <ManufacturerPrintRunFacts job={run} />
    {terminalPrinter?.nativePrinterId && <PrinterMaintenanceHold printers={[terminalPrinter]}
      selectedPrinterId={terminalPrinter.nativePrinterId} terminalJobId={run.id} onChanged={() => {
        void job.refetch();
        onChanged();
      }} />}
    {!job.isError && (needsRecovery || run.priorJobRecoveryRequired || activated) &&
      <p role="status" className="font-semibold">{recoveryStatus}</p>}
    {run.priorJobRecoveryRequired && <p>An earlier run on this printer needs recovery before this run can dispatch.</p>}
    {run.reissueReasonCode && <p className="text-sm">{reissueReasons[run.reissueReasonCode]}</p>}
    {terminalReconciled && <p>Reconciliation recorded. Earlier label outcomes remain unknown and those labels remain protected.</p>}
    {!terminalReconciled && needsRecovery && missingReference > 0 && <section aria-label="Same-printer recovery" className="space-y-2">
      {run.operatorRecovery?.phase === "AVAILABLE" ?
        <Button disabled={busy || job.isError} onClick={() => void requestRecovery()}>Recover this printer</Button>
      : run.operatorRecovery?.phase === "AWAITING_OPERATOR" ?
        <>
          <p>{instructions || "No approved maintenance instructions are available for this printer profile. Contact support before taking action."}</p>
          <Button disabled={busy || job.isError || !instructions || !run.operatorRecovery.requestId}
            onClick={() => void requestRecovery(run.operatorRecovery?.requestId)}>I finished printer maintenance</Button>
        </>
      : <p role="status">{
        run.operatorRecovery?.phase === "PREPARING" ? "Preparing printer recovery." :
        run.operatorRecovery?.phase === "VERIFYING" ? "Verifying printer clearance." :
        run.operatorRecovery?.phase === "ACTIVATING" ? "Restoring printer readiness." :
        run.operatorRecovery?.phase === "ACTIVATED" ?
          (recoveryStatus === "Ready to continue" ? "Continue with independently eligible labels from Batches." : "Waiting for fresh status from this printer.") :
        run.operatorRecovery?.phase === "FAILED" ? "Recovery verification failed. Reconnect the qualified Connector and refresh this run." :
        "Same-printer recovery requires a connected Connector qualified for this printer and an eligible stopped run."
      }</p>}
    </section>}
    {needsRecovery && <>
      {typeof run.protectedCount === "number" && <p>Affected identities: {run.protectedCount}</p>}
      {missingReference > 0 ? <p role="status">
        Earlier work requires reconciliation. Protected labels with missing printer job records: {missingReference}.
        {run.runSummary?.executionSafety === "VERIFIED"
          ? " Printer execution has been cleared. The original labels remain protected."
          : run.runSummary?.executionSafety === "BOUNDED_ACTIVATED" || terminalReconciled
            ? " New MSCQR work may continue when the printer is ready. The original labels remain protected."
            : run.legacyClearanceConfigured
            ? " A qualified profile is configured. Keep the original connector journal. Clearance requires an eligible stopped run and the qualified connector."
            : " Keep the original Connector records and contact Support with this run reference. Checking the current printer status cannot settle the earlier work."}
      </p> : <p className="text-sm">
        Unknown physical output remains protected. Reconnect the original connector to recover any retained confirmation.
        Printer clearance requires an eligible stopped run, a supported printer and an idle queue.
      </p>}
      {!(missingReference > 0 && run.legacyClearanceConfigured) && run.recoveryQualification === "INELIGIBLE" && <p className="text-sm">Signed printer recovery is unavailable for this printer registration. Contact support with this run reference.</p>}
      {run.receiptRecoveryQualification === "INELIGIBLE" && <p className="text-sm">Receipt recovery has no qualified profile for this run.</p>}
      <PrintRetirementPanel jobId={jobId} onChanged={() => { void job.refetch(); onChanged(); }} />
    </>}
    {allowed.some(action => action === "pause" || action === "stop" || action === "requestReissue") &&
      <label className="block text-sm">Reason for recovery action
        <Textarea value={reason} onChange={(event) => setReason(event.target.value)} maxLength={500} />
      </label>}
    <div className="flex flex-wrap gap-2">
      {allowed.map(action => <Button key={action} variant="outline"
        disabled={busy || job.isFetching || ((action === "pause" || action === "stop" || action === "requestReissue") && reason.trim().length < 8)}
        onClick={() => void act(action)}>{actions[action]}</Button>)}
    </div>
    {message && <p role="status">{message}</p>}
    {run.batch?.id && run.batch.licenseeId &&
      <RecoveryBatchAccounting batchId={run.batch.id} licenseeId={run.batch.licenseeId} />}
    <h4 className="font-medium">Reissue approvals</h4>
    {run.recoveryRequests?.length ? <ul>{run.recoveryRequests.map(request => <li key={request.id}>
        {request.status === "PENDING" ? (request.targetApproverRole === "SUPER_ADMIN" ? "Awaiting Super Admin approval" : "Awaiting Licensee Admin review") : request.status}
        {request.status === "APPROVED" && <> · <Link to={`${APP_PATHS.batches}?${new URLSearchParams({ batchId: run.runSummary?.batchId || "", tab: "reissue", reissueRequestId: request.id })}`}>Open approved request in Batches</Link></>}
      </li>)}</ul> : <p>No reissue requests for this run.</p>}
    <Button variant="outline" onClick={() => setShowHistory(value => !value)}>{showHistory ? "Hide batch audit history" : "Show batch audit history"}</Button>
    {showHistory && (!run.batch?.licenseeId ? <p>Scoped batch history is unavailable for this run.</p>
      : history.isPending ? <p>Loading history…</p> : history.isError ? <p>History unavailable.</p>
      : <ul className="text-sm">{history.data?.events.map(event => <li key={event.id}>{event.createdAt} · {(event.action || event.eventType || "Event").replace(/_/g, " ")} · {event.actorLabel || "System"}</li>)}</ul>)}
  </section>;
}

function RecoveryBatchAccounting({ batchId, licenseeId }: { batchId: string; licenseeId: string }) {
  const [show, setShow] = useState(false);
  const allocation = useBatchAllocationMap(batchId, show, licenseeId);
  const selected = batchSchema.pick({ id: true, printAccounting: true }).safeParse(allocation.data?.selectedBatch);
  const counts = !allocation.isError && selected.success && selected.data.id === batchId
    ? selected.data.printAccounting : undefined;
  return <section aria-label="Batch label accounting" className="space-y-2">
    <Button variant="outline" onClick={() => setShow(value => !value)}>
      {show ? "Hide batch label accounting" : "Check independently available labels"}
    </Button>
    {show && (allocation.isFetching ? <p role="status">Checking label counts…</p> :
      counts ? <>
        {!counts.complete && <p role="status">These counts need reconciliation. Check the batch before continuing.</p>}
        <dl className="grid grid-cols-2 gap-x-4 text-sm">
        <dt>Independently available</dt><dd>{counts.available}</dd>
        <dt>Confirmed printed</dt><dd>{counts.confirmedPrinted}</dd>
        <dt>Awaiting recovery</dt><dd>{counts.awaitingRecovery}</dd>
        <dt>Retired or blocked</dt><dd>{counts.retiredBlocked}</dd>
        <dt>Reserved or in progress</dt><dd>{counts.reservedInProgress}</dd>
        <dt>Needs reconciliation</dt><dd>{counts.needsReconciliation}</dd>
      </dl></> : <p role="status">Label counts are unavailable. Check the batch before continuing.</p>)}
  </section>;
}
