import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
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
import { buildSecurePrintReadiness } from "@/lib/secure-printer-readiness";
import { printJobArraySchema, type PrintJobDTO } from "../../../shared/contracts/runtime/printing";
import { PrinterDiagnosticRecovery } from "./PrinterDiagnosticRecovery";

const pageSize = 20;
const isUuid = (value: string | null): value is string =>
  Boolean(value && /^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/i.test(value));
const reissueReasons = {
  BATCH_NOT_ELIGIBLE: "The batch lifecycle or suspension prevents reissue.",
  EXECUTION_UNRESOLVED: "The original run still has an unresolved execution obligation.",
  ORIGINAL_IDENTITIES_NOT_PROVEN_REUSABLE: "All original identities must still be bound, valid and proven unissued.",
  REQUEST_ALREADY_EXISTS: "An open reissue request already exists.",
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
      <p>Production readiness: {printerId && printer?.id !== activePrinter?.id ? "Check the selected printer" : readiness.ready ? "Ready" : "Blocked"}</p>
      <p>{readiness.summary}</p>
      {snapshot.inventoryDisplay?.stale ? <p>Discovery {snapshot.inventoryDisplay.state}. Showing last-known printers from {snapshot.inventoryDisplay.lastSuccessfulAt}. These readings cannot authorize dispatch.</p> : null}
      {status.lastHeartbeatAt ? <p>Last trusted status timestamp: {status.lastHeartbeatAt}</p> : null}
      <Button variant="outline" onClick={() => void refresh({ force: true })} disabled={runtime.checking}>Refresh printer status</Button>
    </section>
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
    {jobId && <RecoveryRun key={jobId} jobId={jobId} scope={scope} onChanged={() => {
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

function RecoveryRun({ jobId, scope, onChanged }: { jobId: string; scope: string; onChanged: () => void }) {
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

  if (job.isPending) return <p role="status">Loading run details…</p>;
  if (!run) return <p role="alert">This print run could not be opened in your current scope.</p>;
  const allowed = job.isError ? [] : run.runSummary?.allowedActions || [];
  const needsRecovery = run.runSummary?.operationalStatus === "NEEDS_OPERATOR_ACTION";
  const missingReference = run.missingExecutionReferenceCount || 0;
  return <section className="space-y-3 rounded-md border p-3" aria-label="Selected print run">
    <h3 className="font-semibold">{run.jobNumber || "Print run"} · {run.status}</h3>
    {run.session?.status && <p className="text-sm">Session: {run.session.status}</p>}
    {job.isError && <p role="alert">Current recovery status is unavailable. Previously loaded details may be out of date.</p>}
    <ManufacturerPrintRunFacts job={run} />
    {run.priorJobRecoveryRequired && <p>An earlier run on this printer needs recovery before this run can dispatch.</p>}
    {run.reissueReasonCode && <p className="text-sm">{reissueReasons[run.reissueReasonCode]}</p>}
    {needsRecovery && <>
      {typeof run.protectedCount === "number" && <p>Affected identities: {run.protectedCount}</p>}
      {missingReference > 0 ? <p role="status">
        A required device reference is missing for {missingReference} unresolved label(s).
        {run.runSummary?.executionSafety === "VERIFIED"
          ? " Printer execution has been cleared. The original labels remain protected."
          : run.legacyClearanceConfigured
            ? " A qualified profile is configured. Keep the original connector journal. Clearance requires an eligible stopped run and the qualified connector."
            : " Keep the original connector journal and contact support with this run reference."}
      </p> : <p className="text-sm">
        Unknown physical output remains protected. A qualified connector can recover a retained original receipt.
        Signed printer clearance requires an eligible stopped run, a qualified device and no competing printer work.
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
