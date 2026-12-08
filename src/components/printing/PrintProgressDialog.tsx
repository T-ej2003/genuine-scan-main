import { PrintingRecoveryLink } from "@/components/printing/PrintingRecoveryLink";
import React from "react";
import { AlertTriangle, CircleCheckBig, Loader2, Printer } from "lucide-react";

import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Progress } from "@/components/ui/progress";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { priorPrintRecoveryGuidance } from "@/lib/secure-printer-readiness";
import type { PrintJobRow } from "@/features/batches/types";

type PrintProgressDialogProps = {
  open: boolean;
  phase: string;
  total: number;
  printed: number;
  remaining: number;
  currentCode?: string | null;
  printerName?: string | null;
  modeLabel?: string;
  error?: string | null;
  notice?: string | null;
  printJobId?: string;
  activeJob?: PrintJobRow | null;
  confirmedJob?: PrintJobRow | null;
  onStop?: (job: PrintJobRow) => void;
  onRefresh?: () => void;
  printControlBusyJobId?: string | null;
  printControlSubmitting?: boolean;
  refreshBusy?: boolean;
  refreshDisabled?: boolean;
  onOpenChange?: (open: boolean) => void;
};

export function PrintProgressDialog(props: PrintProgressDialogProps) {
  const confirmedJob = props.confirmedJob || null;
  const safeTotal = Math.max(0, Number(confirmedJob?.session?.totalItems ?? confirmedJob?.itemCount ?? confirmedJob?.quantity ?? props.total ?? 0));
  const safePrinted = Math.max(0, Number(confirmedJob?.session?.confirmedItems ?? props.printed ?? 0));
  const safeRemaining = confirmedJob
    ? Math.max(0, Number(confirmedJob.session?.remainingToPrint ?? safeTotal - safePrinted))
    : Math.max(0, Number(props.remaining ?? safeTotal - safePrinted));
  const progressValue = safeTotal > 0 ? Math.max(0, Math.min(100, Math.round((safePrinted / safeTotal) * 100))) : 0;
  const normalizedPhase = String(props.phase || "").trim().toLowerCase();
  const normalizedError = String(props.error || "").trim().toLowerCase();
  const failedBeforePrint =
    Boolean(props.error) &&
    (normalizedPhase.includes("failed before print") ||
      normalizedError.includes("blocked before reaching the printer") ||
      normalizedError.includes("payload rejected before print") ||
      normalizedError.includes("generated zebra zpl looks unsafe"));
  const isCompleted = !props.error && Boolean(confirmedJob) && (
    confirmedJob?.status === "CONFIRMED" ||
    (confirmedJob?.session?.status === "COMPLETED" && safeTotal > 0 && safePrinted >= safeTotal)
  );
  const activeJob = props.activeJob || null;
  const activeSessionStatus = String(activeJob?.session?.status || "").toUpperCase();
  const activePipelineState = String(activeJob?.pipelineState || "").toUpperCase();
  const activeStatus = String(activeJob?.status || "").toUpperCase();
  const activeTotal = Number(activeJob?.session?.totalItems || activeJob?.itemCount || activeJob?.quantity || safeTotal || 0);
  const activeConfirmed = Number(activeJob?.session?.confirmedItems ?? safePrinted ?? 0);
  const activeTerminal =
    isCompleted ||
    activeStatus === "CONFIRMED" ||
    activeStatus === "PARTIALLY_COMPLETED" ||
    activePipelineState === "STOPPED" ||
    ["COMPLETED", "FAILED", "CANCELLED", "STOPPED"].includes(activeSessionStatus) ||
    ["FAILED", "CANCELLED", "STOPPED"].includes(activeStatus) ||
    (activeTotal > 0 && activeConfirmed >= activeTotal);
  const stoppedOrPartial =
    !props.error &&
    (normalizedPhase.includes("stopped") ||
      normalizedPhase === "partially completed" ||
      activeStatus === "PARTIALLY_COMPLETED" ||
      activePipelineState === "STOPPED" ||
      activeSessionStatus === "STOPPED");
  const recoveryBlocked = !activeTerminal && Boolean((confirmedJob || activeJob)?.priorJobRecoveryRequired);
  const activeRunnable =
    ["PENDING", "SENT"].includes(activeStatus) ||
    ["ACTIVE", "RESUME_PENDING", "RETRY_WAITING"].includes(activeSessionStatus) ||
    ["PRINT_CONFIRMED", "PRINTER_ACKNOWLEDGED", "QUEUED"].includes(activePipelineState) ||
    normalizedPhase.includes("local print session active") ||
    normalizedPhase.includes("waiting for printer confirmation") ||
    normalizedPhase.includes("preparing printer job") ||
    normalizedPhase.includes("waiting for connector") ||
    (activeTotal > 0 && activeConfirmed < activeTotal);
  const showControls = Boolean(activeJob && !activeTerminal && !stoppedOrPartial && activeRunnable);
  const controlsBusy = Boolean(
    activeJob && (props.printControlBusyJobId === activeJob.id || props.printControlSubmitting || props.refreshBusy)
  );
  const dialogTitle = failedBeforePrint
    ? "Print did not start"
    : props.error
    ? "Print needs attention"
    : stoppedOrPartial
      ? "Print run stopped"
      : isCompleted
        ? "Print completed"
        : recoveryBlocked ? "Print run blocked" : "Printing in progress";
  const dialogDescription = failedBeforePrint
    ? "The secure payload was rejected before any physical label reached the printer queue."
    : props.error
    ? "Review the failure details before retrying or closing this session."
    : stoppedOrPartial
      ? "Confirmed labels stay recorded. Review item evidence before requesting recovery."
    : isCompleted
      ? "All labels for the current secure print session were confirmed."
      : recoveryBlocked
        ? "A previous run on this printer still needs recovery. This run keeps its reserved labels."
        : "Live direct-print status for your current secure print session.";

  return (
    <Dialog open={props.open} onOpenChange={props.onOpenChange}>
      <DialogContent className="sm:max-w-[560px]">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Printer className="h-4 w-4" />
            {dialogTitle}
          </DialogTitle>
          <DialogDescription>{dialogDescription}</DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          <div className="min-h-[92px] rounded-md border p-3">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="secondary">{props.modeLabel || "Auto path"}</Badge>
              <Badge variant="outline">{confirmedJob?.printer?.name || props.printerName || "Default printer"}</Badge>
              <Badge variant={props.error || recoveryBlocked ? "destructive" : "default"}>
                {failedBeforePrint ? "Failed before print" : recoveryBlocked ? "Previous print recovery required" : props.phase}
              </Badge>
            </div>
            {props.currentCode ? <div className="mt-2 text-xs text-muted-foreground">Processing the next approved label.</div> : null}
            {props.error ? <div className="mt-2 text-xs text-destructive">{props.error}</div> : null}
            {!props.error && props.notice ? <div className="mt-2 text-xs text-amber-700">{props.notice}</div> : null}
            {confirmedJob ? <div className="mt-2 text-xs text-muted-foreground">Job {confirmedJob.jobNumber || confirmedJob.id} · {confirmedJob.status} · {safePrinted.toLocaleString()} confirmed</div> : null}
            {isCompleted ? <div className="mt-1 text-xs text-muted-foreground">Customer eligibility: confirmed QR labels are checked individually for batch and security restrictions.</div> : null}
          </div>

          <div className="min-h-[62px] space-y-2">
            <div className="flex items-center justify-between text-sm">
              <span>{safePrinted.toLocaleString()} printed</span>
              <span>{safeRemaining.toLocaleString()} remaining</span>
            </div>
            <Progress value={progressValue} className="h-3" />
            <div className="text-xs text-muted-foreground">
              {safeTotal.toLocaleString()} total labels · {progressValue}% complete
            </div>
          </div>

          {failedBeforePrint ? (
            <div className="flex items-start gap-2 text-xs text-destructive">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <div>
                Print did not start. {safeRemaining.toLocaleString()} label{safeRemaining === 1 ? "" : "s"} remain recoverable after the payload fix.
              </div>
            </div>
          ) : isCompleted ? (
            <div className="flex items-center gap-2 text-xs text-emerald-700">
              <CircleCheckBig className="h-3.5 w-3.5" />
              Print run completed.
            </div>
          ) : stoppedOrPartial ? (
            <div className="flex items-center gap-2 text-xs text-amber-700">
              <CircleCheckBig className="h-3.5 w-3.5" />
              {safePrinted.toLocaleString()} of {safeTotal.toLocaleString()} labels confirmed. Only items proven unissued can be recovered.
            </div>
          ) : recoveryBlocked ? (
            <p className="text-xs text-amber-700">
              {priorPrintRecoveryGuidance}
            </p>
          ) : (
            <div className="flex items-center gap-2 text-xs text-muted-foreground">
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
              Print is still running. If this view closes, use View progress in the top printing status area.
            </div>
          )}

          {failedBeforePrint ? (
            <div className="flex flex-wrap justify-end gap-2 border-t pt-3">
              <Button type="button" variant="outline" size="sm" asChild>
                <a href="/printer-setup">Open printer setup</a>
              </Button>
              <Button type="button" variant="outline" size="sm" onClick={props.onRefresh} disabled={props.refreshBusy || props.refreshDisabled}>
                {props.refreshBusy ? "Refreshing..." : "Refresh connector"}
              </Button>
            </div>
          ) : showControls && activeJob ? (
            <div className="flex flex-wrap justify-end gap-2 border-t pt-3">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => props.onStop?.(activeJob)}
                disabled={controlsBusy}
              >
                Stop print run
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={props.onRefresh}
                disabled={controlsBusy || props.refreshDisabled}
              >
                {props.refreshBusy ? "Refreshing..." : "Refresh status"}
              </Button>
            </div>
          ) : null}
          {activeTerminal && props.onOpenChange ? (
            <div className="flex justify-end border-t pt-3">
              <Button type="button" size="sm" onClick={() => props.onOpenChange?.(false)}>Close</Button>
            </div>
          ) : null}
        </div>
        <PrintingRecoveryLink jobId={props.printJobId || activeJob?.id || confirmedJob?.id} onOpen={() => props.onOpenChange?.(false)} />
      </DialogContent>
    </Dialog>
  );
}
