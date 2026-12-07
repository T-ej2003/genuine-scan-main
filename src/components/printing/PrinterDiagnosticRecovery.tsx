import { useEffect, useState } from "react";

import { PrinterDiagnosticVerificationForm } from "./PrinterDiagnosticVerificationForm";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import apiClient from "@/lib/api-client";
import { sanitizePrinterUiError } from "@/lib/printer-user-facing";
import type { PrinterConnectionStatusDTO, RegisteredPrinterDTO } from "../../../shared/contracts/runtime/printing";

export const isWaitingForPrinterDiagnosticAck = (status: PrinterConnectionStatusDTO | null, printerId: string) => {
  const diagnostic = status?.diagnosticVerification;
  return diagnostic?.printerId === printerId && diagnostic.status === "WAITING_FOR_ACK"
    && Date.parse(diagnostic.dispatchExpiresAt) > Date.now();
};

export function PrinterDiagnosticRecovery({ status, currentPrinters, refresh }: {
  status: PrinterConnectionStatusDTO | null;
  currentPrinters: RegisteredPrinterDTO[];
  refresh: () => Promise<unknown> | undefined;
}) {
  const { toast } = useToast();
  const [closing, setClosing] = useState(false);
  const [deadlineCheck, setDeadlineCheck] = useState(0);

  const matchingPrinters = (status?.diagnosticRecoveryRequired || status?.diagnosticVerification) && status ? currentPrinters.filter(row => row.connectionType === "LOCAL_AGENT"
    && row.printerRegistrationId === status.registrationId
    && [row.id, row.nativePrinterId].includes(status.selectedPrinterId)
    && (!status.printerId || [row.id, row.nativePrinterId].includes(status.printerId))) : [];
  const printer = matchingPrinters.length === 1 ? matchingPrinters[0] : undefined;
  const verification = status?.diagnosticVerification?.printerId === printer?.id ? status?.diagnosticVerification : null;
  const diagnosticId = status?.diagnosticRecoveryId;
  const recovery = printer?.diagnosticRecovery;
  const deadline = verification?.diagnosticId === diagnosticId && verification?.recoveryEligibleAt
    ? Date.parse(verification.recoveryEligibleAt)
    : recovery && recovery.diagnosticId === diagnosticId ? Date.parse(recovery.expiresAt) : NaN;
  const needsWait = Number.isFinite(deadline) && deadline > Date.now();
  useEffect(() => {
    if (!needsWait) return;
    const timer = window.setTimeout(() => setDeadlineCheck(check => check + 1), Math.min(deadline - Date.now(), 2_147_483_647));
    return () => window.clearTimeout(timer);
  }, [deadline, deadlineCheck, needsWait]);

  if (!status?.diagnosticRecoveryRequired) return verification
    ? <PrinterDiagnosticVerificationForm key={verification.diagnosticId} verification={verification} refresh={refresh} />
    : null;
  const closeDiagnostic = async () => {
    if (!printer || !diagnosticId || closing || !(Date.now() >= deadline)) return;
    setClosing(true);
    try {
      const result = await apiClient.closeDiagnosticAsUnknown(printer.id, diagnosticId);
      toast(result.success
        ? result.data?.status === "UNKNOWN"
          ? { title: "Printer test closed", description: "The original test cannot be sent again. Its print outcome remains unknown." }
          : { title: "Waiting for the connector", description: "The connector must block the original test before it can be closed." }
        : { title: "Could not close the printer test", description: sanitizePrinterUiError(result.error, "Refresh printer status and try again."), variant: "destructive" });
      await refresh();
    } finally {
      setClosing(false);
    }
  };

  return (
    <div className="space-y-2 rounded-lg border p-3" role="status">
      {verification && <PrinterDiagnosticVerificationForm key={verification.diagnosticId} verification={verification} refresh={refresh} />}
      <p className="font-medium">Previous printer test needs review</p>
      <p className="text-sm text-muted-foreground">
        MSCQR could not verify that the test printed. Closing it as unknown keeps the original record and blocks a repeat.
      </p>
      {(!status.connected || status.stale || status.signedAttestation?.fresh === false) && (
        <p className="text-sm">Open the connector on the original workstation and refresh printer status to restore its connection.</p>
      )}
      {status.diagnosticRecoveryRequested ? (
        <p className="text-sm">Waiting for the selected connector to finish closing the test. Keep it running.</p>
      ) : printer && diagnosticId && Number.isFinite(deadline) ? (
        <>
          {needsWait && <p className="text-sm">The test is still unresolved. You can close it as unknown after {new Date(deadline).toLocaleString(undefined, { timeZoneName: "short" })}.</p>}
          <Button type="button" variant="outline" disabled={closing || needsWait} onClick={() => void closeDiagnostic()}>
            Close previous test as unknown
          </Button>
        </>
      ) : printer && diagnosticId ? (
        <p className="text-sm">The recovery deadline is unavailable. Refresh printer status to check the original test.</p>
      ) : (
        <p className="text-sm">Connect the original printer and refresh its status.</p>
      )}
    </div>
  );
}
