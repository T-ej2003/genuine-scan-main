import { useState } from "react";

import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import apiClient from "@/lib/api-client";
import { sanitizePrinterUiError } from "@/lib/printer-user-facing";
import type { PrinterConnectionStatusDTO, RegisteredPrinterDTO } from "../../../shared/contracts/runtime/printing";

export function PrinterDiagnosticRecovery({ status, currentPrinters, refresh }: {
  status: PrinterConnectionStatusDTO | null;
  currentPrinters: RegisteredPrinterDTO[];
  refresh: () => Promise<unknown> | undefined;
}) {
  const { toast } = useToast();
  const [closing, setClosing] = useState(false);
  if (!status?.diagnosticRecoveryRequired) return null;

  const matchingPrinters = currentPrinters.filter(row => row.connectionType === "LOCAL_AGENT"
    && row.printerRegistrationId === status.registrationId
    && [row.id, row.nativePrinterId].includes(status.selectedPrinterId)
    && (!status.printerId || [row.id, row.nativePrinterId].includes(status.printerId)));
  const printer = matchingPrinters.length === 1 ? matchingPrinters[0] : undefined;
  const diagnosticId = status.diagnosticRecoveryId;
  const closeDiagnostic = async () => {
    if (!printer || !diagnosticId || closing) return;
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
      <p className="font-medium">Previous printer test needs review</p>
      <p className="text-sm text-muted-foreground">
        MSCQR could not verify that the test printed. Closing it as unknown keeps the original record and blocks a repeat.
      </p>
      {(!status.connected || status.stale || status.signedAttestation?.fresh === false) && (
        <p className="text-sm">Open the connector on the original workstation and refresh printer status to restore its connection.</p>
      )}
      {status.diagnosticRecoveryRequested ? (
        <p className="text-sm">Waiting for the selected connector to finish closing the test. Keep it running.</p>
      ) : printer && diagnosticId ? (
        <Button type="button" variant="outline" disabled={closing} onClick={() => void closeDiagnostic()}>
          Close previous test as unknown
        </Button>
      ) : (
        <p className="text-sm">Connect the original printer and refresh its status.</p>
      )}
    </div>
  );
}
