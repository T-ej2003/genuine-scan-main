import { useState } from "react";
import { postLocalConnectorMaintenance } from "./authorizeInstallerUpgrade";
import { Button } from "@/components/ui/button";
import apiClient from "@/lib/api-client";
import type { RegisteredPrinterRow } from "@/lib/printer-diagnostics";

type Operation = "hold-request" | "hold-ready" | "hold-release";
type TerminalDecision = { jobId: string; maintenanceCompleted: true;
  earlierOutputSegregated: true; delayedOutputRiskAccepted: true };

async function submitProof(printerId: string, operation: Operation, ticket: { attemptId: string; tokenHash: string },
  terminalReconciliation?: TerminalDecision) {
  const response = await apiClient.connectorMaintenance(printerId, {
    action: "hold-challenge", operation, attemptId: ticket.attemptId, tokenHash: ticket.tokenHash,
    ...(terminalReconciliation ? { terminalReconciliation } : {}),
  });
  if (!response.success || !response.data?.challenge) throw new Error("Printer maintenance authorization is unavailable.");
  const { data: proof } = await postLocalConnectorMaintenance("/maintenance/hold-proof", response.data.challenge);
  const result = await apiClient.connectorMaintenance(printerId, { action: operation,
    statement: proof.statement, signature: proof.signature });
  if (!result.success || !result.data) throw new Error("The server could not verify this maintenance step.");
  return result.data;
}

export function PrinterMaintenanceHold({ printers, selectedPrinterId, terminalJobId, onChanged }: {
  printers: Pick<RegisteredPrinterRow, "id" | "isActive" | "connectionType" | "nativePrinterId">[]; selectedPrinterId: string;
  terminalJobId?: string; onChanged?: () => void;
}) {
  if (!selectedPrinterId) return null;
  const matches = printers.filter(printer => printer.isActive && printer.connectionType === "LOCAL_AGENT"
    && printer.nativePrinterId === selectedPrinterId);
  return matches.length === 1 ? <MaintenanceActions key={matches[0].id} printerId={matches[0].id}
    terminalJobId={terminalJobId} onChanged={onChanged} /> : null;
}

function MaintenanceActions({ printerId, terminalJobId, onChanged }: {
  printerId: string; terminalJobId?: string; onChanged?: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [declared, setDeclared] = useState(false);

  async function change(release: boolean) {
    if (busy || (terminalJobId ? !declared :
      release && !window.confirm("Have you completed maintenance and inspected the queue? Request connector verification before ending the hold."))) return;
    const decision = terminalJobId ? {
      jobId: terminalJobId, maintenanceCompleted: true, earlierOutputSegregated: true, delayedOutputRiskAccepted: true,
    } as const : undefined;
    setBusy(true);
    setMessage("");
    try {
      const { data: ticket } = await postLocalConnectorMaintenance("/maintenance/hold-ticket", { printerId, create: !release });
      if (release) {
        if (ticket.released !== true) {
          const result = await submitProof(printerId, "hold-release", ticket, decision);
          if (result.released !== true || result.dispatchFenced !== false) throw new Error("The maintenance hold remains active.");
        }
        await postLocalConnectorMaintenance("/maintenance/hold-finish", { printerId });
        setMessage("Release accepted. Refresh printer status after the connector restarts.");
        onChanged?.();
      } else {
        if (ticket.dispatchFenced !== true) {
          const result = await submitProof(printerId, "hold-request", ticket, decision);
          if (result.dispatchFenced !== true) throw new Error("The server did not confirm that printing is paused.");
        }
        const result = await submitProof(printerId, "hold-ready", ticket, decision);
        if (result.ready !== true || result.dispatchFenced !== true) throw new Error("Printer drain could not be verified.");
        setMessage("Maintenance hold ready. New printing and diagnostics are paused.");
      }
    } catch (error) {
      const detail = error instanceof Error ? error.message : "Maintenance verification failed.";
      setMessage(`${detail} Check printing status before using the printer.`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-2 rounded-xl border p-4">
      <div className="text-sm font-medium">{terminalJobId ? "Reconcile stopped run" : "Printer maintenance"}</div>
      {terminalJobId && <label className="block text-sm">
        <input type="checkbox" checked={declared} onChange={event => setDeclared(event.target.checked)} />{" "}
        I completed printer maintenance, separated earlier output, and accept that delayed labels may still emerge.
        Earlier label outcomes will remain unknown.
      </label>}
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="outline" disabled={busy || Boolean(terminalJobId && !declared)}
          onClick={() => void change(false)}>{terminalJobId ? "Verify current printer state" : "Prepare maintenance hold"}</Button>
        <Button size="sm" variant="outline" disabled={busy || Boolean(terminalJobId && !declared)}
          onClick={() => void change(true)}>{terminalJobId ? "Record reconciliation and release hold" : "Release maintenance hold"}</Button>
      </div>
      {message && <p className="text-sm text-muted-foreground" role="status">{message}</p>}
    </div>
  );
}
