import { useState } from "react";
import { Button } from "@/components/ui/button";
import apiClient from "@/lib/api-client";
import type { RegisteredPrinterRow } from "@/lib/printer-diagnostics";

const connectorOrigin = String(import.meta.env.VITE_PRINT_AGENT_URL || "http://127.0.0.1:17866").replace(/\/+$/, "");
type Operation = "hold-request" | "hold-ready" | "hold-release";

async function localPost(path: string, body: unknown) {
  const response = await fetch(`${connectorOrigin}/maintenance/${path}`, {
    method: "POST", cache: "no-store", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const result = await response.json();
  if (!response.ok || result?.success !== true) throw new Error("The connector could not verify this maintenance step.");
  return result.data;
}

async function submitProof(printerId: string, operation: Operation, ticket: { attemptId: string; tokenHash: string }) {
  const response = await apiClient.connectorMaintenance(printerId, {
    action: "hold-challenge", operation, attemptId: ticket.attemptId, tokenHash: ticket.tokenHash,
  });
  if (!response.success || !response.data?.challenge) throw new Error("Printer maintenance authorization is unavailable.");
  const proof = await localPost("hold-proof", response.data.challenge);
  const result = await apiClient.connectorMaintenance(printerId, { action: operation,
    statement: proof.statement, signature: proof.signature });
  if (!result.success || !result.data) throw new Error("The server could not verify this maintenance step.");
  return result.data;
}

export function PrinterMaintenanceHold({ printers, selectedPrinterId }: {
  printers: RegisteredPrinterRow[]; selectedPrinterId: string;
}) {
  if (!selectedPrinterId) return null;
  const matches = printers.filter(printer => printer.isActive && printer.connectionType === "LOCAL_AGENT"
    && printer.nativePrinterId === selectedPrinterId);
  return matches.length === 1 ? <MaintenanceActions key={matches[0].id} printerId={matches[0].id} /> : null;
}

function MaintenanceActions({ printerId }: { printerId: string }) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  async function change(release: boolean) {
    if (busy) return;
    setBusy(true);
    setMessage("");
    try {
      const ticket = await localPost("hold-ticket", { printerId, create: !release });
      if (release) {
        if (ticket.released !== true) {
          const result = await submitProof(printerId, "hold-release", ticket);
          if (result.released !== true || result.dispatchFenced !== false) throw new Error("The maintenance hold remains active.");
        }
        await localPost("hold-finish", { printerId });
        setMessage("Release accepted. Refresh printer status after the connector restarts.");
      } else {
        if (ticket.dispatchFenced !== true) {
          const result = await submitProof(printerId, "hold-request", ticket);
          if (result.dispatchFenced !== true) throw new Error("The server did not confirm that printing is paused.");
        }
        const result = await submitProof(printerId, "hold-ready", ticket);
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
      <div className="text-sm font-medium">Printer maintenance</div>
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="outline" disabled={busy} onClick={() => void change(false)}>Prepare maintenance hold</Button>
        <Button size="sm" variant="outline" disabled={busy} onClick={() => void change(true)}>Release maintenance hold</Button>
      </div>
      {message && <p className="text-sm text-muted-foreground" role="status">{message}</p>}
    </div>
  );
}
