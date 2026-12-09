import { useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import apiClient from "@/lib/api-client";
import type { RegisteredPrinterRow } from "@/lib/printer-diagnostics";

export function PrinterReplacementActions({ printer, onRetired }: {
  printer: Pick<RegisteredPrinterRow, "id" | "name">;
  onRetired: () => void;
}) {
  const [phase, setPhase] = useState<"initial" | "fenced" | "retired">("initial");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const pending = useRef(false);
  async function change(action: "request" | "retire") {
    if (pending.current) return;
    if (!window.confirm(action === "request"
      ? `Pause dispatch to all queues registered with ${printer.name} while you prepare a replacement?`
      : `Permanently retire the connector registration for ${printer.name} and all its saved queues?`)) return;
    pending.current = true;
    setBusy(true);
    setMessage("");
    try {
      const response = await apiClient.connectorMaintenance(printer.id, { action });
      if (!response.success || response.data?.dispatchFenced !== true ||
        (action === "retire" && response.data?.retired !== true)) {
        setMessage(response.error || "The server could not verify this step. Check printing status before continuing.");
        return;
      }
      setPhase(action === "request" ? "fenced" : "retired");
      setMessage(action === "request" ? "Dispatch is fenced. You can request retirement after in-flight work is resolved."
        : "Registration retired. Select and verify a different physical printer before starting a run.");
      if (action === "retire") onRetired();
    } catch {
      setMessage("The result is unavailable. Refresh printer status before continuing.");
    } finally {
      pending.current = false;
      setBusy(false);
    }
  }

  return <details className="space-y-2 rounded border p-2">
    <summary className="cursor-pointer">Replace an unrecoverable printer</summary>
    <p>These actions affect every saved queue on this connector registration. Keep the original printer out of service and preserve its labels and print history. Use a different physical printer for new work.</p>
    {phase === "initial" && <Button size="sm" variant="outline" disabled={busy} onClick={() => void change("request")}>
      Fence dispatch before retirement
    </Button>}
    {phase === "fenced" && <Button size="sm" variant="destructive" disabled={busy} onClick={() => void change("retire")}>
      Retire connector registration
    </Button>}
    {message && <p role="status">{message}</p>}
  </details>;
}
