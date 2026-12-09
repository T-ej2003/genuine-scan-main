import { useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { printObservationLabels, type PrintObservationOutcome } from "@/features/batches/types";
import apiClient from "@/lib/api-client";

export function PrintOutcomeForm({ jobId, itemId, attemptId, canVerifyQr, onRecorded }: {
  jobId: string;
  itemId: string;
  attemptId: string;
  canVerifyQr: boolean;
  onRecorded: () => void;
}) {
  const [outcome, setOutcome] = useState<PrintObservationOutcome | "">("");
  const [evidence, setEvidence] = useState("");
  const [qrScan, setQrScan] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const pendingId = useRef<string | undefined>(undefined);
  const submitting = useRef(false);
  const needsScan = outcome === "PRINTED_READABLE";

  async function save() {
    if (submitting.current || !outcome || evidence.trim().length < 8 || (needsScan && !qrScan.trim())) return;
    submitting.current = true;
    setBusy(true);
    setMessage("");
    pendingId.current ??= crypto.randomUUID();
    try {
      const result = await apiClient.recordPrintObservation(jobId, {
        itemId, attemptId, outcome, observationId: pendingId.current, evidence: evidence.trim(),
        ...(needsScan ? { qrScan: qrScan.trim() } : {}),
      });
      if (!result.success) {
        setMessage(result.error || "The inspection could not be saved.");
        return;
      }
      pendingId.current = undefined;
      setOutcome("");
      setQrScan("");
      setEvidence("");
      setMessage("Inspection recorded. The label and printer protections still apply.");
      onRecorded();
    } catch {
      setMessage("The result is unavailable. Retry with the same details to check the submission.");
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return <details className="basis-full">
    <summary className="cursor-pointer">Record physical inspection</summary>
    <form className="mt-2 space-y-2" onSubmit={event => { event.preventDefault(); void save(); }}>
      <fieldset disabled={busy} className="space-y-2">
        <label className="block">Physical outcome
          <select className="block rounded border bg-background p-1" value={outcome} onChange={event => {
            pendingId.current = undefined;
            setOutcome(event.target.value as PrintObservationOutcome | "");
            setQrScan("");
          }}>
            <option value="">Select an outcome</option>
            {Object.entries(printObservationLabels).map(([value, label]) => (
              <option key={value} value={value} disabled={value === "PRINTED_READABLE" && !canVerifyQr}>{label}</option>
            ))}
          </select>
        </label>
        {!canVerifyQr && <p className="text-muted-foreground">The original QR cannot be verified from this run.</p>}
        {needsScan && <label className="block">Original QR scan link
          <Input type="password" autoComplete="off" maxLength={8192} value={qrScan} onChange={event => {
            pendingId.current = undefined;
            setQrScan(event.target.value);
          }} />
        </label>}
        <label className="block">Inspection notes
          <Textarea maxLength={500} value={evidence} onChange={event => {
            pendingId.current = undefined;
            setEvidence(event.target.value);
          }} />
        </label>
        <p className="text-muted-foreground">Paste the scanned link without opening it. Keep the link out of your notes. An inspection does not activate the label or clear the printer.</p>
        <Button size="sm" disabled={busy || !outcome || evidence.trim().length < 8 || (needsScan && !qrScan.trim())}>Save inspection</Button>
      </fieldset>
      {message && <p role="status">{message}</p>}
    </form>
  </details>;
}
