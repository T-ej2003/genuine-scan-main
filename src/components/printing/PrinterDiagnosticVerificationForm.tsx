import { useEffect, useRef, useState, type FormEvent } from "react";

import { Button } from "@/components/ui/button";
import apiClient from "@/lib/api-client";
import type { DiagnosticVerificationDTO } from "../../../shared/contracts/runtime/printing";

export function PrinterDiagnosticVerificationForm({ verification, refresh }: {
  verification: DiagnosticVerificationDTO;
  refresh: () => Promise<unknown> | undefined;
}) {
  const [now, setNow] = useState(Date.now);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showProblem, setShowProblem] = useState(false);
  const [verified, setVerified] = useState(false);
  const [attemptsRemaining, setAttemptsRemaining] = useState<number | null>(null);
  const retryKey = useRef<string | null>(null);
  const remaining = Math.max(0, Math.ceil((Date.parse(verification.verificationExpiresAt || "") - now) / 1000));
  const usable = verification.status === "AWAITING_OPERATOR" && remaining > 0;
  const attempts = attemptsRemaining === null || verification.attemptsRemaining === null
    ? attemptsRemaining ?? verification.attemptsRemaining
    : Math.min(attemptsRemaining, verification.attemptsRemaining);

  useEffect(() => {
    if (!usable) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [usable]);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!usable || submitting || attempts === 0 || !(Date.now() < Date.parse(verification.verificationExpiresAt || ""))) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const code = data.get("verificationCode");
    if (typeof code !== "string" || !/^[0-9]{6}$/.test(code) || data.get("readable") !== "on") return;
    form.reset();
    const key = retryKey.current ?? crypto.randomUUID();
    setError(null);
    setSubmitting(true);
    try {
      const result = await apiClient.verifyPrinterDiagnostic(verification.printerId, verification.diagnosticId, code, key);
      retryKey.current = result.status && result.status < 500 ? null : key;
      if (result.success && result.data?.status === "OPERATOR_VERIFIED") setVerified(true);
      else {
        setError(result.error || "Verification could not be completed. Refresh the printer status and try again.");
        if (typeof result.data?.attemptsRemaining === "number") setAttemptsRemaining(result.data.attemptsRemaining);
      }
      await refresh();
    } catch {
      retryKey.current = key;
      setError("Verification could not be reached. Re-enter the same code to retry.");
    } finally {
      setSubmitting(false);
    }
  };

  if (verification.status === "UNKNOWN") return <p role="status">Test closed. The print outcome remains unknown.</p>;
  if (verification.status === "READY_TO_TEST") return <p role="status">The printer setup changed. Print a new test label to verify it.</p>;
  if (verified || verification.status === "OPERATOR_VERIFIED") {
    return <p role="status">Printer verified by operator.</p>;
  }
  if (verification.status === "WAITING_FOR_ACK") return <p role="status">Waiting for the connector to acknowledge the test label.</p>;
  if (verification.status === "ATTEMPTS_EXHAUSTED" || attempts === 0) return <p role="status">No verification attempts remain for this label.</p>;
  if (verification.status === "EXPIRED" || (verification.status === "AWAITING_OPERATOR" && !usable)) {
    return <p role="status">The verification window has expired.</p>;
  }
  if (!usable) return null;

  return (
    <form onSubmit={(event) => void submit(event)} className="space-y-2">
      <label className="block">
        Enter the verification code printed on your test label.
        <input name="verificationCode" type="password" data-html2canvas-ignore inputMode="numeric" autoComplete="off" pattern="[0-9]{6}"
          minLength={6} maxLength={6} required className="block rounded border bg-transparent p-2" />
      </label>
      <label className="block"><input type="checkbox" name="readable" required /> The printed label is readable.</label>
      <p className="text-sm">{remaining} seconds remaining{attempts === null ? "" : ` · ${attempts} attempts remaining`}</p>
      {error && <p role="alert">{error}</p>}
      <Button type="submit" disabled={submitting}>Verify printer</Button>
      <Button type="button" variant="outline" onClick={() => setShowProblem(true)}>Printing problem</Button>
      {showProblem && <p>Keep the original label or attempt. You can close the test as unknown after its recovery deadline.</p>}
    </form>
  );
}
