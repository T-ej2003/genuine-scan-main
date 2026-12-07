import type { MutableRefObject } from "react";
import apiClient from "@/lib/api-client";
import { buildSecurePrintReadiness } from "@/lib/secure-printer-readiness";
import { encodeAutomaticPrinterReport, SUPPORT_AUTOMATIC_BODY_BYTES } from "@/lib/support-diagnostics";
import { PRINTER_FAILURE_REPORT_COOLDOWN_MS } from "./manufacturerPrinterConnectionUtils";
import type { User } from "@/types";
import type { PrinterConnectionStatusDTO } from "../../../shared/contracts/runtime/printing.ts";

export function createManufacturerPrinterFailureReporter({ user, printerFailureReportRef, printerFailureInFlightRef, isCurrent }: {
  user: User | null;
  printerFailureReportRef: MutableRefObject<{ signature: string; at: number }>;
  printerFailureInFlightRef: MutableRefObject<boolean>;
  isCurrent: () => boolean;
}) {
  const isSecurePrinterStatusReady = (status?: PrinterConnectionStatusDTO | null) => buildSecurePrintReadiness(status).ready;
  return async (params: {
    localResult: Awaited<ReturnType<typeof apiClient.getLocalPrintAgentStatus>>;
    remoteStatus: PrinterConnectionStatusDTO | null;
    printers: Array<{ printerId: string; printerName: string }>;
  }) => {
    if (!user || user.role !== "manufacturer") return;
    const remoteReady = isSecurePrinterStatusReady(params.remoteStatus);
    if (remoteReady) {
      printerFailureReportRef.current = { signature: "", at: 0 };
      return;
    }

    const localReady = Boolean(params.localResult.success && (params.localResult.data as { connected?: boolean } | undefined)?.connected);
    if (localReady && params.remoteStatus?.compatibilityMode) return;

    const localError = String(params.localResult.error || "").trim();
    const remoteError = String(params.remoteStatus?.error || "").trim();
    const hasKnownPrinter =
      params.printers.length > 0 ||
      Boolean(params.remoteStatus?.selectedPrinterId || params.remoteStatus?.printerId);
    const errorSummary = `${localError} ${remoteError} ${String(params.remoteStatus?.trustReason || "")}`.toLowerCase();
    const agentUnavailable =
      errorSummary.includes("local print agent unavailable") ||
      errorSummary.includes("local print agent is unavailable") ||
      errorSummary.includes("heartbeat failed");

    if (!hasKnownPrinter && agentUnavailable) return;
    if (!hasKnownPrinter) return;

    const signature = [
      localError || "no-local-error",
      remoteError || "no-remote-error",
      String(params.remoteStatus?.trustReason || ""),
      String(params.remoteStatus?.connectionClass || ""),
      String(params.remoteStatus?.selectedPrinterId || params.remoteStatus?.printerId || ""),
    ].join("|");
    const now = Date.now();
    if (
      printerFailureReportRef.current.signature === signature &&
      now - printerFailureReportRef.current.at < PRINTER_FAILURE_REPORT_COOLDOWN_MS
    ) {
      return;
    }
    if (printerFailureInFlightRef.current) return;

    printerFailureInFlightRef.current = true;
    printerFailureReportRef.current = { signature, at: now };
    try {
      const multipart = await encodeAutomaticPrinterReport("Automatic printer connection report", {
        localReachable: params.localResult.success,
        localReady,
        printerCount: params.printers.length,
        readiness: buildSecurePrintReadiness(params.remoteStatus).reasonCode,
      });
      if (!isCurrent() || multipart.body.size > SUPPORT_AUTOMATIC_BODY_BYTES) return;
      await apiClient.createSupportIssueReport(multipart);
    } catch {
      // Keep the normal UX path clear.
    } finally {
      printerFailureInFlightRef.current = false;
    }
  };

}
