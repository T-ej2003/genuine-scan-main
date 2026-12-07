import type { MutableRefObject } from "react";
import apiClient from "@/lib/api-client";
import { encodeAutomaticPrinterReport, SUPPORT_AUTOMATIC_BODY_BYTES } from "@/lib/support-diagnostics";
import { PRINTER_FAILURE_AUTO_REPORT_COOLDOWN_MS } from "./print-workflow-utils";
import { buildSecurePrintReadiness } from "@/lib/secure-printer-readiness";
import type { LocalPrinterRow, PrinterConnectionStatus } from "./types";

export function createBatchPrinterFailureReporter({ selectedPrinterId, printerStatus, detectedPrinters, printerFailureReportRef, printerFailureInFlightRef }: {
  selectedPrinterId: string;
  printerStatus: PrinterConnectionStatus;
  detectedPrinters: LocalPrinterRow[];
  printerFailureReportRef: MutableRefObject<{ signature: string; at: number }>;
  printerFailureInFlightRef: MutableRefObject<boolean>;
}) {
  return async (params: {
    context: string;
    reason: string;
    diagnostics?: Record<string, unknown>;
  }) => {
    const now = Date.now();
    const signature = `${params.context}|${params.reason}|${
      selectedPrinterId || printerStatus.selectedPrinterId || printerStatus.printerId || ""
    }`;

    if (
      printerFailureReportRef.current.signature === signature &&
      now - printerFailureReportRef.current.at < PRINTER_FAILURE_AUTO_REPORT_COOLDOWN_MS
    ) {
      return true;
    }
    if (printerFailureInFlightRef.current) return true;

    printerFailureInFlightRef.current = true;
    printerFailureReportRef.current = { signature, at: now };

    try {
      const multipart = await encodeAutomaticPrinterReport("Automatic Batches printer report", {
        printerCount: detectedPrinters.length,
        readiness: buildSecurePrintReadiness(printerStatus).reasonCode,
        selectionPresent: Boolean(selectedPrinterId),
      });
      if (multipart.body.size > SUPPORT_AUTOMATIC_BODY_BYTES) return false;
      const response = await apiClient.createSupportIssueReport(multipart);
      return Boolean(response.success);
    } catch {
      // Avoid interrupting print flow when auto-reporting fails.
      return false;
    } finally {
      printerFailureInFlightRef.current = false;
    }
  };

}
