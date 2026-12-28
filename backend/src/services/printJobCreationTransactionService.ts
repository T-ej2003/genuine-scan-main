import { PrintDispatchMode, PrintPayloadType, PrinterConnectionType } from "@prisma/client";

import {
  createPrintingJob,
  readPrintingIssuanceTime,
  readPrintingProjection,
} from "../rls-waves/session-c/c02/printingLifecycleRepository";
import { getQrTokenExpiryDate, hashToken, randomNonce, signQrPayload } from "./qrTokenService";
import { classifyIndustrialZplPrinterProfile } from "../printing/zplCompatibilityContract";
import { resolvePayloadType } from "./printPayloadService";

type TransactionEventLogger = (event: string, data: Record<string, unknown>) => void;
type TransactionStageLogger = (stage: string, event: string, data?: Record<string, unknown>) => void;

export const createPrintJobRecords = async (params: {
  capability: string;
  requestId: string;
  batchId: string;
  printerId: string;
  quantity: number;
  rangeStart?: string | null;
  rangeEnd?: string | null;
  printLockTokenHash?: string | null;
  onEvent: TransactionEventLogger;
  onStage: TransactionStageLogger;
}) => {
  params.onStage("reservation_started", "reservation_started", {
    batchId: params.batchId,
    quantity: params.quantity,
    rangeStart: params.rangeStart || null,
    rangeEnd: params.rangeEnd || null,
  });
  const [readiness, printer] = await Promise.all([
    readPrintingProjection({
      capability: params.capability,
      requestId: params.requestId,
      operation: "PRINTABLE_ITEMS",
      subjectId: params.batchId,
      options: {
        limit: params.quantity,
        rangeStart: params.rangeStart || null,
        rangeEnd: params.rangeEnd || null,
      },
    }),
    readPrintingProjection({
      capability: params.capability,
      requestId: params.requestId,
      operation: "PRINTER",
      subjectId: params.printerId,
      options: { batchId: params.batchId },
    }),
  ]);
  if (!readiness?.batch) throw Object.assign(new Error("BATCH_NOT_FOUND"), { statusCode: 404 });
  if (!printer) throw Object.assign(new Error("PRINTER_NOT_FOUND"), { statusCode: 404 });
  const qrRows = Array.isArray(readiness.printableItems) ? readiness.printableItems.slice(0, params.quantity) : [];
  if (qrRows.length !== params.quantity) throw new Error(`NOT_ENOUGH_CODES:${qrRows.length}`);
  const payloadType = resolvePayloadType(printer);
  // Match printing_create_job before signing. AUTO is not a JSON reservation mode.
  if (printer.connectionType !== PrinterConnectionType.NETWORK_IPP) {
    const expected = ["ZPL", "TSPL", "SBPL", "EPL", "DPL", "HONEYWELL_DP", "HONEYWELL_FINGERPRINT", "IPL", "CPCL"]
      .includes(printer.commandLanguage) ? printer.commandLanguage : PrintPayloadType.ZPL;
    if (payloadType !== expected) throw new Error("PRINTER_ZPL_PROFILE_UNVERIFIED:payload_incompatible");
  }
  if (printer.connectionType === PrinterConnectionType.LOCAL_AGENT && payloadType === PrintPayloadType.ZPL) {
    const profile = classifyIndustrialZplPrinterProfile({
      printerName: printer.name,
      model: printer.model,
      languages: Array.isArray(printer.capabilitySummary?.languages) ? printer.capabilitySummary.languages : [],
      dpi: Number(printer.capabilitySummary?.dpi ?? printer.calibrationProfile?.dpi ?? 0) || null,
    });
    if (!profile.compatible) throw new Error(`PRINTER_ZPL_PROFILE_UNVERIFIED:${profile.reason}`);
  }

  const now = await readPrintingIssuanceTime();
  const expiresAt = getQrTokenExpiryDate(now);
  let cryptoMetadataLogged = false;
  const items = qrRows.map((qr: any) => {
    const nonce = randomNonce();
    const token = signQrPayload({
      qr_id: qr.id,
      batch_id: qr.batchId,
      licensee_id: qr.licenseeId,
      manufacturer_id: readiness.batch.manufacturerId || null,
      epoch: Number(qr.replayEpoch || 1),
      iat: Math.floor(now.getTime() / 1000),
      exp: Math.floor(expiresAt.getTime() / 1000),
      nonce,
    }, {
      onCryptoMetadata: (metadata) => {
        if (cryptoMetadataLogged) return;
        cryptoMetadataLogged = true;
        params.onEvent("crypto_metadata", { transactionStage: "print_job_prepare_tokens", ...metadata });
      },
    });
    return {
      qrCodeId: qr.id,
      tokenNonce: nonce,
      tokenHash: hashToken(token),
      tokenIssuedAt: now.toISOString(),
      tokenExpiresAt: expiresAt.toISOString(),
    };
  });
  const printMode = printer.connectionType as PrintDispatchMode;
  params.onStage("print_job_creation_started", "print_job_creation_started", {
    batchId: params.batchId,
    printerId: printer.id,
    itemCount: items.length,
  });
  const created = await createPrintingJob({
    capability: params.capability,
    requestId: params.requestId,
    batchId: params.batchId,
    printerId: printer.id,
    quantity: params.quantity,
    rangeStart: params.rangeStart || null,
    rangeEnd: params.rangeEnd || null,
    printMode,
    payloadType,
    printLockTokenHash: params.printLockTokenHash || null,
    items,
  });
  params.onEvent("print_items_created", {
    printJobId: created.job.id,
    printSessionId: created.session.id,
    itemCount: items.length,
  });
  return {
    ...created,
    batch: readiness.batch,
    printerSelection: { printer, printerStatus: null, printMode, payloadType },
  };
};
