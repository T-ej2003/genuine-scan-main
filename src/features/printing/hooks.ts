import { useQuery } from "@tanstack/react-query";

import apiClient from "@/lib/api-client";
import { unwrapParsedApiResponse } from "@/lib/api/query-utils";
import { queryKeys } from "@/lib/query-keys";
import { chooseStablePrinterSelection, type LocalPrinterAgentSnapshot } from "@/lib/printer-diagnostics";

import {
  localPrinterArraySchema,
  printJobArraySchema,
  printerConnectionStatusSchema,
  registeredPrinterArraySchema,
  LocalPrinterDTO,
  PrintJobDTO,
  PrinterConnectionStatusDTO,
  RegisteredPrinterDTO,
} from "../../../shared/contracts/runtime/printing.ts";

export type ManufacturerPrinterRuntime = {
  localAgent: LocalPrinterAgentSnapshot;
  remoteStatus: PrinterConnectionStatusDTO;
  detectedPrinters: LocalPrinterDTO[];
  registeredPrinters: RegisteredPrinterDTO[];
  preferredPrinterId: string | null;
  localInventory: unknown[];
  inventoryDisplay?: {
    state: "available" | "empty" | "timeout" | "failed" | "unavailable";
    observedAt: string | null;
    lastSuccessfulAt: string | null;
    stale: boolean;
    binding: string | null;
  };
  localBinding: { printerId: string | null; agentId: string | null; deviceFingerprint: string | null; persistentSessionConnected?: boolean } | null;
  authorizationRejected?: boolean;
  deviceVerified?: boolean;
  rosterUnavailable?: boolean;
  localResult?: Awaited<ReturnType<typeof apiClient.getLocalPrintAgentStatus>>;
};

type PrinterRuntimeLoadOptions = {
  force?: boolean;
  previous?: Pick<ManufacturerPrinterRuntime, "remoteStatus" | "registeredPrinters" | "localAgent" | "detectedPrinters" | "preferredPrinterId" | "inventoryDisplay">;
};

export function normalizeLocalPrinterRows(rows: unknown): LocalPrinterDTO[] {
  if (!Array.isArray(rows)) return [];

  const result: LocalPrinterDTO[] = [];
  for (const row of rows) {
    if (!row || typeof row !== "object") continue;

    const candidate = row as { printerId?: unknown; id?: unknown; printerName?: unknown; name?: unknown; online?: unknown };
    const id = candidate.printerId ?? candidate.id;
    const name = candidate.printerName ?? candidate.name;
    if (typeof id !== "string" || !id.trim() || typeof name !== "string" || !name.trim()
      || (candidate.online !== undefined && typeof candidate.online !== "boolean")) continue;
    const printerId = id.trim();
    const printerName = name.trim();

    result.push({
      printerId,
      printerName,
      model: String((row as { model?: unknown }).model || "").trim() || null,
      connection: String((row as { connection?: unknown; transport?: unknown }).connection || (row as { transport?: unknown }).transport || "").trim() || null,
      online: Boolean((row as { online?: unknown }).online ?? true),
      isDefault: Boolean((row as { isDefault?: unknown }).isDefault),
      protocols: Array.isArray((row as { protocols?: unknown[] }).protocols) ? ((row as { protocols: string[] }).protocols ?? []) : [],
      languages: Array.isArray((row as { languages?: unknown[] }).languages) ? ((row as { languages: string[] }).languages ?? []) : [],
      mediaSizes: Array.isArray((row as { mediaSizes?: unknown[] }).mediaSizes) ? ((row as { mediaSizes: string[] }).mediaSizes ?? []) : [],
      dpi: Number.isFinite(Number((row as { dpi?: unknown }).dpi)) ? Number((row as { dpi?: unknown }).dpi) : null,
    });

  }

  return result;
}

function displayPrinterRows(rows: LocalPrinterDTO[], selectedId?: string | null) {
  const limit = 40;
  const selectedIndex = rows.findIndex(row => row.printerId === selectedId);
  return selectedIndex >= limit
    ? [...rows.slice(0, limit - 1), rows[selectedIndex]]
    : rows.slice(0, limit);
}

function buildFallbackPrinterStatus(printers: LocalPrinterDTO[], error?: string | null, previous?: PrinterConnectionStatusDTO): PrinterConnectionStatusDTO {
  return {
    ...previous,
    connected: false,
    trusted: false,
    compatibilityMode: false,
    degraded: true,
    compatibilityReason: null,
    eligibleForPrinting: false,
    connectionClass: "BLOCKED",
    trustMode: "SIGNED_ATTESTATION",
    securePrinterSession: false,
    freshHelperHeartbeat: false,
    helperConnection: false,
    eligiblePrinter: false,
    signedAttestation: { required: true, present: false, signatureValid: false, fresh: false, issuedAt: null },
    missingFields: ["printerRegistration", "freshHelperHeartbeat", "helperConnection", "eligiblePrinter", "securePrinterSession", "selectedPrinter"],
    recoveryAction: "refresh_printer_status",
    stale: true,
    requiredForPrinting: true,
    trustStatus: "UNAVAILABLE",
    trustReason: "Printer verification is unavailable. Refresh printer status and try again.",
    lastHeartbeatAt: previous?.lastHeartbeatAt || null,
    ageSeconds: null,
    registrationId: previous?.registrationId || null,
    agentId: previous?.agentId || null,
    deviceFingerprint: previous?.deviceFingerprint || null,
    mtlsFingerprint: previous?.mtlsFingerprint || null,
    printerName: previous?.printerName || null,
    printerId: previous?.printerId || null,
    selectedPrinterId: previous?.selectedPrinterId || null,
    selectedPrinterName: previous?.selectedPrinterName || null,
    deviceName: previous?.deviceName || null,
    agentVersion: previous?.agentVersion || null,
    capabilitySummary: previous?.capabilitySummary || null,
    printers: previous?.printers?.length ? previous.printers : printers,
    calibrationProfile: previous?.calibrationProfile || null,
    refreshPaused: true,
    error: error || "Printer status unavailable",
  };
}

export function usePrintJobs(batchId?: string, limit = 8, enabled = true) {
  return useQuery({
    queryKey: queryKeys.printing.jobs(batchId, limit),
    enabled,
    staleTime: 5_000,
    queryFn: async (): Promise<PrintJobDTO[]> =>
      unwrapParsedApiResponse(
        await apiClient.listPrintJobs({ batchId, limit }),
        printJobArraySchema,
        "Failed to load print jobs"
      ),
  });
}

export async function loadManufacturerPrinterRuntimeSnapshot(
  includeInactive = true,
  options: PrinterRuntimeLoadOptions = {}
): Promise<ManufacturerPrinterRuntime> {
  const printerRequestOptions = options.force ? { force: true, minIntervalMs: 0 } : undefined;
  const [remoteResponse, localResponse, registeredPrinterResponse] = await Promise.all([
    apiClient.getPrinterConnectionStatus(printerRequestOptions).catch(() => ({ success: false, data: undefined, error: "Printer verification unavailable", status: 0, degraded: false, code: undefined, errorCode: undefined })),
    apiClient.getLocalPrintAgentStatus().catch(() => ({ success: false, data: undefined, error: "Local print agent is unavailable" })),
    apiClient.listRegisteredPrinters(includeInactive, printerRequestOptions).catch(() => ({ success: false, data: undefined, error: "Printer roster unavailable", status: 0 })),
  ]);

  const local = localResponse.success ? localResponse.data : undefined;
  const incomingRows = local?.printers || [];
  const discoveryState = local?.discoveryState;
  const reportedAt = local?.inventoryObservedAt;
  const normalized = normalizeLocalPrinterRows(incomingRows);
  const inventoryState: NonNullable<ManufacturerPrinterRuntime["inventoryDisplay"]>["state"] = !local ? "unavailable"
    : discoveryState === "ENUMERATION_TIMED_OUT" ? "timeout"
    : discoveryState === "ENUMERATION_FAILED" ? "failed"
    : discoveryState === "INVENTORY_PENDING" || local.inventoryReported === false ? "unavailable"
    : normalized.length && normalized.length === incomingRows.length ? "available"
    : incomingRows.length === 0 && discoveryState === "NO_PRINTERS" ? "empty"
    : "unavailable";
  const verificationUnavailable = Boolean(
    remoteResponse.degraded ||
    String(remoteResponse.code || remoteResponse.errorCode || "").toUpperCase() === "RATE_LIMITED" ||
    (remoteResponse.data as { refreshPaused?: boolean; rateLimited?: boolean } | undefined)?.refreshPaused ||
    (remoteResponse.data as { refreshPaused?: boolean; rateLimited?: boolean } | undefined)?.rateLimited
  );
  const parsedRemoteStatus = remoteResponse.success && remoteResponse.data && !verificationUnavailable
    ? printerConnectionStatusSchema.safeParse(remoteResponse.data)
    : null;
  const authorizationRejected = [remoteResponse, registeredPrinterResponse].some((response) => [401, 403].includes(Number(response.status || 0)));
  const roster = registeredPrinterResponse.success
    ? registeredPrinterArraySchema.safeParse(registeredPrinterResponse.data) : null;
  const previous = authorizationRejected ? undefined : options.previous;
  const backend = parsedRemoteStatus?.success ? parsedRemoteStatus.data : null;
  const binding = !authorizationRejected && backend?.registrationId && local?.agentId && local.deviceFingerprint
    && backend.agentId === local.agentId && backend.deviceFingerprint === local.deviceFingerprint
    ? JSON.stringify([backend.registrationId, local.agentId, local.deviceFingerprint])
    : null;
  const previousInventory = previous?.inventoryDisplay;
  const sameBinding = Boolean(binding && binding === previousInventory?.binding);
  const observedMs = Date.parse(reportedAt || "");
  const lastObservedMs = Date.parse(previousInventory?.observedAt || "");
  const outOfOrder = sameBinding && Number.isFinite(lastObservedMs) &&
    (!Number.isFinite(observedMs) || observedMs < lastObservedMs);
  const freshInventory = !outOfOrder && (inventoryState === "available" || inventoryState === "empty");
  const retainInventory = !freshInventory && sameBinding;
  const localInventory = freshInventory ? incomingRows : [];
  const localPrinters = freshInventory ? normalized : [];
  const inventoryDisplay = authorizationRejected ? undefined : {
    state: outOfOrder ? "unavailable" as const : inventoryState,
    observedAt: (outOfOrder ? previousInventory?.observedAt : reportedAt) || null,
    lastSuccessfulAt: (freshInventory ? reportedAt : retainInventory ? previousInventory?.lastSuccessfulAt : null) || null,
    stale: retainInventory && Boolean(previousInventory?.lastSuccessfulAt),
    binding,
  };
  const localSelectedId = local?.selectedPrinterId || local?.printerId || null;
  const backendPrinters = normalizeLocalPrinterRows(backend?.printers);
  const remoteStatus =
    parsedRemoteStatus?.success && !authorizationRejected
      ? ({
          ...parsedRemoteStatus.data,
          printers: backendPrinters.length
            ? displayPrinterRows(backendPrinters, backend?.selectedPrinterId || backend?.printerId)
            : displayPrinterRows(localPrinters, localSelectedId),
        } satisfies PrinterConnectionStatusDTO)
      : buildFallbackPrinterStatus(authorizationRejected ? [] : displayPrinterRows(localPrinters, localSelectedId), "Printer verification unavailable", previous?.remoteStatus);

  const preferredPrinterId = retainInventory ? previous?.preferredPrinterId || null :
    chooseStablePrinterSelection(localPrinters, localSelectedId, remoteStatus.selectedPrinterId, remoteStatus.printerId)?.printerId || null;
  const detectedPrinters = retainInventory ? previous?.detectedPrinters || [] :
    displayPrinterRows(localPrinters, localSelectedId || preferredPrinterId);

  return {
    localAgent: {
      reachable: Boolean(localResponse.success),
      connected: Boolean(local?.connected) && discoveryState !== "ENUMERATION_TIMED_OUT" && discoveryState !== "ENUMERATION_FAILED",
      error: localResponse.success
        ? String((localResponse.data as { error?: string } | undefined)?.error || "").trim() || null
        : String(localResponse.error || "Local print agent is unavailable"),
      checkedAt: local?.inventoryObservedAt || new Date().toISOString(),
    },
    remoteStatus,
    detectedPrinters: authorizationRejected ? [] : detectedPrinters,
    registeredPrinters: authorizationRejected ? [] : roster?.success ? roster.data : previous?.registeredPrinters || [],
    rosterUnavailable: !roster?.success || authorizationRejected,
    preferredPrinterId: authorizationRejected ? null : preferredPrinterId,
    localInventory: authorizationRejected ? [] : localInventory,
    inventoryDisplay,
    localBinding: !authorizationRejected && local ? {
      printerId: local.selectedPrinterId || local.printerId || null,
      agentId: local.agentId || null, deviceFingerprint: local.deviceFingerprint || null,
      persistentSessionConnected: local.inventoryObservedAt ? local.websocket?.connected === true : undefined,
    } : null,
    authorizationRejected,
    localResult: authorizationRejected ? undefined : localResponse,
  };
}
