import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, CheckCircle2, CircleHelp, Loader2, Network, PlugZap, ShieldCheck } from "lucide-react";

import { ActionButton } from "@/components/ui/action-button";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { DashboardLayout } from "@/components/layout/DashboardLayout";
import { useToast } from "@/hooks/use-toast";
import { OtherSavedPrinters } from "@/components/printing/OtherSavedPrinters";
import { PrinterDiagnosticRecovery } from "@/components/printing/PrinterDiagnosticRecovery";
import { PrinterZplSetupNotice } from "@/components/printing/PrinterZplSetupNotice";
import apiClient from "@/lib/api-client";
import {
  deriveManagedPrinterAutoDetect,
  findRecommendedUsbZplAlternative,
  normalizePrinterInventoryRows,
  type PrinterInventoryRow,
} from "@/lib/printer-diagnostics";
import { getPrinterDispatchLabel, sanitizePrinterUiError } from "@/lib/printer-user-facing";
import { buildSecurePrintReadiness } from "@/lib/secure-printer-readiness";
import { evaluateConnectorCompatibility, type LatestConnectorReleaseInfo } from "@/features/connector/connectorCompatibility";
import { createUiActionState } from "@/lib/ui-actions";
import { useManufacturerPrinterRuntime } from "@/features/printing/manufacturer-printer-runtime";
import { APP_PATHS } from "@/app/route-metadata";
import type { RegisteredPrinterDTO } from "../../shared/contracts/runtime/printing";

type ManagedRouteForm = {
  name: string;
  vendor: string;
  model: string;
  connectionType: "NETWORK_DIRECT" | "NETWORK_IPP";
  ipAddress: string;
  host: string;
  port: string;
  resourcePath: string;
  tlsEnabled: boolean;
  printerUri: string;
  commandLanguage: "ZPL" | "TSPL" | "SBPL" | "EPL" | "DPL" | "HONEYWELL_DP" | "HONEYWELL_FINGERPRINT" | "IPL" | "ZSIM" | "CPCL";
  deliveryMode: "DIRECT" | "SITE_GATEWAY";
};

type PrinterTestLabelResponse = {
  outcome?: "queued" | "confirmed" | "needs_attention";
  message?: string | null;
};

const NETWORK_DIRECT_LANGUAGES: ManagedRouteForm["commandLanguage"][] = [
  "ZPL",
  "TSPL",
  "SBPL",
  "EPL",
  "DPL",
  "HONEYWELL_DP",
  "HONEYWELL_FINGERPRINT",
  "IPL",
  "ZSIM",
  "CPCL",
];
type ManualFieldHelpKey = "vendor" | "model" | "host" | "port" | "resourcePath" | "printerUri";

type ManualFieldGuide = {
  title: string;
  intro: string;
  steps: string[];
  example?: string;
  note?: string;
};

const MANUAL_FIELD_GUIDES: Record<ManualFieldHelpKey, ManualFieldGuide> = {
  vendor: {
    title: "Vendor",
    intro: "Use the printer brand name. This is mostly for your records and support.",
    steps: [
      "Look at the printer name already shown on this page.",
      "Copy the brand only, such as Canon, Zebra, Brother, or TSC.",
      "If the brand is printed on the front of the printer, match that wording.",
    ],
    example: "Canon",
  },
  model: {
    title: "Model",
    intro: "Use the model name or number shown for the printer.",
    steps: [
      "Look at the printer name shown on this page or in your Mac printer list.",
      "Copy the model part after the brand name.",
      "If the printer has a sticker or label, you can copy the model from there instead.",
    ],
    example: "TS4100i",
  },
  host: {
    title: "Host",
    intro: "This is the printer's real network address. MSCQR needs this to reach the printer again later.",
    steps: [
      "Check the printer screen, network sheet, or printer web page for its IP address or network name.",
      "If your router shows connected devices, find the printer there and copy its address.",
      "If MSCQR only found 'local' or a 'dnssd://' address, replace it with the real printer IP or host name.",
    ],
    example: "192.168.1.44 or canon-office.local",
    note: "For a shared printer setup, 'local' is not enough because it only describes this Mac.",
  },
  port: {
    title: "Port",
    intro: "This is the network port the printer listens on.",
    steps: [
      "Keep 631 for most AirPrint or IPP printers.",
      "Only change it if your printer or IT team gave you a different port.",
      "If you already have a full printer address, copy the number after the colon.",
    ],
    example: "631",
  },
  resourcePath: {
    title: "Resource path",
    intro: "This is the last part of the printer address after the host and port.",
    steps: [
      "Keep '/ipp/print' unless your printer shows a different path.",
      "If you have a full printer address, copy everything after the host and port.",
      "Make sure it starts with a forward slash.",
    ],
    example: "/ipp/print",
  },
  printerUri: {
    title: "Printer URI",
    intro: "This is the full printer address. If you know it, MSCQR can use it directly.",
    steps: [
      "Look for a full IPP address in your printer web page, Mac CUPS page, or IT notes.",
      "It should start with 'ipp://' or 'ipps://'.",
      "If you fill this in, MSCQR can often work without separate host, port, and path values.",
    ],
    example: "ipps://192.168.1.44:631/ipp/print",
    note: "Do not use a 'dnssd://' address here for a saved shared printer.",
  },
};

const detectVendor = (printer: PrinterInventoryRow | null) => {
  const combined = `${printer?.printerName || ""} ${printer?.model || ""}`;
  const vendors = ["Zebra", "SATO", "Honeywell", "TSC", "Brother", "Godex", "Bixolon", "Citizen", "Toshiba", "Epson"];
  return vendors.find((candidate) => new RegExp(`\\b${candidate}\\b`, "i").test(combined)) || "";
};

const recommendedDeliveryMode = (printer: PrinterInventoryRow | null, routeType: "NETWORK_DIRECT" | "NETWORK_IPP") => {
  if (routeType === "NETWORK_IPP") return "DIRECT" as const;
  const combined = `${printer?.printerName || ""} ${printer?.model || ""}`.toLowerCase();
  return combined.includes("zebra") ? "DIRECT" : "SITE_GATEWAY";
};

const defaultForm: ManagedRouteForm = {
  name: "",
  vendor: "",
  model: "",
  connectionType: "NETWORK_DIRECT",
  ipAddress: "",
  host: "",
  port: "9100",
  resourcePath: "/ipp/print",
  tlsEnabled: true,
  printerUri: "",
  commandLanguage: "ZPL",
  deliveryMode: "DIRECT",
};

const detectCurrentPlatform = (): "macos" | "windows" | "unknown" => {
  if (typeof navigator === "undefined") return "unknown";
  const source = `${navigator.userAgent || ""} ${(navigator as { platform?: string }).platform || ""}`.toLowerCase();
  if (source.includes("mac")) return "macos";
  if (source.includes("win")) return "windows";
  return "unknown";
};

const isLocalHostPlaceholder = (value?: string | null) => {
  const trimmed = String(value || "").trim().toLowerCase();
  return trimmed === "local" || trimmed === "localhost";
};

const isNonRoutablePrinterUri = (value?: string | null) => {
  const trimmed = String(value || "").trim().toLowerCase();
  if (!trimmed) return false;
  return trimmed.startsWith("dnssd://") || /:\/\/(local|localhost)([:/]|$)/i.test(trimmed);
};

const hasUsableIppAddress = (form: ManagedRouteForm) => {
  const printerUri = String(form.printerUri || "").trim();
  if (printerUri) return !isNonRoutablePrinterUri(printerUri);
  const host = String(form.host || "").trim();
  return Boolean(host) && !isLocalHostPlaceholder(host);
};

function ManualFieldHelpButton({ field }: { field: ManualFieldHelpKey }) {
  const guide = MANUAL_FIELD_GUIDES[field];

  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button
          type="button"
          variant="ghost"
          size="icon"
          className="h-6 w-6 rounded-full text-muted-foreground hover:text-foreground"
          aria-label={`How to find ${guide.title}`}
        >
          <CircleHelp className="h-4 w-4" />
        </Button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-80 space-y-3 rounded-2xl p-4">
        <div>
          <div className="font-semibold">{guide.title}</div>
          <p className="mt-1 text-xs text-muted-foreground">{guide.intro}</p>
        </div>
        <ol className="list-decimal space-y-2 pl-4 text-xs text-muted-foreground">
          {guide.steps.map((step) => (
            <li key={step}>{step}</li>
          ))}
        </ol>
        {guide.example ? (
          <div className="rounded-lg border bg-muted/40 p-3 text-xs">
            <span className="font-medium text-foreground">Example:</span> {guide.example}
          </div>
        ) : null}
        {guide.note ? <div className="text-xs text-amber-700">{guide.note}</div> : null}
      </PopoverContent>
    </Popover>
  );
}

function FieldLabelWithHelp({
  htmlFor,
  label,
  field,
}: {
  htmlFor: string;
  label: string;
  field: ManualFieldHelpKey;
}) {
  return (
    <div className="flex items-center gap-1">
      <Label htmlFor={htmlFor}>{label}</Label>
      <ManualFieldHelpButton field={field} />
    </div>
  );
}

const getSuggestedPathTitle = (form: ManagedRouteForm, suggestion: ReturnType<typeof deriveManagedPrinterAutoDetect> | null) => {
  if (!suggestion) return "Choose a printer to see the safest setup.";
  if (suggestion.routeType === "LOCAL_ONLY") return "Best fit: keep using the printer already set up on this computer.";
  if (suggestion.routeType === "NETWORK_IPP") return "Best fit: save this as a shared printer.";
  return form.deliveryMode === "SITE_GATEWAY"
    ? "Best fit: save this label printer through the site print link."
    : "Best fit: save this as a direct label printer.";
};

const getSuggestedPathState = (suggestion: ReturnType<typeof deriveManagedPrinterAutoDetect> | null) => {
  if (!suggestion) return { label: "Waiting", tone: "secondary" as const };
  if (suggestion.routeType === "LOCAL_ONLY") return { label: "Use this computer", tone: "default" as const };
  if (suggestion.readiness === "READY") return { label: "Ready to save", tone: "default" as const };
  return { label: "Needs one more field", tone: "secondary" as const };
};

const joinHumanList = (items: string[]) => {
  if (items.length === 0) return "";
  if (items.length === 1) return items[0];
  if (items.length === 2) return `${items[0]} and ${items[1]}`;
  return `${items.slice(0, -1).join(", ")}, and ${items[items.length - 1]}`;
};

const getMissingSetupDetails = (
  form: ManagedRouteForm,
  suggestion: ReturnType<typeof deriveManagedPrinterAutoDetect> | null,
) => {
  const missing: string[] = [];

  if (!form.name.trim()) missing.push("a saved printer name");
  if (!suggestion || suggestion.routeType === "LOCAL_ONLY") return missing;

  if (form.connectionType === "NETWORK_IPP") {
    if (!hasUsableIppAddress(form)) missing.push("a real printer address");
    if (!form.printerUri.trim() && !String(form.port || "").trim()) missing.push("a printer port");
    if (!form.printerUri.trim() && !form.resourcePath.trim()) missing.push("a printer path");
    return missing;
  }

  if (!form.ipAddress.trim()) missing.push("a printer IP address");
  if (!String(form.port || "").trim()) missing.push("a printer port");
  if (!form.commandLanguage.trim()) missing.push("the label type");
  return missing;
};

const buildRecommendedPrinterForm = (
  printer: PrinterInventoryRow,
  suggestion: NonNullable<ReturnType<typeof deriveManagedPrinterAutoDetect>>,
): ManagedRouteForm => {
  const vendor = detectVendor(printer);
  return {
    name: printer.printerName,
    vendor,
    model: printer.model || "",
    connectionType: suggestion.routeType === "NETWORK_IPP" ? "NETWORK_IPP" : "NETWORK_DIRECT",
    ipAddress: suggestion.host || "",
    host: suggestion.host || "",
    port: String(suggestion.port || (suggestion.routeType === "NETWORK_IPP" ? 631 : 9100)),
    resourcePath: suggestion.resourcePath || "/ipp/print",
    tlsEnabled: suggestion.tlsEnabled ?? true,
    printerUri: suggestion.printerUri || "",
    commandLanguage: (suggestion.commandLanguage as ManagedRouteForm["commandLanguage"] | null) || "ZPL",
    deliveryMode:
      suggestion.routeType === "LOCAL_ONLY"
        ? "DIRECT"
        : recommendedDeliveryMode(printer, suggestion.routeType === "NETWORK_IPP" ? "NETWORK_IPP" : "NETWORK_DIRECT"),
  };
};

const buildRecommendedPrinterSignature = (
  printer: PrinterInventoryRow,
  suggestion: NonNullable<ReturnType<typeof deriveManagedPrinterAutoDetect>>,
) =>
  JSON.stringify({
    printerId: printer.printerId,
    printerName: printer.printerName,
    model: printer.model || "",
    routeType: suggestion.routeType,
    readiness: suggestion.readiness,
    host: suggestion.host || "",
    port: suggestion.port || "",
    resourcePath: suggestion.resourcePath || "",
    printerUri: suggestion.printerUri || "",
    commandLanguage: suggestion.commandLanguage || "",
    tlsEnabled: suggestion.tlsEnabled ?? null,
  });

export default function PrinterSetupPage() {
  const navigate = useNavigate();
  const { toast } = useToast();
  const detectedPlatform = useMemo(() => detectCurrentPlatform(), []);
  const runtime = useManufacturerPrinterRuntime();
  const refreshReadiness = () => runtime?.refresh({ force: true });
  const connectorReleaseQuery = useQuery({
    queryKey: ["printer-setup", "connector-release"],
    staleTime: 60_000,
    queryFn: async () => {
      const response = await apiClient.getLatestConnectorRelease();
      return response.success && response.data ? (response.data as LatestConnectorReleaseInfo) : null;
    },
  });

  const [selectedPrinterId, setSelectedPrinterId] = useState("");
  const [form, setForm] = useState<ManagedRouteForm>(defaultForm);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testingPrinterId, setTestingPrinterId] = useState<string | null>(null);
  const lastRecommendedSignatureRef = useRef("");
  const setupActionInFlightRef = useRef(new Map<string, Promise<void>>());

  const runSingleFlightAction = (key: string, action: () => Promise<void>) => {
    const current = setupActionInFlightRef.current.get(key);
    if (current) return current;
    const run = action().finally(() => {
      setupActionInFlightRef.current.delete(key);
    });
    setupActionInFlightRef.current.set(key, run);
    return run;
  };

  const localInventory = runtime?.snapshot.localInventory;
  const inventory = useMemo(() => normalizePrinterInventoryRows(localInventory || []), [localInventory]);
  const registeredPrinters = (runtime?.snapshot.registeredPrinters || []) as RegisteredPrinterDTO[];
  const remoteStatus = runtime?.snapshot.remoteStatus || null;
  const currentPrinters = registeredPrinters.filter((printer) =>
    printer.isActive && !printer.virtualQueue && (printer.connectionType !== "LOCAL_AGENT" || (Boolean(remoteStatus?.registrationId) &&
      printer.printerRegistrationId === remoteStatus?.registrationId && inventory.some(row => row.printerId === printer.nativePrinterId)))
  );
  const otherPrinters = registeredPrinters.filter((printer) => !currentPrinters.includes(printer));
  const helperReadiness = useMemo(() => buildSecurePrintReadiness(remoteStatus), [remoteStatus]);
  const connectorConnected = remoteStatus?.connected === true && !remoteStatus.stale;
  const testRequiresRecovery = (printer: RegisteredPrinterDTO) => Boolean(
    remoteStatus?.diagnosticRecoveryRequired && printer.connectionType === "LOCAL_AGENT"
      && printer.printerRegistrationId === remoteStatus.registrationId
      && (!remoteStatus.printerId && !remoteStatus.selectedPrinterId
        || printer.id === remoteStatus.printerId || printer.nativePrinterId === remoteStatus.printerId
        || printer.id === remoteStatus.selectedPrinterId || printer.nativePrinterId === remoteStatus.selectedPrinterId)
  );
  const helperVersion = String(remoteStatus?.agentVersion || "").trim();
  const latestHelperVersion = String(connectorReleaseQuery.data?.latestVersion || "").trim();
  const detectedPlatformRelease = detectedPlatform === "unknown"
    ? null : connectorReleaseQuery.data?.release?.platforms?.[detectedPlatform] || null;
  const signedConnectorUnavailable =
    detectedPlatform === "windows" &&
    connectorReleaseQuery.data?.release?.productionSignedAvailable === false &&
    !detectedPlatformRelease;
  const freshInstallOnly = detectedPlatformRelease?.installationScope === "fresh-install-only";
  const minimumHelperVersion = remoteStatus?.persistentSessionMinimumBuildVersion || connectorReleaseQuery.data?.minimumBuildVersion;
  const compatibility = evaluateConnectorCompatibility({ reachable: Boolean(remoteStatus?.connected), installerAvailable: Boolean(detectedPlatformRelease), buildVersion: remoteStatus?.buildVersion,
    protocolVersion: typeof remoteStatus?.protocolVersion === "string" ? remoteStatus.protocolVersion : null, requiredProtocol: connectorReleaseQuery.data?.requiredProtocolVersion || "local-agent-direct-v2",
    minimumBuildVersion: minimumHelperVersion,
    latestVersion: latestHelperVersion, installationScope: detectedPlatformRelease?.installationScope,
    backendUpdateRequired: Boolean(remoteStatus?.connectorUpdateRequired || remoteStatus?.persistentSessionUpdateRequired) });
  const helperNeedsUpdate = compatibility.updateRequired === true || compatibility.updateAvailable;

  useEffect(() => {
    if (selectedPrinterId) return;
    const preferred = inventory.find((row) => row.isDefault) || inventory[0];
    if (preferred) setSelectedPrinterId(preferred.printerId);
  }, [inventory, selectedPrinterId]);

  const selectedPrinter = useMemo(
    () =>
      inventory.find((row) => row.printerId === selectedPrinterId) ||
      inventory.find((row) => row.isDefault) ||
      inventory[0] ||
      null,
    [inventory, selectedPrinterId]
  );
  const suggestion = useMemo(
    () => (selectedPrinter ? deriveManagedPrinterAutoDetect(selectedPrinter) : null),
    [selectedPrinter]
  );
  const recommendedUsbPrinter = useMemo(
    () => findRecommendedUsbZplAlternative(inventory, selectedPrinter),
    [inventory, selectedPrinter]
  );
  const recommendedSignature = useMemo(
    () => (selectedPrinter && suggestion ? buildRecommendedPrinterSignature(selectedPrinter, suggestion) : ""),
    [selectedPrinter, suggestion]
  );
  useEffect(() => {
    if (!selectedPrinter || !suggestion || !recommendedSignature) return;
    if (lastRecommendedSignatureRef.current === recommendedSignature) return;
    lastRecommendedSignatureRef.current = recommendedSignature;

    setForm(buildRecommendedPrinterForm(selectedPrinter, suggestion));
    setShowAdvanced(suggestion.readiness !== "READY");
  }, [recommendedSignature, selectedPrinter, suggestion]);

  const recommendedPathLabel = useMemo(() => {
    if (!suggestion) return "Select a printer to begin";
    if (suggestion.routeType === "LOCAL_ONLY") return "Recommended: use the printer already set up on this computer";
    if (suggestion.routeType === "NETWORK_IPP") return "Recommended: save this as a shared printer";
    return form.deliveryMode === "SITE_GATEWAY"
      ? "Recommended: save this as a label printer through the site print link"
      : "Recommended: save this as a direct label printer";
  }, [form.deliveryMode, suggestion]);

  const localProfiles = currentPrinters.filter(printer =>
    printer.connectionType === "LOCAL_AGENT" && printer.nativePrinterId === selectedPrinter?.printerId);
  const selectedLocalProfile = localProfiles.find(printer => printer.id === remoteStatus?.printerId)
    || (localProfiles.length === 1 ? localProfiles[0] : undefined);
  const suggestedPathState = getSuggestedPathState(suggestion);
  const missingSetupDetails = useMemo(() => getMissingSetupDetails(form, suggestion), [form, suggestion]);
  const hasLocalOnlyIppAddress = useMemo(
    () =>
      form.connectionType === "NETWORK_IPP" &&
      showAdvanced &&
      (isLocalHostPlaceholder(form.host) || isNonRoutablePrinterUri(form.printerUri)),
    [form.connectionType, form.host, form.printerUri, showAdvanced],
  );

  const saveActionState = useMemo(() => {
    if (!selectedPrinter) {
      return createUiActionState("disabled", "Choose the printer this computer is already using first.");
    }
    if (!suggestion) {
      return createUiActionState("disabled", "Wait for MSCQR to finish checking the selected printer.");
    }
    if (suggestion.routeType === "LOCAL_ONLY") {
      return createUiActionState("hidden");
    }
    if (saving) {
      return createUiActionState("pending", "Saving the printer and running one live test label.");
    }
    if (missingSetupDetails.length > 0) {
      return createUiActionState(
        "disabled",
        `Finish ${joinHumanList(missingSetupDetails)} before you save this printer.`,
      );
    }
    return createUiActionState("enabled");
  }, [missingSetupDetails, saving, selectedPrinter, suggestion]);

  const saveRecommendedPrinter = async () => {
    if (saving) return;
    if (!suggestion || suggestion.routeType === "LOCAL_ONLY") {
      toast({
        title: "This printer is already ready to use here",
        description: "Keep using the printer already set up on this computer. You do not need to save a separate network printer.",
      });
      return;
    }

    return runSingleFlightAction(`save-recommended-printer:${recommendedSignature || form.name}`, async () => {
    setSaving(true);
    try {
      const payload =
        form.connectionType === "NETWORK_IPP"
          ? {
              name: form.name,
              vendor: form.vendor || undefined,
              model: form.model || undefined,
              connectionType: "NETWORK_IPP" as const,
              host: form.host,
              port: Number(form.port || 631) || 631,
              resourcePath: form.resourcePath || "/ipp/print",
              tlsEnabled: form.tlsEnabled,
              printerUri: form.printerUri || undefined,
              deliveryMode: form.deliveryMode,
              isDefault: true,
            }
          : {
              name: form.name,
              vendor: form.vendor || undefined,
              model: form.model || undefined,
              connectionType: "NETWORK_DIRECT" as const,
              ipAddress: form.ipAddress,
              port: Number(form.port || 9100) || 9100,
              commandLanguage: form.commandLanguage,
              deliveryMode: form.deliveryMode,
              isDefault: true,
            };

      const saveResponse = await apiClient.createNetworkPrinter(payload);
      if (!saveResponse.success || !saveResponse.data) {
        toast({
          title: "Printer setup failed",
          description: sanitizePrinterUiError(saveResponse.error, "MSCQR could not save this printer route yet."),
          variant: "destructive",
        });
        return;
      }

      const printerId = String((saveResponse.data as { id?: string }).id || "").trim();
      if (!printerId) {
        toast({
          title: "Printer saved without validation",
          description: "Refresh the page to review the new printer profile.",
        });
        return;
      }

      await Promise.allSettled([
        apiClient.discoverRegisteredPrinter(printerId),
        refreshReadiness(),
      ]);

      setTestingPrinterId(printerId);
      const testResponse = await apiClient.testPrinterLabel(printerId);
      const testData = (testResponse.data as PrinterTestLabelResponse | undefined) || undefined;
      const queued = testResponse.success && testData?.outcome === "queued";
      const confirmed = testResponse.success && testData?.outcome === "confirmed";
      toast({
        title: confirmed ? "Printer is ready" : queued ? "Live test label queued" : "Printer saved, but the live test needs attention",
        description: confirmed
          ? testData.message || "The recommended route was saved and the live test label completed successfully."
          : queued
            ? testData.message || "Keep MSCQR Connector running. This printer is ready after the connector prints and confirms the setup label."
            : sanitizePrinterUiError(testData?.message || testResponse.error, "The profile was saved, but the live test label still needs attention."),
        variant: confirmed || queued ? "default" : "destructive",
      });

      await refreshReadiness();
    } finally {
      setTestingPrinterId(null);
      setSaving(false);
    }
  });
  };

  const testExistingPrinter = async (printerId: string) => {
    const printer = currentPrinters.find(row => row.id === printerId);
    if (!printer || testRequiresRecovery(printer) || testingPrinterId === printerId) return;
    return runSingleFlightAction(`test-existing-printer:${printerId}`, async () => {
      setTestingPrinterId(printerId);
      try {
        const response = await apiClient.testPrinterLabel(printerId);
        const data = (response.data as PrinterTestLabelResponse | undefined) || undefined;
        const queued = response.success && data?.outcome === "queued";
        const confirmed = response.success && data?.outcome === "confirmed";
        toast({
          title: confirmed ? "Live test label printed" : queued ? "Live test label queued" : "Printer needs attention",
          description: confirmed
            ? data.message || "MSCQR printed the live test label and the printer confirmed completion."
            : queued
              ? data.message || "Keep MSCQR Connector running until it prints and confirms the setup label."
              : sanitizePrinterUiError(data?.message || response.error, "This printer route still needs attention."),
          variant: confirmed || queued ? "default" : "destructive",
        });
        await refreshReadiness();
      } finally {
        setTestingPrinterId(null);
      }
    });
  };

  const useRecommendedUsbPrinter = async () => {
    if (!recommendedUsbPrinter) return;
    return runSingleFlightAction(`use-usb-printer:${recommendedUsbPrinter.printerId}`, async () => {
      setSaving(true);
      try {
        const response = await runtime?.changePrinter(recommendedUsbPrinter.printerId);
        if (!response?.success) {
          toast({
            title: "USB label printer was not selected",
            description: sanitizePrinterUiError(response?.error, "MSCQR could not switch the local printer selection."),
            variant: "destructive",
          });
          return;
        }
        setSelectedPrinterId(recommendedUsbPrinter.printerId);
        toast({
          title: "USB label printer selected",
          description: "Print a setup test label on this USB route before starting production labels.",
        });
      } finally {
        setSaving(false);
      }
    });
  };

  return (
    <DashboardLayout>
      <div className="mx-auto flex w-full max-w-6xl flex-col gap-6 px-4 py-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <div className="text-sm font-medium text-muted-foreground">Printing</div>
            <h1 className="text-3xl font-semibold tracking-tight">Set up garment label printing</h1>
            <p className="mt-2 max-w-3xl text-sm text-muted-foreground">
              Follow the steps: install the printer app, choose a printer, print a test label, then print and confirm batch labels.
            </p>
          </div>
          <div className="flex gap-2">
            <Button variant="outline" onClick={() => navigate(APP_PATHS.connectorDownload)}>
              Install printer helper
            </Button>
            <Button variant="outline" asChild>
              <Link to={APP_PATHS.settings}>
                <ArrowLeft className="h-4 w-4" />
                Back to settings
              </Link>
            </Button>
            <Button asChild>
              <Link to={APP_PATHS.dashboard}>Back to dashboard</Link>
            </Button>
          </div>
        </div>

        <PrinterDiagnosticRecovery status={remoteStatus} currentPrinters={currentPrinters} refresh={refreshReadiness} />

        <div className="grid gap-4 lg:grid-cols-[1.1fr_0.9fr]">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <PlugZap className="h-5 w-5" />
                Printer helper
              </CardTitle>
              <CardDescription>The printer helper should be online before you save or test a printer.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 text-sm">
              <div className="flex items-center justify-between rounded-lg border p-3">
                <div>
                  <div className="font-medium">Connector connection</div>
                  <div className="text-xs text-muted-foreground">
                    {connectorConnected ? "The connector is connected to MSCQR." : "MSCQR has no current connector connection."}
                  </div>
                </div>
                <Badge variant={connectorConnected ? "default" : "secondary"}>{connectorConnected ? "Connected" : "Unavailable"}</Badge>
              </div>
              <div className="flex items-center justify-between rounded-lg border p-3">
                <div>
                  <div className="font-medium">Production printing readiness</div>
                  <div className="text-xs text-muted-foreground">{helperReadiness.summary}</div>
                </div>
                <Badge variant={helperReadiness.ready ? "default" : "secondary"}>{helperReadiness.badgeLabel}</Badge>
              </div>
              <div className="flex items-center justify-between rounded-lg border p-3">
                <div>
                  <div className="font-medium">Installed helper version</div>
                  <div className="text-xs text-muted-foreground">
                    {helperVersion || "MSCQR will show the installed version after the printer helper checks in."}
                  </div>
                </div>
                <Badge variant={helperVersion ? "outline" : "secondary"}>
                  {latestHelperVersion ? `Latest ${latestHelperVersion}` : "Checking release"}
                </Badge>
              </div>
              <div className="flex items-center justify-between rounded-lg border p-3">
                <div>
                  <div className="font-medium">Printers found on this computer</div>
                  <div className="text-xs text-muted-foreground">
                    {inventory.length > 0 ? `${inventory.length} printers detected on this device.` : "No printers detected on this device yet."}
                  </div>
                </div>
                <Badge variant={inventory.length > 0 ? "default" : "secondary"}>{inventory.length}</Badge>
              </div>
              {helperNeedsUpdate && (detectedPlatformRelease || remoteStatus?.connectorUpdateRequired || remoteStatus?.persistentSessionUpdateRequired) ? (
                <div className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-950">
                  <div className="font-medium">{compatibility.updateRequired === true ? "Connector update required" : "Newer connector available"}</div>
                  <div className="mt-1">
                    Detected: {helperVersion || "unknown"}. {compatibility.updateRequired === true ? minimumHelperVersion ? `The backend requires build ${minimumHelperVersion} or newer.` : "The backend requires a compatible connector build." : `Version ${latestHelperVersion} is available.`}
                    {freshInstallOnly
                      ? " This release is for new installations only. Existing connector upgrades require the authorized maintenance workflow; do not use this installer to upgrade."
                      : signedConnectorUnavailable
                      ? " Signed connector release is not available yet. Production printing cannot continue."
                      : !compatibility.offerInstaller
                      ? " The published installer is not authorized for this installation. Contact support for a compatible installer."
                      : compatibility.updateRequired === true ? " Printing is blocked until this workstation connector is updated." : " Printing remains subject to live backend readiness."}
                  </div>
                  <div className="mt-2 flex flex-wrap gap-2">
                    {!freshInstallOnly && detectedPlatformRelease && compatibility.offerInstaller ? <Button size="sm" onClick={() => navigate(APP_PATHS.connectorDownload)}>
                      {detectedPlatform === "macos" ? "Download latest Mac connector" : "Download signed connector"}
                    </Button> : null}
                    <Button size="sm" variant="outline" onClick={() => refreshReadiness()}>
                      Re-check connector
                    </Button>
                  </div>
                </div>
              ) : null}
              {helperNeedsUpdate && detectedPlatform === "macos" && !detectedPlatformRelease ? (
                <div className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-950">
                  This Mac is still running an older printer helper, but the latest signed Mac installer is not published yet.
                  Keep using the current helper on this Mac until the signed update is available.
                </div>
              ) : null}
              <div className="rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-950">
                Once the helper shows the printer here, most people can finish setup without typing network details manually.
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <ShieldCheck className="h-5 w-5" />
                Recommended path
              </CardTitle>
              <CardDescription>{recommendedPathLabel}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 text-sm">
              {suggestion ? (
                <>
                  <div className="rounded-lg border p-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <div className="font-medium">{getSuggestedPathTitle(form, suggestion)}</div>
                      <Badge variant={suggestedPathState.tone}>{suggestedPathState.label}</Badge>
                    </div>
                    <div className="mt-2 text-xs text-muted-foreground">{suggestion.summary}</div>
                    <div className="mt-1 text-xs text-muted-foreground">{suggestion.detail}</div>
                  </div>
                  {missingSetupDetails.length > 0 ? (
                    <div className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-950">
                      MSCQR still needs {joinHumanList(missingSetupDetails)} before it can finish this setup.
                    </div>
                  ) : null}
                </>
              ) : (
                <div className="rounded-lg border p-3 text-xs text-muted-foreground">
                  Choose the printer this computer can already see and MSCQR will recommend the safest setup automatically.
                </div>
              )}
            </CardContent>
          </Card>
        </div>

        <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Network className="h-5 w-5" />
                {suggestion?.routeType === "LOCAL_ONLY" ? "Use the printer on this computer" : "Choose and save this printer"}
              </CardTitle>
              <CardDescription>
                {suggestion?.routeType === "LOCAL_ONLY"
                  ? "This printer works best on this computer without saving a shared setup."
                  : "Extra fields stay hidden unless MSCQR still needs a printer address or label type."}
              </CardDescription>
            </CardHeader>
          <CardContent className="space-y-5">
            <div className="grid gap-4 md:grid-cols-[1fr_auto]">
              <div className="space-y-2">
                <Label htmlFor="detected-printer">Printer already available on this computer</Label>
                <Select value={selectedPrinterId} onValueChange={setSelectedPrinterId}>
                  <SelectTrigger id="detected-printer">
                    <SelectValue placeholder="Choose a printer" />
                  </SelectTrigger>
                  <SelectContent>
                    {inventory.length === 0 ? (
                      <SelectItem value="__none__">No printers detected yet</SelectItem>
                    ) : (
                      inventory.map((printer) => (
                        <SelectItem key={printer.printerId} value={printer.printerId}>
                          {printer.printerName}
                          {printer.online === false ? " · offline" : ""}
                        </SelectItem>
                      ))
                    )}
                  </SelectContent>
                </Select>
              </div>
              <div className="flex items-end">
                <Button variant="outline" onClick={refreshReadiness} disabled={runtime?.checking}>
                  {runtime?.checking ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : null}
                  Refresh detection
                </Button>
              </div>
            </div>

            {selectedPrinter ? <PrinterZplSetupNotice printer={selectedPrinter} onRefreshPrinter={refreshReadiness} /> : null}

            {recommendedUsbPrinter && selectedPrinter ? (
              <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-950">
                <div className="font-medium">Network label printer queue is broken</div>
                <div className="mt-1 text-xs leading-5">
                  Saved WiFi queue points to{" "}
                  {selectedPrinter.windowsPortHost
                    ? `${selectedPrinter.windowsPortHost}:${selectedPrinter.windowsPortNumber || 9100}`
                    : selectedPrinter.windowsPortName || selectedPrinter.portName || "its saved Windows TCP/IP port"}
                  , which is unreachable from this workstation. A ZPL-compatible USB printer is available on{" "}
                  {recommendedUsbPrinter.portName || recommendedUsbPrinter.windowsPortName || "USB"}.
                  {Number(selectedPrinter.stuckJobCount || 0) > 0
                    ? ` Windows queue has ${selectedPrinter.stuckJobCount} stuck MSCQR job${Number(selectedPrinter.stuckJobCount) === 1 ? "" : "s"}.`
                    : ""}
                </div>
                <div className="mt-3 flex flex-wrap gap-2">
                  <ActionButton
                    size="sm"
                    onClick={useRecommendedUsbPrinter}
                    state={saving ? createUiActionState("pending", "Switching this workstation to the USB label printer.") : createUiActionState("enabled")}
                    idleLabel="Use USB printer"
                    pendingLabel="Switching..."
                  />
                  <Button size="sm" variant="outline" onClick={() => navigate(APP_PATHS.connectorDownload)}>
                    Update connector
                  </Button>
                </div>
              </div>
            ) : null}

            {suggestion?.routeType === "LOCAL_ONLY" ? (
              <div className="rounded-lg border border-emerald-200 bg-emerald-50 p-4 text-sm text-emerald-950">
                This printer is best kept on the built-in printer helper path. Print a setup test label first, then start with one production label before a full batch.
                <div className="mt-4 flex flex-wrap gap-2">
                  <Button variant="outline" onClick={() => navigate(APP_PATHS.connectorDownload)}>
                    Step 1: Update connector
                  </Button>
                  <Button
                    variant="outline"
                    onClick={() => selectedLocalProfile && testExistingPrinter(selectedLocalProfile.id)}
                    disabled={!selectedLocalProfile || testRequiresRecovery(selectedLocalProfile) || Boolean(testingPrinterId)}
                  >
                    Step 3: Print setup test label
                  </Button>
                  <Button variant="outline" onClick={() => navigate(APP_PATHS.dashboard)}>
                    Back to dashboard
                  </Button>
                  <Button onClick={() => navigate(APP_PATHS.batches)}>Go to batches</Button>
                </div>
              </div>
            ) : (
              <>
                <div className="grid gap-4 md:grid-cols-2">
                  <div className="space-y-2">
                    <Label htmlFor="route-name">Saved printer name</Label>
                    <Input id="route-name" value={form.name} onChange={(event) => setForm((current) => ({ ...current, name: event.target.value }))} />
                  </div>
                  {form.connectionType === "NETWORK_DIRECT" ? (
                    <div className="space-y-2">
                      <Label htmlFor="delivery-mode">Connection path</Label>
                      <Select
                        value={form.deliveryMode}
                        onValueChange={(value: "DIRECT" | "SITE_GATEWAY") => setForm((current) => ({ ...current, deliveryMode: value }))}
                      >
                        <SelectTrigger id="delivery-mode">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="DIRECT">Connect directly from MSCQR</SelectItem>
                          <SelectItem value="SITE_GATEWAY">Send through the site print link</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  ) : (
                    <div className="rounded-lg border p-3 text-sm">
                      <div className="font-medium">Shared printer</div>
                      <div className="mt-1 text-xs text-muted-foreground">
                        MSCQR will save this as a shared printer and use the printer address shown here.
                      </div>
                    </div>
                  )}
                </div>

                <div className="flex items-center justify-between rounded-lg border p-3">
                  <div>
                <div className="font-medium">Technical printer details</div>
                <div className="text-xs text-muted-foreground">
                  Open this only if MSCQR could not fill in the printer address or label type correctly.
                </div>
                  </div>
                  <Switch checked={showAdvanced} onCheckedChange={setShowAdvanced} />
                </div>

                {showAdvanced ? (
                  <>
                    <div className="rounded-lg border bg-slate-50 p-3 text-xs text-muted-foreground">
                      Most people only need the printer&apos;s real network address here. Keep <span className="font-mono text-foreground">631</span> and <span className="font-mono text-foreground">/ipp/print</span> unless your printer shows different values. Click the <span className="inline-flex items-center gap-1 font-medium text-foreground"><CircleHelp className="h-3.5 w-3.5" /> info buttons</span> beside each field if you need help finding them.
                    </div>

                    {hasLocalOnlyIppAddress ? (
                      <div className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-950">
                        MSCQR found this printer through your Mac, but the saved setup still needs the printer&apos;s real network address. Replace <span className="font-mono">local</span> or any <span className="font-mono">dnssd://</span> address with the printer IP or network name.
                      </div>
                    ) : null}

                    <div className="grid gap-4 md:grid-cols-2">
                    <div className="space-y-2">
                      <FieldLabelWithHelp htmlFor="vendor" label="Vendor" field="vendor" />
                      <Input id="vendor" value={form.vendor} onChange={(event) => setForm((current) => ({ ...current, vendor: event.target.value }))} />
                    </div>
                    <div className="space-y-2">
                      <FieldLabelWithHelp htmlFor="model" label="Model" field="model" />
                      <Input id="model" value={form.model} onChange={(event) => setForm((current) => ({ ...current, model: event.target.value }))} />
                    </div>
                    {form.connectionType === "NETWORK_IPP" ? (
                      <>
                        <div className="space-y-2">
                          <FieldLabelWithHelp htmlFor="host" label="Printer address" field="host" />
                          <Input id="host" value={form.host} onChange={(event) => setForm((current) => ({ ...current, host: event.target.value }))} />
                        </div>
                        <div className="space-y-2">
                          <FieldLabelWithHelp htmlFor="port" label="Port" field="port" />
                          <Input id="port" value={form.port} onChange={(event) => setForm((current) => ({ ...current, port: event.target.value }))} />
                        </div>
                        <div className="space-y-2">
                          <FieldLabelWithHelp htmlFor="resource-path" label="Resource path" field="resourcePath" />
                          <Input
                            id="resource-path"
                            value={form.resourcePath}
                            onChange={(event) => setForm((current) => ({ ...current, resourcePath: event.target.value }))}
                          />
                        </div>
                        <div className="space-y-2">
                          <FieldLabelWithHelp htmlFor="printer-uri" label="Full printer address" field="printerUri" />
                          <Input
                            id="printer-uri"
                            value={form.printerUri}
                            onChange={(event) => setForm((current) => ({ ...current, printerUri: event.target.value }))}
                          />
                        </div>
                      </>
                    ) : (
                      <>
                        <div className="space-y-2">
                          <Label htmlFor="ip-address">Printer network address</Label>
                          <Input
                            id="ip-address"
                            value={form.ipAddress}
                            onChange={(event) => setForm((current) => ({ ...current, ipAddress: event.target.value }))}
                          />
                        </div>
                        <div className="space-y-2">
                          <Label htmlFor="raw-port">Printer port</Label>
                          <Input id="raw-port" value={form.port} onChange={(event) => setForm((current) => ({ ...current, port: event.target.value }))} />
                        </div>
                        <div className="space-y-2">
                          <Label htmlFor="command-language">Label type</Label>
                          <Select
                            value={form.commandLanguage}
                            onValueChange={(value: ManagedRouteForm["commandLanguage"]) =>
                              setForm((current) => ({ ...current, commandLanguage: value }))
                            }
                          >
                            <SelectTrigger id="command-language">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              {NETWORK_DIRECT_LANGUAGES.map((language) => (
                                <SelectItem key={language} value={language}>
                                  {language}
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                        </div>
                      </>
                    )}
                    </div>
                  </>
                ) : null}

                <div className="flex flex-wrap gap-2">
                  <ActionButton
                    data-testid="save-printer-setup"
                    onClick={saveRecommendedPrinter}
                    state={saveActionState}
                    idleLabel="Save printer and print test label"
                    pendingLabel="Saving and testing..."
                  />
                  <Button variant="outline" onClick={() => navigate(APP_PATHS.batches)}>
                    Go to batches
                  </Button>
                  <Button variant="ghost" onClick={() => navigate(APP_PATHS.settings)}>
                    <CircleHelp className="h-4 w-4" />
                    Back to settings
                  </Button>
                </div>
              </>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Current saved printers</CardTitle>
            <CardDescription>Active network profiles and printers saved for this connector.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {currentPrinters.length === 0 ? (
              <div className="rounded-lg border p-4 text-sm text-muted-foreground">
                No current saved printer. Select a printer on this connector or configure a network route.
              </div>
            ) : (
              currentPrinters.map((printer) => (
                <div key={printer.id} className="rounded-lg border p-4">
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <div>
                      <div className="flex items-center gap-2">
                        <div className="font-medium">{printer.name}</div>
                        <Badge variant={printer.registryStatus?.state === "READY" ? "default" : "secondary"}>
                          {printer.registryStatus?.state || "PENDING"}
                        </Badge>
                        {printer.isDefault ? <Badge variant="outline">Default</Badge> : null}
                      </div>
                      <div className="mt-1 text-xs text-muted-foreground">
                        {getPrinterDispatchLabel(printer)}
                        {printer.deliveryMode ? ` · ${printer.deliveryMode === "SITE_GATEWAY" ? "site print link" : "direct"}` : ""}
                        {printer.commandLanguage ? ` · ${printer.commandLanguage}` : ""}
                      </div>
                      <div className="mt-2 text-xs text-muted-foreground">
                        {sanitizePrinterUiError(printer.registryStatus?.detail, printer.registryStatus?.summary || "Printer route saved.")}
                      </div>
                    </div>
                    <div className="flex gap-2">
                      <Button
                        data-testid="run-test-print"
                        variant="outline"
                        onClick={() => testExistingPrinter(printer.id)}
                        disabled={testingPrinterId === printer.id || testRequiresRecovery(printer)}
                      >
                        {testingPrinterId === printer.id ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : null}
                        Print live test label
                      </Button>
                    </div>
                  </div>
                </div>
              ))
            )}
            <OtherSavedPrinters printers={otherPrinters} />
          </CardContent>
        </Card>

        <Separator />

        <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-4 text-sm text-emerald-950">
          <div className="flex items-start gap-3">
            <CheckCircle2 className="mt-0.5 h-5 w-5" />
            <div>
              <div className="font-medium">How duplicates stay blocked</div>
              <div className="mt-1 text-xs leading-5">
                Once a print run is active, MSCQR will resume that job instead of creating a second one for the same batch. A label only becomes printed after the printer route confirms completion.
              </div>
            </div>
          </div>
        </div>
      </div>
    </DashboardLayout>
  );
}
