import { execFile } from "child_process";
import net from "net";
import os from "os";
import { promisify } from "util";

import { inferZplPrinterDpi, isVirtualPrinterIdentity, isZplCompatibleLanguageList } from "../printing/zplCompatibilityContract";

const execFileAsync = promisify(execFile);

export type LocalAgentPrinter = {
  printerId: string;
  printerName: string;
  model: string | null;
  connection: string | null;
  online: boolean;
  isDefault: boolean;
  protocols: string[];
  languages: string[];
  mediaSizes: string[];
  dpi: number | null;
  deviceUri?: string | null;
  portName?: string | null;
  windowsPortName?: string | null;
  windowsPortHost?: string | null;
  windowsPortNumber?: number | null;
  queueStatus?: string | null;
  queueHasErrors?: boolean;
  stuckJobCount?: number;
  retainedJobCount?: number;
  usbAvailable?: boolean;
  windowsPortReachable?: boolean | null;
  discoverySource?: LocalAgentPrinterDiscoverySource;
};

export type LocalAgentPrinterDiscoverySource = "powershell-get-printer" | "cim" | "none";

export type LocalAgentPrinterDiscoveryCommandDiagnostics = {
  command: "powershell-get-printer" | "cim" | "printer-ports";
  commandPath: string;
  exitCode: number | null;
  durationMs?: number;
  timedOut: boolean;
  stdoutLength: number;
  stderr: string | null;
  rawStdoutSample: string | null;
  parseError: string | null;
};

export type LocalAgentPrinterDiscoveryDiagnostics = {
  platform: string;
  primaryEnumerationCount: number;
  fallbackEnumerationCount: number;
  selectedSource: LocalAgentPrinterDiscoverySource;
  primaryError: string | null;
  fallbackError: string | null;
  commands?: {
    primary: LocalAgentPrinterDiscoveryCommandDiagnostics;
    fallback: LocalAgentPrinterDiscoveryCommandDiagnostics;
    ports?: LocalAgentPrinterDiscoveryCommandDiagnostics;
  };
  printers: Array<{
    name: string;
    portName: string | null;
    source: LocalAgentPrinterDiscoverySource;
  }>;
};

export type LocalAgentCapabilitySummary = {
  transports: string[];
  protocols: string[];
  languages: string[];
  supportsRaster: boolean;
  supportsPdf: boolean;
  dpiOptions: number[];
  mediaSizes: string[];
};

export type LocalAgentPrinterSelectionSource =
  | "persisted"
  | "default"
  | "first_online"
  | "first_available"
  | "none";

export type LocalAgentPrinterSelection = {
  printer: LocalAgentPrinter | null;
  printerId: string | null;
  printerName: string | null;
  selectionSource: LocalAgentPrinterSelectionSource;
};

export type PrinterDiscoveryState = "AVAILABLE" | "EMPTY" | "FAILED" | "TIMED_OUT" | "PENDING";

export type LocalAgentSetupVerificationState = "READY" | "NO_PRINTERS" | "PRINTER_UNAVAILABLE"
  | "ENUMERATION_FAILED" | "ENUMERATION_TIMED_OUT" | "INVENTORY_PENDING";

export type LocalAgentSetupVerification = {
  state: LocalAgentSetupVerificationState;
  success: boolean;
  message: string;
  printerCount: number;
  onlinePrinterCount: number;
  selectedPrinterId: string | null;
  selectedPrinterName: string | null;
  selectionSource: LocalAgentPrinterSelectionSource;
};

type ParsedSystemProfilerPrinter = {
  name: string;
  model: string | null;
  uri: string | null;
  printerCommands: string[];
  status: string | null;
  isDefault: boolean;
};

type ParsedLpoptions = {
  mediaSizes: string[];
  dpiOptions: number[];
};

type ParsedWindowsPrinter = {
  name: string;
  driverName: string | null;
  dpi: number | null;
  languages: string[];
  portName: string | null;
  portHost: string | null;
  portNumber: number | null;
  queueStatus: string | null;
  queueHasErrors: boolean;
  stuckJobCount: number;
  retainedJobCount: number;
  online: boolean;
  isDefault: boolean;
  discoverySource?: LocalAgentPrinterDiscoverySource;
};

type WindowsPowerShellCommandName = LocalAgentPrinterDiscoveryCommandDiagnostics["command"];

export type WindowsPrinterDiscoveryCommandOutput = {
  commandPath?: string | null;
  stdout?: string | Buffer | null;
  stderr?: string | Buffer | null;
  exitCode?: number | null;
  timedOut?: boolean;
  durationMs?: number;
};

export type WindowsPrinterDiscoveryDependencies = {
  execPowerShellJsonCommand?: (
    commandName: WindowsPowerShellCommandName,
    command: string
  ) => Promise<WindowsPrinterDiscoveryCommandOutput>;
  portProbe?: (host: string, port: number) => Promise<boolean>;
};

const COMMAND_TIMEOUT_MS = 1500;
// Windows discovery probes reached 1,804 ms on the qualification workstation.
const WINDOWS_DISCOVERY_COMMAND_TIMEOUT_MS = 2000;
const MAX_BUFFER = 1024 * 1024 * 2;
const WINDOWS_PORT_PROBE_TIMEOUT_MS = Math.max(
  150,
  Number(process.env.PRINT_AGENT_WINDOWS_PORT_PROBE_TIMEOUT_MS || 350) || 350
);
const JOB_POLL_MS = Math.max(500, Number(process.env.PRINT_AGENT_JOB_POLL_MS || 1200) || 1200);
const JOB_WAIT_TIMEOUT_MS = Math.max(5_000, Number(process.env.PRINT_AGENT_JOB_WAIT_TIMEOUT_MS || 60_000) || 60_000);
const toCleanString = (value: unknown, max = 180) => String(value || "").trim().slice(0, max);

const truncateDiagnosticText = (value: unknown, max = 1200) => {
  const normalized = String(value || "")
    .replace(/\u0000/g, "")
    .replace(/[^\S\r\n]+/g, " ")
    .replace(/[A-Za-z]:\\Users\\[^\\\r\n]+/g, "C:\\Users\\[redacted]")
    .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, "[redacted-email]")
    .trim();
  if (!normalized) return null;
  return normalized.length > max ? `${normalized.slice(0, max)}...` : normalized;
};

const toBoolean = (value: unknown) => {
  if (typeof value === "boolean") return value;
  if (typeof value === "number") return value !== 0;
  const normalized = String(value || "").trim().toLowerCase();
  return ["1", "true", "yes", "y", "on"].includes(normalized);
};

const uniqueStrings = (values: Array<string | null | undefined>, maxItems = 24) => {
  const seen = new Set<string>();
  for (const value of values) {
    const normalized = toCleanString(value, 120);
    if (!normalized) continue;
    seen.add(normalized);
    if (seen.size >= maxItems) break;
  }
  return Array.from(seen);
};

const normalizePrinterKey = (value: string) =>
  String(value || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");

export const isVirtualNonLabelPrinter = (printer?: LocalAgentPrinter | null) =>
  Boolean(printer && isVirtualPrinterIdentity(printer.printerId, printer.printerName, printer.model));

export const isPreferredLabelPrinter = (printer?: LocalAgentPrinter | null) =>
  Boolean(printer && !isVirtualNonLabelPrinter(printer) && isZplCompatibleLanguageList(printer.languages));

export const zplPrinterIdentity = (printer: LocalAgentPrinter) =>
  JSON.stringify([printer.printerId, printer.model, printer.portName, printer.deviceUri]);

export const applyConfirmedZplCapabilities = (
  printer: LocalAgentPrinter,
  confirmation?: { zplCompatible?: boolean; dpi?: number; zplPrinterIdentity?: string } | null
): LocalAgentPrinter => {
  if (isVirtualNonLabelPrinter(printer) || !confirmation?.zplCompatible || confirmation.zplPrinterIdentity !== zplPrinterIdentity(printer) || confirmation.dpi !== 300 ||
      (printer.dpi != null && printer.dpi !== 300) ||
      (printer.languages.length > 0 && !isZplCompatibleLanguageList(printer.languages))) return printer;
  return { ...printer, languages: [...new Set([...printer.languages, "ZPL"])], dpi: printer.dpi ?? 300 };
};

export const getPrinterSelectionRank = (printer: LocalAgentPrinter) => {
  let score = 0;
  if (printer.online === false) score -= 100;
  if (printer.isDefault) score += 10;
  if (String(printer.connection || "").toLowerCase() === "usb") score += 12;
  if (isPreferredLabelPrinter(printer)) score += 40;
  if (isVirtualNonLabelPrinter(printer)) score -= 80;
  return score;
};

const sortByPrinterPreference = (printers: LocalAgentPrinter[]) =>
  [...printers].sort((left, right) => {
    const rankDelta = getPrinterSelectionRank(right) - getPrinterSelectionRank(left);
    if (rankDelta !== 0) return rankDelta;
    return left.printerName.localeCompare(right.printerName);
  });

const selectionSourceForPrinter = (
  printer: LocalAgentPrinter | null,
  fallback: Exclude<LocalAgentPrinterSelectionSource, "persisted" | "none">
): LocalAgentPrinterSelectionSource => {
  if (!printer) return "none";
  if (printer.isDefault) return "default";
  return fallback;
};

const maybeExecFile = async (file: string, args: string[]) => {
  try {
    return await execFileAsync(file, args, {
      timeout: COMMAND_TIMEOUT_MS,
      maxBuffer: MAX_BUFFER,
    });
  } catch (error: any) {
    if (error?.code === "ENOENT") return { stdout: "", stderr: "" };
    if (error?.killed || error?.signal === "SIGTERM") return { stdout: "", stderr: "" };
    throw error;
  }
};

const decodeCommandOutput = (value: string | Buffer | null | undefined) => {
  if (!value) return "";
  if (typeof value === "string") return value;
  if (value.length >= 2) {
    if (value[0] === 0xff && value[1] === 0xfe) return value.subarray(2).toString("utf16le");
    if (value[0] === 0xfe && value[1] === 0xff) return value.subarray(2).swap16().toString("utf16le");
  }
  let oddNulls = 0;
  let evenNulls = 0;
  const sampleLength = Math.min(value.length, 200);
  for (let index = 0; index < sampleLength; index += 1) {
    if (value[index] !== 0) continue;
    if (index % 2 === 0) evenNulls += 1;
    else oddNulls += 1;
  }
  if (oddNulls > sampleLength / 8 && oddNulls > evenNulls * 2) return value.toString("utf16le");
  if (evenNulls > sampleLength / 8 && evenNulls > oddNulls * 2) return Buffer.from(value).swap16().toString("utf16le");
  return value.toString("utf8");
};

const byteLengthForCommandOutput = (value: string | Buffer | null | undefined) =>
  Buffer.isBuffer(value) ? value.length : Buffer.byteLength(String(value || ""), "utf8");

const execFileDetailed = (file: string, args: string[]) =>
  new Promise<WindowsPrinterDiscoveryCommandOutput>((resolve) => {
    const started = performance.now();
    execFile(
      file,
      args,
      {
        timeout: WINDOWS_DISCOVERY_COMMAND_TIMEOUT_MS,
        maxBuffer: MAX_BUFFER,
        encoding: "buffer",
        windowsHide: true,
      },
      (error: any, stdout, stderr) => {
        const numericCode = Number(error?.code);
        const exitCode =
          error && Number.isFinite(numericCode)
            ? numericCode
            : error?.code === "ENOENT"
              ? null
              : error
                ? 1
                : 0;
        resolve({
          commandPath: file,
          stdout: stdout || "",
          stderr: stderr || error?.message || "",
          exitCode,
          timedOut: error?.killed === true && error?.signal === "SIGTERM",
          durationMs: Math.round(performance.now() - started),
        });
      }
    );
  });

const windowsPowerShellCandidates = () =>
  uniqueStrings(
    [
      process.env.SystemRoot ? `${process.env.SystemRoot}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe` : null,
      process.env.WINDIR ? `${process.env.WINDIR}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe` : null,
      "powershell.exe",
    ],
    3
  );

const runWindowsPowerShellJsonCommand = async (
  commandName: WindowsPowerShellCommandName,
  command: string
): Promise<WindowsPrinterDiscoveryCommandOutput> => {
  let lastResult: WindowsPrinterDiscoveryCommandOutput | null = null;
  for (const commandPath of windowsPowerShellCandidates()) {
    const result = await execFileDetailed(commandPath, [
      "-NoProfile",
      "-ExecutionPolicy",
      "Bypass",
      "-Command",
      command,
    ]);
    lastResult = { ...result, commandPath };
    if (result.exitCode !== null || !/ENOENT/i.test(decodeCommandOutput(result.stderr))) return lastResult;
  }
  return lastResult || {
    commandPath: "powershell.exe",
    stdout: "",
    stderr: "powershell.exe was not found.",
    exitCode: null,
  };
};

export const parseLpstatPrinters = (stdout: string) => {
  const rows: Array<{ printerId: string; online: boolean }> = [];
  for (const rawLine of String(stdout || "").split(/\r?\n/)) {
    const line = rawLine.trim();
    const match = line.match(/^printer\s+(\S+)\s+(.*)$/i);
    if (!match) continue;
    const printerId = match[1];
    const statusText = match[2].toLowerCase();
    const online =
      !statusText.includes("disabled") &&
      !statusText.includes("offline") &&
      !statusText.includes("paused");
    rows.push({ printerId, online });
  }
  return rows;
};

export const parseDefaultPrinter = (stdout: string) => {
  const match = String(stdout || "").match(/system default destination:\s*(\S+)/i);
  return match?.[1] || null;
};

export const parseLpstatUris = (stdout: string) => {
  const byId = new Map<string, string>();
  for (const rawLine of String(stdout || "").split(/\r?\n/)) {
    const line = rawLine.trim();
    const match = line.match(/^device for\s+(\S+):\s+(.+)$/i);
    if (!match) continue;
    byId.set(match[1], match[2].trim());
  }
  return byId;
};

export const parseLpoptionsDetails = (stdout: string): ParsedLpoptions => {
  const mediaSizes = new Set<string>();
  const dpiOptions = new Set<number>();

  for (const rawLine of String(stdout || "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;

    if (/^PageSize\/|^media\/|^MediaSize\//i.test(line)) {
      const [, rawValues = ""] = line.split(":", 2);
      for (const token of rawValues.split(/\s+/)) {
        const normalized = token.replace(/^\*/, "").trim();
        if (!normalized) continue;
        mediaSizes.add(normalized);
      }
    }

    if (/dpi|resolution/i.test(line)) {
      for (const match of line.matchAll(/(\d{2,4})dpi|(\d{2,4})/gi)) {
        const value = Number(match[1] || match[2] || 0);
        if (Number.isFinite(value) && value >= 72 && value <= 2400) {
          dpiOptions.add(value);
        }
      }
    }
  }

  return {
    mediaSizes: Array.from(mediaSizes).slice(0, 24),
    dpiOptions: Array.from(dpiOptions).sort((a, b) => a - b).slice(0, 12),
  };
};

export const parseSystemProfilerPrinters = (stdout: string): ParsedSystemProfilerPrinter[] => {
  const payload = JSON.parse(String(stdout || "{}"));
  const rows = Array.isArray(payload?.SPPrintersDataType) ? payload.SPPrintersDataType : [];
  const printers: ParsedSystemProfilerPrinter[] = [];
  for (const raw of rows) {
    if (!raw || typeof raw !== "object") continue;
    const printerCommands = String((raw as any).printercommands || "")
      .split(/[,\s]+/)
      .map((value) => value.trim().toUpperCase())
      .filter(Boolean)
      .filter((value) => value !== "NONE");
    printers.push({
      name: toCleanString((raw as any)._name || (raw as any).name),
      model: toCleanString((raw as any).ppd || (raw as any).model) || null,
      uri: toCleanString((raw as any).uri, 512) || null,
      printerCommands,
      status: toCleanString((raw as any).status, 80) || null,
      isDefault: String((raw as any).default || "").trim().toLowerCase() === "yes",
    });
  }
  return printers;
};

const parseWindowsPrinterRows = (
  raw: unknown,
  options: {
    ports?: unknown;
    jobs?: unknown;
    source?: LocalAgentPrinterDiscoverySource;
  } = {}
): ParsedWindowsPrinter[] => {
  const rows = Array.isArray(raw) ? raw : Array.isArray((raw as any)?.printers) ? (raw as any).printers : raw ? [raw] : [];
  const portsByName = new Map<string, any>();
  const jobsByPrinter = new Map<string, any[]>();
  const portRows =
    Array.isArray(options.ports) ? options.ports : !Array.isArray(raw) && raw && typeof raw === "object" ? (raw as any).ports : [];
  const jobRows =
    Array.isArray(options.jobs) ? options.jobs : !Array.isArray(raw) && raw && typeof raw === "object" ? (raw as any).jobs : [];
  for (const port of Array.isArray(portRows) ? portRows : []) {
    const name = toCleanString(port?.Name || port?.name, 180);
    if (name) portsByName.set(name, port);
  }
  for (const job of Array.isArray(jobRows) ? jobRows : []) {
    const printerName = toCleanString(job?.PrinterName || job?.printerName, 180);
    if (!printerName) continue;
    jobsByPrinter.set(printerName, [...(jobsByPrinter.get(printerName) || []), job]);
  }
  const printers: ParsedWindowsPrinter[] = [];
  for (const row of rows) {
    if (!row || typeof row !== "object") continue;
    const name = toCleanString((row as any).Name || (row as any).name);
    if (!name) continue;
    const portName = toCleanString((row as any).PortName || (row as any).portName, 180) || null;
    const port = portName ? portsByName.get(portName) : null;
    const workOffline = toBoolean((row as any).WorkOffline);
    const printerStatusRaw = (row as any).PrinterStatus;
    const printerStatus = Number(printerStatusRaw);
    const extendedStatus = Number((row as any).ExtendedPrinterStatus);
    const detectedErrorState = Number((row as any).DetectedErrorState);
    const queueStatus = toCleanString(
      typeof printerStatusRaw === "string" ? printerStatusRaw : (row as any).Status || (row as any).status,
      120
    ) || (Number.isFinite(printerStatus) ? `PrinterStatus ${printerStatus}` : null);
    const queueStatusText = `${queueStatus || ""} ${toCleanString((row as any).Status || (row as any).status, 120)}`.toLowerCase();
    const jobs = jobsByPrinter.get(name) || [];
    const retainedJobCount = jobs.filter((job) => String(job?.JobStatus || job?.jobStatus || "").toLowerCase().includes("retained")).length;
    const stuckJobCount = jobs.filter((job) => {
      const text = String(job?.JobStatus || job?.jobStatus || "").toLowerCase();
      return /error|blocked|paused|offline|retained|restart|delet/i.test(text);
    }).length;
    const queueHasErrors =
      workOffline ||
      queueStatusText.includes("error") ||
      queueStatusText.includes("offline") ||
      queueStatusText.includes("paused") ||
      [7].includes(printerStatus) ||
      [7].includes(extendedStatus) ||
      (Number.isFinite(detectedErrorState) && detectedErrorState >= 4 && detectedErrorState !== 12);
    const online = !queueHasErrors;
    printers.push({
      name,
      driverName: toCleanString((row as any).DriverName || (row as any).driverName) || null,
      dpi: inferWindowsDpi(toCleanString((row as any).DriverName || (row as any).driverName) || null),
      languages: inferWindowsLanguages(toCleanString((row as any).DriverName || (row as any).driverName) || null),
      portName,
      portHost: toCleanString(port?.PrinterHostAddress || port?.printerHostAddress || port?.HostAddress, 180) || null,
      portNumber: Number.isFinite(Number(port?.PortNumber || port?.portNumber)) ? Number(port?.PortNumber || port?.portNumber) : null,
      queueStatus,
      queueHasErrors,
      stuckJobCount,
      retainedJobCount,
      online,
      isDefault: toBoolean((row as any).Default),
      discoverySource: options.source,
    });
  }
  return printers;
};

export const parseWindowsPrinters = (stdout: string): ParsedWindowsPrinter[] => {
  const raw = JSON.parse(String(stdout || "[]"));
  return parseWindowsPrinterRows(raw);
};

const parseWindowsCommandJsonRows = (
  stdout: string,
  options: {
    ports?: unknown;
    defaultsByName?: Map<string, boolean>;
    source: Exclude<LocalAgentPrinterDiscoverySource, "none">;
  }
) => {
  const raw: unknown = JSON.parse(stdout);
  if (!raw || typeof raw !== "object") throw new Error("Windows printer inventory must be a JSON object or array.");
  const seenNames = new Set<string>();
  const rows = (Array.isArray(raw) ? raw : [raw]).map((row) => {
    const entry = row as { Name?: unknown; name?: unknown; Default?: unknown } | null;
    const nameValue = entry?.Name ?? entry?.name;
    const name = typeof nameValue === "string" ? toCleanString(nameValue) : "";
    if (!name || seenNames.has(name.toLowerCase())) {
      throw new Error("Windows printer inventory is partial or malformed.");
    }
    seenNames.add(name.toLowerCase());
    if (entry?.Default !== undefined || !options.defaultsByName?.has(name)) return row;
    return {
      ...entry,
      Default: options.defaultsByName.get(name),
    };
  });
  return parseWindowsPrinterRows(rows, {
    ports: options.ports,
    source: options.source,
  });
};

const buildCommandDiagnostics = (
  command: WindowsPowerShellCommandName,
  output: WindowsPrinterDiscoveryCommandOutput,
  parseError: string | null
): LocalAgentPrinterDiscoveryCommandDiagnostics => {
  const stdout = decodeCommandOutput(output.stdout);
  const stderr = decodeCommandOutput(output.stderr);
  return {
    command,
    commandPath: toCleanString(output.commandPath || "powershell.exe", 500) || "powershell.exe",
    exitCode: output.exitCode ?? null,
    durationMs: output.durationMs,
    timedOut: output.timedOut === true,
    stdoutLength: byteLengthForCommandOutput(output.stdout),
    stderr: truncateDiagnosticText(stderr, 1200),
    rawStdoutSample: truncateDiagnosticText(stdout, 1600),
    parseError: truncateDiagnosticText(parseError, 500),
  };
};

const commandErrorMessage = (diagnostics: LocalAgentPrinterDiscoveryCommandDiagnostics) => {
  if (diagnostics.timedOut) return "Windows printer discovery timed out.";
  if (diagnostics.parseError) return diagnostics.parseError;
  if (diagnostics.stderr) return diagnostics.stderr;
  if (diagnostics.exitCode !== 0 && diagnostics.exitCode !== null) {
    return `PowerShell command exited with code ${diagnostics.exitCode}.`;
  }
  if (diagnostics.exitCode === null) return "PowerShell command could not be started.";
  return null;
};

export const parseWindowsPrinterDiscovery = (
  stdout: string
): {
  rows: ParsedWindowsPrinter[];
  diagnostics: LocalAgentPrinterDiscoveryDiagnostics;
} => {
  const raw = JSON.parse(String(stdout || "{}"));
  const ports = raw?.ports || [];
  const jobs = raw?.jobs || [];
  const primaryRows = parseWindowsPrinterRows(raw?.primaryPrinters || [], {
    ports,
    jobs,
    source: "powershell-get-printer",
  });
  const fallbackRows = parseWindowsPrinterRows(raw?.fallbackPrinters || [], {
    ports,
    jobs,
    source: "cim",
  });
  const selectedSource: LocalAgentPrinterDiscoverySource =
    primaryRows.length > 0 ? "powershell-get-printer" : fallbackRows.length > 0 ? "cim" : "none";
  const rows =
    selectedSource === "powershell-get-printer" ? primaryRows : selectedSource === "cim" ? fallbackRows : [];

  return {
    rows,
    diagnostics: {
      platform: "win32",
      primaryEnumerationCount: primaryRows.length,
      fallbackEnumerationCount: fallbackRows.length,
      selectedSource,
      primaryError: toCleanString(raw?.primaryError, 500) || null,
      fallbackError: toCleanString(raw?.fallbackError, 500) || null,
      printers: rows.map((printer) => ({
        name: printer.name,
        portName: printer.portName,
        source: printer.discoverySource || selectedSource,
      })),
    },
  };
};

const inferProtocols = (uri: string | null) => {
  const normalized = toCleanString(uri, 512).toLowerCase();
  const values: string[] = [];
  if (!normalized) return values;
  if (normalized.startsWith("usb://")) values.push("usb");
  if (normalized.startsWith("socket://")) values.push("raw-9100");
  if (normalized.startsWith("ipp://")) values.push("ipp");
  if (normalized.startsWith("ipps://")) values.push("ipps");
  if (normalized.startsWith("dnssd://")) values.push("dnssd");
  if (normalized.includes("_ipps._tcp")) values.push("ipps");
  if (normalized.includes("_ipp._tcp")) values.push("ipp");
  return uniqueStrings(values, 8);
};

const inferConnection = (uri: string | null) => {
  const normalized = toCleanString(uri, 512).toLowerCase();
  if (!normalized) return "spooler";
  if (normalized.startsWith("usb://")) return "usb";
  if (normalized.startsWith("socket://")) return "network";
  if (normalized.startsWith("ipps://") || normalized.includes("_ipps._tcp")) return "ipps";
  if (normalized.startsWith("ipp://") || normalized.includes("_ipp._tcp")) return "ipp";
  if (normalized.startsWith("dnssd://")) return "bonjour";
  return "spooler";
};

const inferFriendlyName = (printerId: string, profiler: ParsedSystemProfilerPrinter | null) => {
  if (profiler?.name) return profiler.name;
  return printerId.replace(/_/g, " ");
};

const inferLanguages = (profiler: ParsedSystemProfilerPrinter | null) => {
  const values = profiler?.printerCommands || [];
  const known = values.filter((value) =>
    ["ZPL", "TSPL", "SBPL", "EPL", "CPCL", "ESC_POS", "ESC/POS"].includes(value)
  );
  return uniqueStrings(
    known.map((value) => (value === "ESC/POS" ? "ESC_POS" : value)),
    8
  );
};

const inferWindowsConnection = (portName: string | null) => {
  const normalized = toCleanString(portName, 180).toUpperCase();
  if (!normalized) return "spooler";
  if (normalized.startsWith("USB")) return "usb";
  if (normalized.includes("9100")) return "network";
  if (normalized.startsWith("WSD")) return "network";
  if (normalized.startsWith("IP_")) return "network";
  if (normalized.includes("IPP")) return "ipp";
  if (normalized.includes("IPPS")) return "ipps";
  if (normalized.startsWith("\\\\")) return "shared";
  return "spooler";
};

const inferWindowsProtocols = (portName: string | null) => {
  const normalized = toCleanString(portName, 180).toUpperCase();
  const protocols: string[] = [];
  if (!normalized) return protocols;
  if (normalized.startsWith("USB")) protocols.push("usb");
  if (normalized.startsWith("WSD")) protocols.push("wsd");
  if (normalized.startsWith("IP_") || normalized.includes("9100")) protocols.push("tcp");
  if (normalized.includes("IPP")) protocols.push("ipp");
  if (normalized.includes("IPPS")) protocols.push("ipps");
  if (normalized.startsWith("\\\\")) protocols.push("shared");
  return uniqueStrings(protocols, 8);
};

const isWindowsNetworkPortReachable = (host: string, port: number) =>
  new Promise<boolean>((resolve) => {
    const socket = net.createConnection({ host, port, timeout: WINDOWS_PORT_PROBE_TIMEOUT_MS }, () => {
      socket.destroy();
      resolve(true);
    });
    const finish = () => {
      socket.destroy();
      resolve(false);
    };
    socket.once("timeout", finish);
    socket.once("error", finish);
  });

const inferWindowsLanguages = (driverName: string | null) => {
  const combined = String(driverName || "").toUpperCase();
  const languages: string[] = [];
  if (combined.includes("ZPL") || combined.includes("ZPL-II") || combined.includes("ZPL II") || combined.includes("ZSIM")) languages.push("ZPL");
  if (combined.includes("TSPL")) languages.push("TSPL");
  if (combined.includes("SBPL") || combined.includes("SATO")) languages.push("SBPL");
  if (combined.includes("EPL")) languages.push("EPL");
  if (combined.includes("CPCL")) languages.push("CPCL");
  if (combined.includes("ESC/POS") || combined.includes("ESC_POS") || combined.includes("RECEIPT")) languages.push("ESC_POS");
  return uniqueStrings(languages, 8);
};

const inferWindowsDpi = (driverName: string | null) => inferZplPrinterDpi(driverName);

export const buildCapabilitySummary = (
  printers: LocalAgentPrinter[],
  selectedPrinterId: string | null
): LocalAgentCapabilitySummary | null => {
  const selected = resolveSelectedPrinter(printers, selectedPrinterId).printer;
  if (!selected) return null;

  return {
    transports: uniqueStrings([selected.connection, "spooler", "pdf-raster"], 6),
    protocols: uniqueStrings(selected.protocols, 12),
    languages: uniqueStrings(selected.languages.length > 0 ? selected.languages : ["AUTO"], 12),
    supportsRaster: true,
    supportsPdf: true,
    dpiOptions: selected.dpi ? [selected.dpi] : [],
    mediaSizes: selected.mediaSizes.slice(0, 12),
  };
};

export const resolveSelectedPrinter = (
  printers: LocalAgentPrinter[],
  persistedSelectedPrinterId: string | null
): LocalAgentPrinterSelection => {
  if (printers.length === 0) {
    return {
      printer: null,
      printerId: null,
      printerName: null,
      selectionSource: "none",
    };
  }

  const persisted =
    persistedSelectedPrinterId
      ? printers.find((printer) => printer.printerId === persistedSelectedPrinterId) || null
      : null;
  const bestOnline = sortByPrinterPreference(printers.filter((printer) => printer.online !== false))[0] || null;
  const bestAvailable = sortByPrinterPreference(printers)[0] || null;

  if (persisted) {
    const shouldRepairPersisted =
      bestOnline &&
      isPreferredLabelPrinter(bestOnline) &&
      persisted.printerId !== bestOnline.printerId &&
      isVirtualNonLabelPrinter(persisted);

    if (shouldRepairPersisted) {
      return {
        printer: bestOnline,
        printerId: bestOnline.printerId,
        printerName: bestOnline.printerName,
        selectionSource: selectionSourceForPrinter(bestOnline, "first_online"),
      };
    }

    return {
      printer: persisted,
      printerId: persisted.printerId,
      printerName: persisted.printerName,
      selectionSource: "persisted",
    };
  }

  if (bestOnline) {
    return {
      printer: bestOnline,
      printerId: bestOnline.printerId,
      printerName: bestOnline.printerName,
      selectionSource: selectionSourceForPrinter(bestOnline, "first_online"),
    };
  }

  if (bestAvailable) {
    return {
      printer: bestAvailable,
      printerId: bestAvailable.printerId,
      printerName: bestAvailable.printerName,
      selectionSource: selectionSourceForPrinter(bestAvailable, "first_available"),
    };
  }

  return {
    printer: null,
    printerId: null,
    printerName: null,
    selectionSource: "none",
  };
};

export function resolveDiscoveredPrinter(printers: LocalAgentPrinter[], persistedPrinterId: string | null) {
  const labelPrinters = printers.filter(printer => !isVirtualNonLabelPrinter(printer));
  const persisted = labelPrinters.find(printer => printer.printerId === persistedPrinterId);
  if (persistedPrinterId && !persisted) return resolveSelectedPrinter([], null);
  return resolveSelectedPrinter(labelPrinters, persistedPrinterId);
}

export const buildSetupVerification = (params: {
  printers: LocalAgentPrinter[];
  selection: LocalAgentPrinterSelection;
  connected: boolean;
  inventoryError?: string | null;
  discoveryState?: PrinterDiscoveryState;
}): LocalAgentSetupVerification => {
  const printerCount = params.printers.length;
  const onlinePrinterCount = params.printers.filter((printer) => printer.online).length;

  if (printerCount === 0) {
    return {
      state: params.discoveryState === "TIMED_OUT" ? "ENUMERATION_TIMED_OUT"
        : params.discoveryState === "FAILED" ? "ENUMERATION_FAILED"
          : params.discoveryState === "PENDING" ? "INVENTORY_PENDING" : "NO_PRINTERS",
      success: false,
      message: params.inventoryError || "Windows did not report any printers yet.",
      printerCount,
      onlinePrinterCount,
      selectedPrinterId: null,
      selectedPrinterName: null,
      selectionSource: "none",
    };
  }

  if (
    params.selection.printer &&
    params.selection.printer.online &&
    !params.selection.printer.queueHasErrors &&
    params.connected &&
    !isVirtualNonLabelPrinter(params.selection.printer)
  ) {
    return {
      state: "READY",
      success: true,
      message: `${params.selection.printer.printerName} is installed and ready for a printer test label.`,
      printerCount,
      onlinePrinterCount,
      selectedPrinterId: params.selection.printer.printerId,
      selectedPrinterName: params.selection.printer.printerName,
      selectionSource: params.selection.selectionSource,
    };
  }

  const message = params.selection.printer
    ? isVirtualNonLabelPrinter(params.selection.printer)
      ? "Fax/PDF printers cannot be used for MSCQR labels. Choose a ZPL-compatible label printer."
      : params.selection.printer.queueHasErrors
        ? `${params.selection.printer.printerName} has a Windows queue error. Clear the queue or choose another ZPL-compatible printer.`
      : `${params.selection.printer.printerName} is installed, but Windows is not exposing it as an online printer yet.`
    : "Printers were detected, but MSCQR could not resolve a usable printer yet.";

  return {
    state: "PRINTER_UNAVAILABLE",
    success: false,
    message,
    printerCount,
    onlinePrinterCount,
    selectedPrinterId: params.selection.printerId,
    selectedPrinterName: params.selection.printerName,
    selectionSource: params.selection.selectionSource,
  };
};

const WINDOWS_GET_PRINTER_COMMAND =
  "$ErrorActionPreference='Stop'; ConvertTo-Json -InputObject @(Get-Printer | Select-Object Name,DriverName,PortName,PrinterStatus,WorkOffline,Shared,Published) -Depth 4 -Compress";
const WINDOWS_CIM_PRINTER_COMMAND =
  "$ErrorActionPreference='Stop'; ConvertTo-Json -InputObject @(Get-CimInstance Win32_Printer | Select-Object Name,DriverName,PortName,PrinterStatus,WorkOffline,Default,Network,Local,Shared,Published) -Depth 4 -Compress";
const WINDOWS_PRINTER_PORT_COMMAND =
  "$ErrorActionPreference='Stop'; ConvertTo-Json -InputObject @(Get-PrinterPort | Select-Object Name,PrinterHostAddress,PortNumber) -Depth 4 -Compress";

export const listWindowsLocalPrinters = async (
  dependencies: WindowsPrinterDiscoveryDependencies = {}
): Promise<{
  printers: LocalAgentPrinter[];
  error: string | null;
  diagnostics: LocalAgentPrinterDiscoveryDiagnostics;
  discoveryState: PrinterDiscoveryState;
  observedAt: string;
}> => {
  const execPowerShellJsonCommand = dependencies.execPowerShellJsonCommand || runWindowsPowerShellJsonCommand;
  const portProbe = dependencies.portProbe || isWindowsNetworkPortReachable;

  const [primaryOutput, fallbackOutput, portsOutput] = await Promise.all([
    execPowerShellJsonCommand("powershell-get-printer", WINDOWS_GET_PRINTER_COMMAND),
    execPowerShellJsonCommand("cim", WINDOWS_CIM_PRINTER_COMMAND),
    execPowerShellJsonCommand("printer-ports", WINDOWS_PRINTER_PORT_COMMAND),
  ]);
  let ports: unknown[] = [];
  let portsParseError: string | null = null;
  if (portsOutput.exitCode === 0 && !portsOutput.timedOut) {
    try {
      const raw = JSON.parse(decodeCommandOutput(portsOutput.stdout));
      if (!Array.isArray(raw)) throw new Error("Windows printer ports must be a JSON array.");
      ports = raw;
    } catch (error) {
      portsParseError = error instanceof Error ? error.message : "Could not parse Windows printer ports.";
    }
  }
  let primaryParseError: string | null = null;
  let fallbackParseError: string | null = null;
  const parsedRows = (
    output: WindowsPrinterDiscoveryCommandOutput,
    source: "cim" | "powershell-get-printer",
    defaultsByName?: Map<string, boolean>
  ) => {
    if (output.exitCode !== 0 || output.timedOut) return [];
    try {
      return parseWindowsCommandJsonRows(decodeCommandOutput(output.stdout), { source, defaultsByName, ports });
    } catch (error) {
      const message = error instanceof Error ? error.message : "Could not parse Windows printer inventory.";
      if (source === "cim") fallbackParseError = message;
      else primaryParseError = message;
      return [];
    }
  };

  const fallbackRows = parsedRows(fallbackOutput, "cim");
  const defaultsByName = new Map(fallbackRows.map(printer => [printer.name, printer.isDefault]));
  const primaryRows = parsedRows(primaryOutput, "powershell-get-printer", defaultsByName);
  const selectedSource = primaryRows.length ? "powershell-get-printer" : fallbackRows.length ? "cim" : "none";
  const selectedRows = selectedSource === "powershell-get-printer" ? primaryRows : fallbackRows;
  const primaryCommandDiagnostics = buildCommandDiagnostics("powershell-get-printer", primaryOutput, primaryParseError);
  const fallbackCommandDiagnostics = buildCommandDiagnostics("cim", fallbackOutput, fallbackParseError);
  const portCommandDiagnostics = buildCommandDiagnostics("printer-ports", portsOutput, portsParseError);
  const portDiscoveryFailed = Boolean(commandErrorMessage(portCommandDiagnostics));

  const printers = (
    await Promise.all(
      selectedRows.map(async (row) => {
        const connection = inferWindowsConnection(row.portName);
        let online = row.online;
        let queueHasErrors = row.queueHasErrors;
        let queueStatus = row.queueStatus;
        let portReachable: boolean | null = null;

        if (connection === "network") {
          if (row.portHost && row.portNumber) {
            portReachable = await portProbe(row.portHost, row.portNumber);
            if (!portReachable) {
              online = false;
              queueHasErrors = true;
              queueStatus = uniqueStrings([queueStatus, "TCP port unreachable"], 4).join("; ") || "TCP port unreachable";
            }
          } else if (String(row.portName || "").includes("9100") ||
              portDiscoveryFailed) {
            online = false;
            queueHasErrors = true;
            queueStatus = uniqueStrings([queueStatus, "TCP port unverified"], 4).join("; ") || "TCP port unverified";
          }
        }

        return {
          printerId: row.name,
          printerName: row.name,
          model: row.driverName,
          connection,
          online,
          isDefault: row.isDefault,
          protocols: inferWindowsProtocols(row.portName),
          languages: row.languages,
          mediaSizes: [],
          dpi: row.dpi,
          deviceUri: null,
          portName: row.portName,
          windowsPortName: row.portName,
          windowsPortHost: row.portHost,
          windowsPortNumber: row.portNumber,
          windowsPortReachable: portReachable,
          queueStatus,
          queueHasErrors,
          stuckJobCount: row.stuckJobCount,
          retainedJobCount: row.retainedJobCount,
          usbAvailable: connection === "usb" && online,
          discoverySource: row.discoverySource || selectedSource,
        };
      })
    )
  ).sort((left, right) => {
    const rankDelta = getPrinterSelectionRank(right) - getPrinterSelectionRank(left);
    if (rankDelta !== 0) return rankDelta;
    if (left.isDefault && !right.isDefault) return -1;
    if (!left.isDefault && right.isDefault) return 1;
    return left.printerName.localeCompare(right.printerName);
  });

  const diagnostics: LocalAgentPrinterDiscoveryDiagnostics = {
    platform: "win32",
    primaryEnumerationCount: primaryRows.length,
    fallbackEnumerationCount: fallbackRows.length,
    selectedSource,
    primaryError: commandErrorMessage(primaryCommandDiagnostics),
    fallbackError: commandErrorMessage(fallbackCommandDiagnostics),
    commands: {
      primary: primaryCommandDiagnostics,
      fallback: fallbackCommandDiagnostics,
      ports: portCommandDiagnostics,
    },
    printers: selectedRows.map((printer) => ({
      name: printer.name,
      portName: printer.portName,
      source: printer.discoverySource || selectedSource,
    })),
  };

  console.error("windows printer discovery", {
    primaryEnumerationCount: diagnostics.primaryEnumerationCount,
    fallbackEnumerationCount: diagnostics.fallbackEnumerationCount,
    selectedSource: diagnostics.selectedSource,
    commandDiagnostics: diagnostics.commands,
    printers: printers.map((printer) => ({
      name: printer.printerName,
      portName: printer.windowsPortName || printer.portName || null,
      online: printer.online,
      source: printer.discoverySource || null,
    })),
  });

  const observedAt = new Date().toISOString();
  if (printers.length > 0) return { printers, error: null, diagnostics, discoveryState: "AVAILABLE", observedAt };
  if ([primaryOutput, fallbackOutput].every(output => output.exitCode === 0 && !output.timedOut)
      && !primaryParseError && !fallbackParseError) {
    return { printers, error: null, diagnostics, discoveryState: "EMPTY", observedAt };
  }

  return {
    printers: [],
    observedAt,
    discoveryState: primaryOutput.timedOut || fallbackOutput.timedOut ? "TIMED_OUT" : "FAILED",
    error:
      diagnostics.primaryError ||
      diagnostics.fallbackError ||
      commandErrorMessage(portCommandDiagnostics) ||
      "No printers detected by the Windows print spooler.",
    diagnostics,
  };
};

export const createWindowsPrinterDiscovery = (dependencies?: WindowsPrinterDiscoveryDependencies) => {
  let inFlight: ReturnType<typeof listWindowsLocalPrinters> | undefined;
  return () => inFlight ??= listWindowsLocalPrinters(dependencies).finally(() => { inFlight = undefined; });
};

const discoverWindowsPrinters = createWindowsPrinterDiscovery();

export const listLocalPrinters = async (): Promise<{
  printers: LocalAgentPrinter[];
  error: string | null;
  diagnostics?: LocalAgentPrinterDiscoveryDiagnostics;
  discoveryState?: PrinterDiscoveryState;
  observedAt?: string;
}> => {
  if (process.platform === "win32") {
    return discoverWindowsPrinters();
  }

  const [lpstatPrintersRes, lpstatUrisRes, profilerRes] = await Promise.all([
    maybeExecFile("/usr/bin/lpstat", ["-p", "-d"]),
    maybeExecFile("/usr/bin/lpstat", ["-v"]),
    process.platform === "darwin"
      ? maybeExecFile("/usr/sbin/system_profiler", ["SPPrintersDataType", "-json"])
      : Promise.resolve({ stdout: "", stderr: "" }),
  ]);

  const basePrinters = parseLpstatPrinters(lpstatPrintersRes.stdout);
  const defaultPrinterId = parseDefaultPrinter(lpstatPrintersRes.stdout);
  const uriById = parseLpstatUris(lpstatUrisRes.stdout);

  let profilerRows: ParsedSystemProfilerPrinter[] = [];
  try {
    profilerRows = profilerRes.stdout ? parseSystemProfilerPrinters(profilerRes.stdout) : [];
  } catch {
    profilerRows = [];
  }

  const profilerById = new Map<string, ParsedSystemProfilerPrinter>();
  for (const row of profilerRows) {
    const key = normalizePrinterKey(row.name);
    if (key) profilerById.set(key, row);
  }

  const printers = await Promise.all(
    basePrinters.map(async (basePrinter) => {
      const optionsRes = await maybeExecFile("/usr/bin/lpoptions", ["-p", basePrinter.printerId, "-l"]);
      const parsedOptions = parseLpoptionsDetails(optionsRes.stdout);
      const profiler =
        profilerById.get(normalizePrinterKey(basePrinter.printerId)) ||
        profilerById.get(normalizePrinterKey(basePrinter.printerId.replace(/_/g, " "))) ||
        null;
      const uri = profiler?.uri || uriById.get(basePrinter.printerId) || null;
      const protocols = inferProtocols(uri);
      const model = profiler?.model || null;
      const online = profiler?.status ? profiler.status.toLowerCase() !== "offline" : basePrinter.online;
      return {
        printerId: basePrinter.printerId,
        printerName: inferFriendlyName(basePrinter.printerId, profiler),
        model,
        connection: inferConnection(uri),
        online,
        isDefault: Boolean(profiler?.isDefault || basePrinter.printerId === defaultPrinterId),
        protocols,
        languages: inferLanguages(profiler),
        mediaSizes: parsedOptions.mediaSizes,
        dpi: parsedOptions.dpiOptions.length > 0 ? parsedOptions.dpiOptions[parsedOptions.dpiOptions.length - 1] : null,
        deviceUri: uri,
        portName: null,
      } satisfies LocalAgentPrinter;
    })
  );

  const sorted = printers.sort((a, b) => {
    if (a.isDefault && !b.isDefault) return -1;
    if (!a.isDefault && b.isDefault) return 1;
    return a.printerName.localeCompare(b.printerName);
  });

  if (sorted.length > 0) {
    return { printers: sorted, error: null };
  }

  const stderr = [lpstatPrintersRes.stderr, lpstatUrisRes.stderr].map((value) => String(value || "").trim()).filter(Boolean).join(" ");
  const fallbackError =
    stderr ||
    (os.platform() === "darwin"
      ? "No printers detected by macOS CUPS."
      : "No printers detected by the local CUPS spooler.");
  return { printers: [], error: fallbackError };
};

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

const normalizeJobRef = (value: string) => String(value || "").trim();

const cupsQueueContainsJob = (stdout: string, jobRef: string) => {
  const normalized = normalizeJobRef(jobRef);
  if (!normalized) return false;
  const tokens = String(stdout || "")
    .split(/\r?\n/)
    .map((line) => line.trim().split(/\s+/)[0] || "")
    .filter(Boolean);
  return tokens.some((token) => token === normalized || token.endsWith(`-${normalized}`) || normalized.endsWith(`-${token}`));
};

const waitForCupsJobCompletion = async (params: { printerId: string; jobRef: string; timeoutMs?: number }) => {
  const deadline = Date.now() + (params.timeoutMs || JOB_WAIT_TIMEOUT_MS);

  while (Date.now() < deadline) {
    const result = await maybeExecFile("/usr/bin/lpstat", ["-W", "not-completed", "-o", params.printerId]);
    const stderr = String(result.stderr || "").trim();
    if (stderr && /unknown destination|not found|no destinations added/i.test(stderr)) {
      throw new Error(stderr);
    }

    if (!cupsQueueContainsJob(result.stdout, params.jobRef)) {
      return {
        confirmed: true as const,
        queue: "cups" as const,
        jobRef: params.jobRef,
      };
    }

    await sleep(JOB_POLL_MS);
  }

  throw new Error(`Timed out waiting for local spool completion of job ${params.jobRef}.`);
};

const WINDOWS_UINT32_MAX = 4_294_967_295;

export const extractWindowsJobId = (jobRef: string) => {
  const normalized = normalizeJobRef(jobRef);
  if (normalized.startsWith("winspool-opaque:")) return null;
  const match = normalized.match(/^(?:winspool-id|winspool):.+:(\d+)$/);
  if (match?.[1]) {
    const parsed = Number(match[1]);
    return Number.isInteger(parsed) && parsed > 0 && parsed <= WINDOWS_UINT32_MAX ? parsed : null;
  }
  const direct = Number(jobRef);
  if (Number.isInteger(direct) && direct > 0 && direct <= WINDOWS_UINT32_MAX) return direct;
  return null;
};

const waitForWindowsJobCompletion = async (params: { printerId: string; jobRef: string; timeoutMs?: number }) => {
  const jobId = extractWindowsJobId(params.jobRef);
  if (!jobId) {
    return {
      confirmed: false as const,
      confirmationUnavailable: true as const,
      outcome: "COMPLETION_UNAVAILABLE" as const,
      queue: "windows" as const,
      jobRef: params.jobRef,
    };
  }

  const deadline = Date.now() + (params.timeoutMs || JOB_WAIT_TIMEOUT_MS);

  while (Date.now() < deadline) {
    const script = [
      "$ErrorActionPreference='Stop'",
      `$job = Get-PrintJob -PrinterName '${String(params.printerId).replace(/'/g, "''")}' -ID ${jobId} -ErrorAction SilentlyContinue`,
      "if ($null -eq $job) { Write-Output 'DONE'; exit 0 }",
      "$job | Select-Object ID,JobStatus,SubmittedTime,DocumentName | ConvertTo-Json -Compress",
    ].join("; ");

    const result = await maybeExecFile("powershell.exe", [
      "-NoProfile",
      "-NonInteractive",
      "-ExecutionPolicy",
      "Bypass",
      "-Command",
      script,
    ]);

    const stdout = String(result.stdout || "").trim();
    if (!stdout || stdout === "DONE") {
      // Queue absence does not prove the device printed the label.
      return {
        confirmed: false as const,
        confirmationUnavailable: true as const,
        outcome: "COMPLETION_UNAVAILABLE" as const,
        queue: "windows" as const,
        jobRef: params.jobRef,
      };
    }

    const jobText = stdout.toLowerCase();
    if (
      jobText.includes("error") ||
      jobText.includes("offline") ||
      jobText.includes("blocked") ||
      jobText.includes("paper")
    ) {
      throw new Error(`Windows spooler reported an error for job ${jobId}: ${stdout}`);
    }

    await sleep(JOB_POLL_MS);
  }

  return {
    confirmed: false as const,
    confirmationUnavailable: true as const,
    outcome: "COMPLETION_UNAVAILABLE" as const,
    queue: "windows" as const,
    jobRef: params.jobRef,
  };
};

export const waitForLocalPrintJobCompletion = async (params: {
  printerId: string;
  jobRef?: string | null;
  timeoutMs?: number;
}) => {
  const jobRef = normalizeJobRef(params.jobRef || "");
  if (!jobRef) {
    return {
      confirmed: false as const,
      confirmationUnavailable: true as const,
      queue: process.platform === "win32" ? ("windows" as const) : ("cups" as const),
      jobRef: null,
    };
  }

  if (process.platform === "win32") {
    return waitForWindowsJobCompletion({
      printerId: params.printerId,
      jobRef,
      timeoutMs: params.timeoutMs,
    });
  }

  return waitForCupsJobCompletion({
    printerId: params.printerId,
    jobRef,
    timeoutMs: params.timeoutMs,
  });
};
