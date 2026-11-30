import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import { z } from "zod";
import { maintenanceHoldPendingPath, maintenanceMarkerPath } from "./maintenanceFence";

const invoke = promisify(execFile);
const quote = (text: string) => `'${text.replace(/'/g, "''")}'`;

export const withWindowsSubmissionMutex = (body: string[], drain = false) => {
  const marker = maintenanceMarkerPath();
  const id = createHash("sha256").update(marker.toLowerCase()).digest("hex");
  return [
    "$ErrorActionPreference = 'Stop'",
    `$mutex = [Threading.Mutex]::new($false, 'Global\\MSCQR-Maintenance-${id}')`,
    "$held = $false",
    "try {",
    `  try { $held = $mutex.WaitOne(${drain ? 0 : 5000}) } catch [Threading.AbandonedMutexException] { $held = $true; throw }`,
    "  if (!$held) { throw 'A Windows submission is still active.' }",
    ...(!drain ? [marker, maintenanceHoldPendingPath()].map(file =>
      `  try { [void][IO.File]::GetAttributes(${quote(file)}); throw 'Connector maintenance prevents Windows submission.' } catch [IO.FileNotFoundException] {} catch [IO.DirectoryNotFoundException] {}`) : []),
    ...body,
    "} finally { if ($held) { $mutex.ReleaseMutex() }; $mutex.Dispose() }",
  ];
};

const configuration = z.object({ queue: z.string().min(1), serial: z.string().regex(/^[A-Z0-9]+$/i),
  firmware: z.string().regex(/^V[0-9.]+Z$/), driverVersion: z.string().regex(/^\d+(\.\d+){3}$/),
  powershell: z.string(), sdkDirectory: z.string(), runtimeDirectory: z.string() }).strict();
const runtimeFiles = ["WinRT.Runtime", "Microsoft.Windows.SDK.NET"];
const sdkFiles = ["SdkApi.Core", "SdkApi.Desktop.Usb", "SdkApi.Desktop", "ZebraPrinterSdk"];

export const windowsMaintenanceDrain = (queue: string | null) => {
  if (process.platform !== "win32" || !queue || !process.env.PRINT_AGENT_WINDOWS_MAINTENANCE_DEVICE) return null;
  let device: z.infer<typeof configuration>;
  try { device = configuration.parse(JSON.parse(process.env.PRINT_AGENT_WINDOWS_MAINTENANCE_DEVICE)); }
  catch { return null; }
  const libraries = [...runtimeFiles.map(name => path.join(device.runtimeDirectory, `${name}.dll`)),
    ...sdkFiles.map(name => path.join(device.sdkDirectory, `${name}.dll`))];
  if (device.queue !== queue || ![device.powershell, device.sdkDirectory, device.runtimeDirectory].every(path.isAbsolute) ||
      ![device.powershell, ...libraries].every(file => fs.existsSync(file))) return null;
  return async () => {
    // A paused printer and ordered on-device readback are required. A Winspool
    // queue snapshot on its own does not establish physical execution safety.
    const script = withWindowsSubmissionMutex([
      `$queueName = ${quote(queue)}`,
      "$queue = Get-Printer -Name $queueName -ErrorAction Stop",
      "if ($queue.Name -cne $queueName -or $queue.PortName -cne 'USB001') { throw 'Windows queue identity changed.' }",
      "$driver = [uint64](Get-PrinterDriver -Name $queue.DriverName -ErrorAction Stop).DriverVersion",
      `$version = (48,32,16,0 | ForEach-Object { ($driver -shr $_) -band 65535 }) -join '.'; if ($version -cne ${quote(device.driverVersion)}) { throw 'Zebra driver differs from the maintenance profile.' }`,
      "if (@(Get-Printer | Where-Object PortName -eq 'USB001').Count -ne 1) { throw 'USB001 has competing queues.' }",
      "if (@(Get-PrintJob -PrinterName $queueName -ErrorAction Stop).Count) { throw 'Windows spool work remains.' }",
      ...libraries.map(file => `Add-Type -Path ${quote(file)}`),
      "$printer = [Zebra.Sdk.Comm.DriverPrinterConnection]::new($queueName, 2000, 250)",
      "function Read-Zebra([string]$query) { [Text.Encoding]::ASCII.GetString($printer.SendAndWaitForResponse([Text.Encoding]::ASCII.GetBytes($query), 3000, 250, $null)) }",
      "try {",
      "  $printer.Open()",
      `  if ((Read-Zebra '~HQSN') -cnotmatch ('^\\x02\\s*SERIAL NUMBER\\s+' + [regex]::Escape(${quote(device.serial)}) + '\\s*\\x03\\s*$')) { throw 'Zebra serial could not be verified.' }`,
      `  if ((Read-Zebra '~HI') -cnotmatch ('^\\x02?\\s*ZT410-300dpi,' + [regex]::Escape(${quote(device.firmware)}) + ',')) { throw 'Zebra model or firmware differs from the maintenance profile.' }`,
      "  $first = Read-Zebra '~HS'",
      "  $second = Read-Zebra '~HS'",
      "  foreach ($response in @($first, $second)) {",
      "    $frames = [regex]::Matches($response, '\\x02([^\\x03]*)\\x03\\r\\n')",
      "    if ($frames.Count -ne 3 -or ($frames.Value -join '') -cne $response) { throw 'Zebra status response is incomplete.' }",
      "    $one = $frames[0].Groups[1].Value.Split(','); $two = $frames[1].Groups[1].Value.Split(',')",
      "    if ($one.Count -ne 12 -or $two.Count -ne 11 -or $one[2] -ne '1' -or $one[4] -notmatch '^0+$' -or $one[7] -ne '0' -or $two[8] -notmatch '^0+$') { throw 'Zebra execution safety is unresolved.' }",
      "  }",
      "  if (@(Get-PrintJob -PrinterName $queueName -ErrorAction Stop).Count) { throw 'Windows spool work changed.' }",
      "  [Console]::WriteLine('IDLE')",
      "} finally { $printer.Close() }",
    ], true).join("\r\n");
    const result = await invoke(device.powershell, ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")],
      { windowsHide: true, timeout: 40_000, maxBuffer: 8192 });
    if (result.stdout.trim() !== "IDLE") throw new Error("Windows and Zebra work did not drain.");
  };
};
