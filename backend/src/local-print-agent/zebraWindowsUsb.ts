import { execFile } from "child_process";
import { promises as fs } from "fs";
import os from "os";
import path from "path";
import { promisify } from "util";
import { guardWindowsSubmissionScript } from "./executionGenerationFence";
import { assertOrdinarySubmissionOpen } from "./maintenanceFence";
import type { ZebraExchange } from "./zebraHostVerification";

export type ZebraUsbRuntime = {
  powershell: string;
  zebraLibraryDirectory: string;
  windowsRuntimeDirectory: string;
  printerId: string;
  portName: string;
  serial: string;
  firmware: string;
  driverVersion: string;
};

export type WindowsWork = { jobRef: string; documentName?: string; submittedAt?: string };
type HostReadback = { paused: number; formats: number; partial: number; remaining: number };

const runWindowsZebraUsb = async (runtime: ZebraUsbRuntime, printerId: string, payload: Buffer,
  stoppedGeneration?: string, submissionGeneration?: string, operatorCleared = false, observeReady = false, bounded = false) => {
  if (process.platform !== "win32" || !printerId || printerId !== runtime.printerId ||
      runtime.portName !== "USB001" || !/^[A-Z0-9]+$/i.test(runtime.serial) || !runtime.firmware || !runtime.driverVersion ||
      ![runtime.powershell, runtime.zebraLibraryDirectory, runtime.windowsRuntimeDirectory].every(value => path.isAbsolute(value))) {
    throw new Error("The qualified Zebra USB runtime is unavailable for this printer.");
  }
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "mscqr-zebra-"));
  const scriptPath = path.join(directory, "submit.ps1");
  const payloadPath = path.join(directory, "label.zpl");
  try {
    await fs.writeFile(payloadPath, payload, { flag: "wx", mode: 0o600 });
    await fs.writeFile(scriptPath, [
      "param([string]$PrinterId, [string]$PortName, [string]$RuntimeDir, [string]$ZebraDir, [string]$Payload, [string]$Serial, [string]$Firmware, [string]$DriverVersion)",
      ...guardWindowsSubmissionScript([
        "$queue = Get-Printer -Name $PrinterId -ErrorAction Stop",
        "if ($queue.Name -cne $PrinterId -or $queue.PortName -cne $PortName) { throw 'Zebra USB queue identity changed.' }",
        ...(bounded ? [
          "$aliases = @(Get-Printer -ErrorAction Stop | Where-Object { ($_.PortName -split ',\\s*') -contains $PortName })",
          "if ($aliases.Count -ne 1 -or $aliases[0].Name -cne $PrinterId) { throw 'Competing Windows queue on the registered USB port.' }",
        ] : []),
        "$version = [uint64](Get-PrinterDriver -Name $queue.DriverName -ErrorAction Stop).DriverVersion",
        "$versionText = (48,32,16,0 | ForEach-Object { ($version -shr $_) -band 65535 }) -join '.'",
        "if ($versionText -cne $DriverVersion) { throw 'The registered Zebra driver version changed.' }",
        "foreach ($lib in 'WinRT.Runtime','Microsoft.Windows.SDK.NET') { Add-Type -Path (Join-Path $RuntimeDir ($lib + '.dll')) }",
        "foreach ($lib in 'SdkApi.Core','SdkApi.Desktop.Usb','SdkApi.Desktop','ZebraPrinterSdk') { Add-Type -Path (Join-Path $ZebraDir ($lib + '.dll')) }",
        "$connection = [Zebra.Sdk.Comm.DriverPrinterConnection]::new($PrinterId, 2500, 300)",
        "try {",
        "  $connection.Open()",
        "  function Read-ZebraQuery([string]$command) {",
        "    return [Text.Encoding]::ASCII.GetString($connection.SendAndWaitForResponse([Text.Encoding]::ASCII.GetBytes($command), 3000, 300, $null))",
        "  }",
        "  $serialReply = Read-ZebraQuery '~HQSN'",
        "  if ($serialReply -cnotmatch ('^\x02\s*SERIAL NUMBER\s+' + [regex]::Escape($Serial) + '\s*\x03\s*$')) { throw 'The registered Zebra serial number changed or could not be verified.' }",
        "  $identification = Read-ZebraQuery '~HI'",
        "  if ($identification -cnotmatch ('^\x02?\s*ZT410-300dpi,' + [regex]::Escape($Firmware) + ',')) { throw 'The registered Zebra firmware changed or could not be verified.' }",
        "  function Read-ZebraHostStatus {",
        "    $status = Read-ZebraQuery '~HS'",
        "    $frames = [regex]::Matches($status, '\x02([^\x03]*)\x03\r\n')",
        "    if ($frames.Count -ne 3 -or ($frames.Value -join '') -cne $status) { throw 'Unrecognized Zebra status response.' }",
        "    $one = $frames[0].Groups[1].Value.Split(',')",
        "    $two = $frames[1].Groups[1].Value.Split(',')",
        "    if ($one.Count -ne 12 -or $two.Count -ne 11) { throw 'Unexpected Zebra status fields.' }",
        "    if ($one[1] -ne '0' -or $two[2] -ne '0' -or $two[3] -ne '0' -or $two[7] -ne '0') { throw 'The Zebra reported a media or hardware condition.' }",
        "    return @{ paused = [int]$one[2]; formats = [int]$one[4]; partial = [int]$one[7]; remaining = [int]$two[8] }",
        "  }",
        "  $before = Read-ZebraHostStatus",
        ...(observeReady ? [
          "  $live = @(Get-PrintJob -PrinterName $PrinterId -ErrorAction Stop).Count",
          "  @{ status = $before; queueWork = $live; observedAt = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ') } | ConvertTo-Json -Depth 3 -Compress",
        ] : stoppedGeneration === undefined ? [
          "  if (@(Get-PrintJob -PrinterName $PrinterId -ErrorAction Stop).Count -ne 0) { throw 'The Zebra Windows queue is not empty.' }",
          "  if ($before.paused -ne 0 -or $before.formats -ne 0 -or $before.partial -ne 0 -or $before.remaining -ne 0) { throw 'The Zebra device is not idle and ready for the qualified path.' }",
          "  $reply = $connection.SendAndWaitForResponse([IO.File]::ReadAllBytes($Payload), 8000, 500, $null)",
          "  [Console]::WriteLine([Convert]::ToBase64String($reply))",
        ] : [
          "  if ($before.paused -ne 1) { throw 'An operator must pause the Zebra before clearing the fenced buffer.' }",
          "  $work = @(Get-Content -LiteralPath $Payload -Raw | ConvertFrom-Json)",
          ...(operatorCleared ? [
            "  if (@(Get-PrintJob -PrinterName $PrinterId -ErrorAction Stop).Count -ne 0) { throw 'The Zebra Windows queue still has work.' }",
            "  if ($before.formats -ne 0 -or $before.partial -ne 0 -or $before.remaining -ne 0) { throw 'The operator-cleared Zebra still has pending formats or labels.' }",
            "  $dispositions = @(foreach ($entry in $work) { ,@($entry.jobRef,'already-terminal') })",
          ] : [
            "  $jobs = @(Get-PrintJob -PrinterName $PrinterId -ErrorAction Stop)",
            "  foreach ($job in $jobs) {",
            "    $ref = 'winspool-id:' + $PrinterId + ':' + $job.ID",
            "    $expected = @($work | Where-Object { $_.jobRef -ceq $ref })",
            "    $submitted = $job.SubmittedTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')",
            "    if ($expected.Count -ne 1 -or $job.DocumentName -cne $expected[0].documentName -or $submitted -cne $expected[0].submittedAt) { throw 'Windows spool work is outside the authenticated reconciliation set.' }",
            "  }",
            "  $dispositions = @(foreach ($entry in $work) {",
            "    $job = @(Get-PrintJob -PrinterName $PrinterId -ErrorAction Stop) | Where-Object { ('winspool-id:' + $PrinterId + ':' + $_.ID) -ceq $entry.jobRef }",
            "    if ($job) {",
            "      if ($job.DocumentName -cne $entry.documentName -or $job.SubmittedTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ') -cne $entry.submittedAt) { throw 'The identity of a Windows spool job changed.' }",
            "      Remove-PrintJob -PrinterName $PrinterId -ID $job.ID -ErrorAction Stop",
            "      ,@($entry.jobRef,'cancelled')",
            "    }",
            "    else { ,@($entry.jobRef,'already-terminal') }",
            "  })",
            "  $deadline = [DateTime]::UtcNow.AddSeconds(8)",
            "  while (@(Get-PrintJob -PrinterName $PrinterId -ErrorAction Stop).Count -ne 0) { if ([DateTime]::UtcNow -ge $deadline) { throw 'Windows spooler work did not drain.' }; Start-Sleep -Milliseconds 150 }",
            "  $before = Read-ZebraHostStatus",
            "  if ($before.paused -ne 1) { throw 'The Zebra is no longer paused.' }",
            "  $connection.Write([Text.Encoding]::ASCII.GetBytes('~JA'))",
          ]),
          "  $after = Read-ZebraHostStatus",
          "  if ($after.paused -ne 1 -or $after.formats -ne 0 -or $after.partial -ne 0 -or $after.remaining -ne 0) { throw 'The stopped Zebra did not demonstrate an empty buffer.' }",
          "  if (@(Get-PrintJob -PrinterName $PrinterId -ErrorAction Stop).Count -ne 0) { throw 'Windows queue changed during device clearance.' }",
          "  $pausedAt = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')",
          "  $connection.Write([Text.Encoding]::ASCII.GetBytes('~PS'))",
          "  $resumed = Read-ZebraHostStatus",
          "  if ($resumed.paused -ne 0 -or $resumed.formats -ne 0 -or $resumed.partial -ne 0 -or $resumed.remaining -ne 0 -or @(Get-PrintJob -PrinterName $PrinterId -ErrorAction Stop).Count -ne 0) { throw 'The resumed Zebra or Windows queue has unresolved work.' }",
          "  @{ before = $before; after = $after; resumed = $resumed; windowsJobs = $dispositions; pausedAt = $pausedAt; readyAt = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ') } | ConvertTo-Json -Depth 5 -Compress",
        ]),
        "} finally { $connection.Close() }",
      ], stoppedGeneration, submissionGeneration),
    ].join(os.EOL), { flag: "wx", mode: 0o600 });
    if (stoppedGeneration === undefined) assertOrdinarySubmissionOpen();
    const { stdout } = await promisify(execFile)(runtime.powershell, ["-NoProfile", "-NonInteractive", "-File", scriptPath,
      printerId, runtime.portName, runtime.windowsRuntimeDirectory, runtime.zebraLibraryDirectory, payloadPath,
      runtime.serial, runtime.firmware, runtime.driverVersion],
    { timeout: 60_000, maxBuffer: 64 * 1024, windowsHide: true });
    return stdout.trim();
  } finally {
    await fs.unlink(payloadPath).catch(() => undefined);
    await fs.unlink(scriptPath).catch(() => undefined);
    await fs.rmdir(directory).catch(() => undefined);
  }
};

// Opt-in through a trusted local configuration. Never select another printer
// or fall back to Winspool if the bidirectional exchange has begun.
export const createWindowsZebraUsbExchange = (runtime: ZebraUsbRuntime, generation?: string): ZebraExchange => async (printerId, payload) => {
  const encoded = await runWindowsZebraUsb(runtime, printerId, payload, undefined, generation);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) throw new Error("The Zebra runtime returned no exact reply.");
  return Buffer.from(encoded, "base64");
};

export const clearStoppedWindowsZebraBuffer = async (runtime: ZebraUsbRuntime, stoppedGeneration: string,
  work: readonly WindowsWork[], mode: "operator-cleared" | "bounded-operator-cleared" | "automatic" = "automatic") => {
  const prefix = `winspool-id:${runtime.printerId}:`;
  if (!stoppedGeneration || work.length > 128 || new Set(work.map(item => item.jobRef)).size !== work.length ||
      work.some(item => !item.jobRef.startsWith(prefix) || !/^[1-9][0-9]{0,9}$/.test(item.jobRef.slice(prefix.length)) ||
        ((item.documentName !== undefined || item.submittedAt !== undefined) &&
          (!item.documentName || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(item.submittedAt ?? ""))))) {
    throw new Error("The exact stopped generation and Windows work set are required.");
  }
  const reply: { before: HostReadback; after: HostReadback; resumed: HostReadback; pausedAt: string; readyAt: string;
    windowsJobs: [string, "cancelled" | "already-terminal"][] } =
    JSON.parse(await runWindowsZebraUsb(runtime, runtime.printerId, Buffer.from(JSON.stringify(work)),
      stoppedGeneration, undefined, mode !== "automatic", false, mode === "bounded-operator-cleared"));
  const tuple = (value: HostReadback) => {
    if (![0, 1].includes(value.paused) || ![value.formats, value.partial, value.remaining].every(n => Number.isSafeInteger(n) && n >= 0)) {
      throw new Error("Invalid Windows Zebra readback.");
    }
    return [value.paused === 1, value.formats, value.partial, value.remaining] as const;
  };
  if (reply.windowsJobs.length !== work.length || !work.every(item => reply.windowsJobs.some(([ref]) => ref === item.jobRef))) {
    throw new Error("The Windows spool reconciliation did not cover the work set.");
  }
  return { windowsJobs: reply.windowsJobs, pausedAt: reply.pausedAt, readyAt: reply.readyAt, beforeClear: tuple(reply.before), pausedAfterClear: tuple(reply.after), afterResume: tuple(reply.resumed) };
};

export const observeReadyStoppedWindowsZebra = async (runtime: ZebraUsbRuntime, stoppedGeneration: string) => {
  const result: { status: HostReadback; queueWork: number; observedAt: string } = JSON.parse(await runWindowsZebraUsb(runtime, runtime.printerId,
    Buffer.alloc(0), stoppedGeneration, undefined, false, true, true));
  const { status } = result;
  if (result.queueWork !== 0 || status.paused !== 0 || status.formats !== 0 || status.partial !== 0 || status.remaining !== 0) {
    throw new Error("BOUNDED_ZEBRA_NOT_READY");
  }
  return result.observedAt;
};
