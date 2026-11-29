import { execFile } from "child_process";
import { promises as fs } from "fs";
import os from "os";
import path from "path";
import { promisify } from "util";
import { guardWindowsSubmissionScript } from "./executionGenerationFence";
import type { ZebraExchange } from "./zebraHostVerification";

type ZebraUsbRuntime = {
  powershell: string;
  zebraLibraryDirectory: string;
  windowsRuntimeDirectory: string;
  printerId: string;
  portName: string;
};

const runWindowsZebraUsb = async (runtime: ZebraUsbRuntime, printerId: string, payload: Buffer,
  stoppedGeneration?: string) => {
  if (process.platform !== "win32" || !printerId || printerId !== runtime.printerId ||
      !/^USB\d+$/i.test(runtime.portName) ||
      ![runtime.powershell, runtime.zebraLibraryDirectory, runtime.windowsRuntimeDirectory].every(value => path.isAbsolute(value))) {
    throw new Error("The qualified Zebra USB runtime is unavailable for this printer.");
  }
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "mscqr-zebra-"));
  const scriptPath = path.join(directory, "submit.ps1");
  const payloadPath = path.join(directory, "label.zpl");
  try {
    await fs.writeFile(payloadPath, payload, { flag: "wx", mode: 0o600 });
    await fs.writeFile(scriptPath, [
      "param([string]$PrinterId, [string]$PortName, [string]$RuntimeDir, [string]$ZebraDir, [string]$Payload)",
      ...guardWindowsSubmissionScript([
        "$queue = Get-Printer -Name $PrinterId -ErrorAction Stop",
        "if ($queue.Name -cne $PrinterId -or $queue.PortName -cne $PortName) { throw 'Zebra USB queue identity changed.' }",
        "if (@(Get-PrintJob -PrinterName $PrinterId -ErrorAction Stop).Count -ne 0) { throw 'The Zebra Windows queue is not empty.' }",
        "foreach ($lib in 'WinRT.Runtime','Microsoft.Windows.SDK.NET') { Add-Type -Path (Join-Path $RuntimeDir ($lib + '.dll')) }",
        "foreach ($lib in 'SdkApi.Core','SdkApi.Desktop.Usb','SdkApi.Desktop','ZebraPrinterSdk') { Add-Type -Path (Join-Path $ZebraDir ($lib + '.dll')) }",
        "$connection = [Zebra.Sdk.Comm.DriverPrinterConnection]::new($PrinterId, 2500, 300)",
        "try {",
        "  $connection.Open()",
        "  function Read-ZebraHostStatus {",
        "    $request = [Text.Encoding]::ASCII.GetBytes('~HS')",
        "    $status = [Text.Encoding]::ASCII.GetString($connection.SendAndWaitForResponse($request, 3000, 300, $null))",
        "    $frames = [regex]::Matches($status, '\x02([^\x03]*)\x03\r\n')",
        "    if ($frames.Count -ne 3 -or ($frames.Value -join '') -cne $status) { throw 'Unrecognized Zebra status response.' }",
        "    $one = $frames[0].Groups[1].Value.Split(',')",
        "    $two = $frames[1].Groups[1].Value.Split(',')",
        "    if ($one.Count -ne 12 -or $two.Count -ne 11) { throw 'Unexpected Zebra status fields.' }",
        "    if ($one[1] -ne '0' -or $two[2] -ne '0' -or $two[3] -ne '0' -or $two[7] -ne '0') { throw 'The Zebra reported a media or hardware condition.' }",
        "    return @{ paused = [int]$one[2]; formats = [int]$one[4]; partial = [int]$one[7]; remaining = [int]$two[8] }",
        "  }",
        "  $before = Read-ZebraHostStatus",
        ...(stoppedGeneration === undefined ? [
          "  if ($before.paused -ne 0 -or $before.formats -ne 0 -or $before.partial -ne 0 -or $before.remaining -ne 0) { throw 'The Zebra device is not idle and ready for the qualified path.' }",
          "  $reply = $connection.SendAndWaitForResponse([IO.File]::ReadAllBytes($Payload), 8000, 500, $null)",
          "  [Console]::WriteLine([Convert]::ToBase64String($reply))",
        ] : [
          "  if ($before.paused -ne 1) { throw 'An operator must pause the Zebra before clearing the fenced buffer.' }",
          "  $connection.Write([Text.Encoding]::ASCII.GetBytes('~JA'))",
          "  $after = Read-ZebraHostStatus",
          "  if ($after.paused -ne 1 -or $after.formats -ne 0 -or $after.partial -ne 0 -or $after.remaining -ne 0) { throw 'The stopped Zebra did not demonstrate an empty buffer.' }",
          "  if (@(Get-PrintJob -PrinterName $PrinterId -ErrorAction Stop).Count -ne 0) { throw 'Windows queue changed during device clearance.' }",
          "  @{ before = $before; after = $after } | ConvertTo-Json -Compress",
        ]),
        "} finally { $connection.Close() }",
      ], stoppedGeneration),
    ].join(os.EOL), { flag: "wx", mode: 0o600 });
    const { stdout } = await promisify(execFile)(runtime.powershell, ["-NoProfile", "-NonInteractive", "-File", scriptPath,
      printerId, runtime.portName, runtime.windowsRuntimeDirectory, runtime.zebraLibraryDirectory, payloadPath],
    { timeout: 35_000, maxBuffer: 64 * 1024, windowsHide: true });
    return stdout.trim();
  } finally {
    await fs.unlink(payloadPath).catch(() => undefined);
    await fs.unlink(scriptPath).catch(() => undefined);
    await fs.rmdir(directory).catch(() => undefined);
  }
};

// Opt-in through a trusted local configuration. Never select another printer
// or fall back to Winspool if the bidirectional exchange has begun.
export const createWindowsZebraUsbExchange = (runtime: ZebraUsbRuntime): ZebraExchange => async (printerId, payload) => {
  const encoded = await runWindowsZebraUsb(runtime, printerId, payload);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) throw new Error("The Zebra runtime returned no exact reply.");
  return Buffer.from(encoded, "base64");
};

// An occupied Windows queue requires a separately governed resolution of its
// relevant jobs. Clearance never guesses which jobs to cancel and leaves the
// printer paused while the submission fence awaits an authenticated release.
export const clearStoppedWindowsZebraBuffer = async (runtime: ZebraUsbRuntime, stoppedGeneration: string) => {
  if (!stoppedGeneration) throw new Error("A stopped execution generation is required.");
  return JSON.parse(await runWindowsZebraUsb(runtime, runtime.printerId, Buffer.alloc(0), stoppedGeneration));
};
