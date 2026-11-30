param([string]$ScriptPath, [string]$FixtureRoot)
$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @'
using System;
public static class MscqrRawPrinter {
    public class DOC_INFO_1 {
        public string pDocName;
        public string pOutputFile;
        public string pDatatype;
    }
    public static int Started, Written, Ended;
    public static bool OpenPrinter(string name, out IntPtr handle, IntPtr defaults) {
        handle = new IntPtr(1); return true;
    }
    public static int StartDocPrinter(IntPtr handle, int level, DOC_INFO_1 doc) {
        Started++; return 42;
    }
    public static bool StartPagePrinter(IntPtr handle) { return true; }
    public static bool WritePrinter(IntPtr handle, byte[] bytes, int length, out int written) {
        Written++; written = length; return true;
    }
    public static bool EndPagePrinter(IntPtr handle) { return true; }
    public static bool EndDocPrinter(IntPtr handle) { Ended++; return true; }
    public static bool ClosePrinter(IntPtr handle) { return true; }
}
'@

function Start-Sleep([int]$Milliseconds) {
    if ($Milliseconds -ne 100) { throw 'Unexpected retry interval' }
}

function Get-PrintJob {
    [CmdletBinding()]
    param([string]$PrinterName, [int]$ID)
    if ($PrinterName -ne 'Fixture Printer' -or $ID -ne 42) {
        $script:wrongReference = $true
        throw 'Metadata lookup did not use the original printer and job ID'
    }
    $script:lookups++
    if ($script:lookups -gt 1 -and [MscqrRawPrinter]::Ended -ne 1) { $script:retriedBeforeEnd = $true }
    switch ($script:scenario) {
        'delayed' { if ($script:lookups -lt 3) { return } }
        'transient' { if ($script:lookups -eq 1) { throw 'Transient PrintManagement failure' } }
        'unavailable' { throw 'PrintManagement unavailable' }
        'disappeared' { return }
        'stop' {
            if ($script:lookups -eq 1) { return }
            Set-Content -LiteralPath $script:fence -Value '{"version":1,"generation":"0"}'
        }
    }
    $observedName = if ($script:scenario -eq 'wrong-name') { 'Different document' } else { 'MSCQR Label' }
    $observedTime = if ($script:scenario -eq 'wrong-time') { $submissionStart.AddMinutes(-1) } else { $submissionStart }
    $observedId = if ($script:scenario -eq 'wrong-id') { 43 } else { 42 }
    [pscustomobject]@{ ID = $observedId; DocumentName = $observedName; SubmittedTime = $observedTime }
}

$script:fence = Join-Path $FixtureRoot 'windows-execution-stop.json'
$payload = Join-Path $FixtureRoot 'payload.zpl'
Set-Content -LiteralPath $payload -Value 'simulated bytes'
$mockedPath = Join-Path $FixtureRoot 'mocked-raw-print.ps1'
$source = [IO.File]::ReadAllText($ScriptPath)
$marker = 'Add-Type -TypeDefinition $source'
if (!$source.Contains($marker)) { throw 'Native API fixture cannot be injected' }
[IO.File]::WriteAllText($mockedPath, $source.Replace($marker, '# Winspool API is supplied by the fixture'))

foreach ($case in @(
    @{ name = 'immediate'; lookups = 1; identified = $true },
    @{ name = 'delayed'; lookups = 3; identified = $true },
    @{ name = 'transient'; lookups = 2; identified = $true },
    @{ name = 'unavailable'; lookups = 4; identified = $false },
    @{ name = 'disappeared'; lookups = 4; identified = $false },
    @{ name = 'wrong-name'; lookups = 4; identified = $false },
    @{ name = 'wrong-time'; lookups = 4; identified = $false },
    @{ name = 'wrong-id'; lookups = 4; identified = $false },
    @{ name = 'stop'; lookups = 2; identified = $true }
)) {
    $script:lookups = 0
    $script:wrongReference = $false
    $script:retriedBeforeEnd = $false
    $script:scenario = $case.name
    [MscqrRawPrinter]::Started = [MscqrRawPrinter]::Written = [MscqrRawPrinter]::Ended = 0
    $output = @(. $mockedPath -PrinterName 'Fixture Printer' -PayloadPath $payload)
    $identity = @($output -match '^SPOOL_IDENTITY=42\|MSCQR Label\|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$')
    if ($script:lookups -ne $case.lookups -or $script:wrongReference -or $script:retriedBeforeEnd -or
        [MscqrRawPrinter]::Started -ne 1 -or [MscqrRawPrinter]::Written -ne 1 -or [MscqrRawPrinter]::Ended -ne 1 -or
        $output -notcontains 'JOB_ID=42' -or $identity.Count -ne [int]$case.identified) {
        throw "Spool identity fixture failed for $($case.name): lookups=$script:lookups wrongRef=$script:wrongReference earlyRetry=$script:retriedBeforeEnd starts=$([MscqrRawPrinter]::Started) writes=$([MscqrRawPrinter]::Written) ends=$([MscqrRawPrinter]::Ended) identity=$($identity.Count) output=$output"
    }
}
try {
    . $mockedPath -PrinterName 'Fixture Printer' -PayloadPath $payload
    throw 'A second submission entered the stopped generation'
} catch {
    if ($_.Exception.Message -ne 'The Windows print execution generation is stopped.') { throw }
}
if ([MscqrRawPrinter]::Started -ne 1 -or [MscqrRawPrinter]::Written -ne 1) { throw 'Stop allowed a second physical submission' }
Write-Output 'Windows RAW spool identity script fixtures passed'
