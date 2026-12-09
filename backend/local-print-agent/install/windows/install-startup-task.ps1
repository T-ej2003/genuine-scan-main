$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.Windows.Forms | Out-Null

$ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$PackageRoot = $ScriptRoot
$AgentHome = Join-Path $env:LOCALAPPDATA "MSCQR\local-print-agent"
$BinDir = Join-Path $AgentHome "bin"
$LogDir = Join-Path $AgentHome "logs"
$LifecycleDir = Join-Path $env:LOCALAPPDATA "MSCQR\lifecycle"
$EnvFile = Join-Path $AgentHome "agent.env"
$Wrapper = Join-Path $BinDir "start-local-print-agent.cmd"
$StartupDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup"
$StartupLauncher = Join-Path $StartupDir "MSCQR Connector.vbs"
$InstallResultPath = Join-Path $AgentHome "install-result.json"
$TaskName = "MSCQR Local Print Agent"
$StatusUrl = "http://127.0.0.1:17866/status"
$DialogTitle = "MSCQR Connector Setup"
$SetupLog = Join-Path $LifecycleDir "setup.log"
$script:InstallStage = 'preflight'
$CanonicalAgentExe = Join-Path $BinDir "mscqr-local-print-agent.exe"
$LegacyTaskNames = @($TaskName, "MSCQR Connector", "MSCQR Print Agent", "MSCQR Local Connector") | Select-Object -Unique
$LegacyServiceNames = @("MSCQRLocalPrintAgent", "MSCQR Connector", "MSCQR Print Agent", "GenuineScan Connector", "Genuine Scan Connector") | Select-Object -Unique
$LegacyRunValueNames = @("MSCQR Connector", "MSCQR Local Print Agent", "MSCQR Print Agent", "GenuineScan Connector", "Genuine Scan Connector") | Select-Object -Unique
$ProcessStopped = $false
$OldStartupEntriesRemoved = 0
$PreviousVersion = $null
$LegacyInstallRoots = @(
  $AgentHome,
  (Join-Path $env:LOCALAPPDATA "MSCQR Connector"),
  (Join-Path $env:LOCALAPPDATA "MSCQR\connector"),
  (Join-Path $env:APPDATA "MSCQR\local-print-agent"),
  (Join-Path $env:APPDATA "MSCQR"),
  (Join-Path $env:LOCALAPPDATA "Programs\MSCQR Connector"),
  (Join-Path $env:LOCALAPPDATA "GenuineScan"),
  (Join-Path $env:LOCALAPPDATA "Genuine Scan"),
  (Join-Path $env:APPDATA "GenuineScan"),
  (Join-Path $env:APPDATA "Genuine Scan"),
  (Join-Path $env:PROGRAMDATA "MSCQR"),
  (Join-Path $env:PROGRAMDATA "GenuineScan"),
  (Join-Path $env:PROGRAMDATA "Genuine Scan")
) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Select-Object -Unique

$PackagedInstall = $false
if ("1", "true", "yes", "on" -contains [string]$env:MSCQR_PACKAGED_INSTALL) {
  $PackagedInstall = $true
}
$RetainedReinstall = $env:MSCQR_RETAINED_REINSTALL -eq '1'

$ResolvedVersion = [string]$env:MSCQR_CONNECTOR_VERSION
if ([string]::IsNullOrWhiteSpace($ResolvedVersion)) {
  $ResolvedVersion = "1.0.0"
}

$WebAppBaseUrl = [string]$env:MSCQR_WEB_APP_BASE_URL
if (-not [string]::IsNullOrWhiteSpace($WebAppBaseUrl)) {
  $WebAppBaseUrl = $WebAppBaseUrl.Trim().TrimEnd("/")
} else {
  $WebAppBaseUrl = $null
}
function Resolve-WebAppOrigin {
  param([string]$BaseUrl)
  if ([string]::IsNullOrWhiteSpace($BaseUrl)) { return $null }
  $parsedWebApp = $null
  if ($BaseUrl -match '[\\\s*%"^&|<>!()]' -or
      -not [Uri]::TryCreate($BaseUrl, [UriKind]::Absolute, [ref]$parsedWebApp) -or
      (($parsedWebApp.Scheme -ne 'https') -and
        -not (($parsedWebApp.Scheme -eq 'http') -and ($parsedWebApp.Host -in @('localhost', '127.0.0.1')))) -or
      $parsedWebApp.UserInfo -or $BaseUrl.Contains('?') -or $BaseUrl.Contains('#')) {
    throw 'MSCQR_WEB_APP_BASE_URL must be a safe HTTPS web-app URL (or loopback HTTP) without credentials, query or fragment.'
  }
  return $parsedWebApp.GetLeftPart([UriPartial]::Authority)
}
$WebAppOrigin = Resolve-WebAppOrigin $WebAppBaseUrl

function Show-SetupDialog {
  param(
    [string]$Message,
    [ValidateSet("Information", "Warning", "Error")]
    [string]$Icon = "Information"
  )

  if ($env:MSCQR_SETUP_SILENT -eq "1") { Write-Host $Message; return }
  $messageBoxIcon = [System.Windows.Forms.MessageBoxIcon]::$Icon
  [System.Windows.Forms.MessageBox]::Show(
    $Message,
    $DialogTitle,
    [System.Windows.Forms.MessageBoxButtons]::OK,
    $messageBoxIcon
  ) | Out-Null
}

function Write-UpgradeLog {
  param(
    [string]$Message
  )

  New-Item -ItemType Directory -Force -Path $LifecycleDir | Out-Null
  $line = "$(Get-Date -Format o) $Message"
  Add-Content -Path $SetupLog -Value $line -Encoding ASCII
  Write-Host $Message
}

function Normalize-PathForCompare {
  param(
    [string]$PathValue
  )

  if ([string]::IsNullOrWhiteSpace($PathValue)) {
    return $null
  }

  try {
    return [System.IO.Path]::GetFullPath($PathValue).TrimEnd(
      [System.IO.Path]::DirectorySeparatorChar,
      [System.IO.Path]::AltDirectorySeparatorChar
    ).ToUpperInvariant()
  } catch {
    return $null
  }
}

function Test-SamePath {
  param(
    [string]$Left,
    [string]$Right
  )

  $leftNormalized = Normalize-PathForCompare -PathValue $Left
  $rightNormalized = Normalize-PathForCompare -PathValue $Right

  return (
    -not [string]::IsNullOrWhiteSpace($leftNormalized) -and
    -not [string]::IsNullOrWhiteSpace($rightNormalized) -and
    $leftNormalized -eq $rightNormalized
  )
}

function Test-IsProtectedInstallerPath {
  param(
    [string]$PathValue
  )

  foreach ($protectedPath in @($ScriptRoot, $PackageRoot)) {
    if (Test-SamePath -Left $PathValue -Right $protectedPath) {
      return $true
    }
  }

  return $false
}

function Write-InstallResult {
  param(
    [string]$Outcome,
    [string]$State,
    [string]$Message,
    [string]$PrinterName,
    [string]$PrinterId,
    [string]$PrinterSetupUrl,
    [string]$LogPath
  )

  New-Item -ItemType Directory -Force -Path $AgentHome | Out-Null

  $payload = [ordered]@{
    operation = $(if ($RetainedReinstall) { 'reinstall' } else { 'install' })
    stage = $script:InstallStage
    errorId = $(if ($Outcome -eq 'failure') { 'CONNECTOR_INSTALL_FAILED' } else { 'NONE' })
    outcome = $Outcome
    state = $State
    message = $Message
    printerName = $PrinterName
    printerId = $PrinterId
    printerSetupUrl = $PrinterSetupUrl
    logPath = $LogPath
    previousInstallationUsable = $false
    manualInterventionRequired = ($Outcome -eq 'failure')
    timestamp = [DateTime]::UtcNow.ToString('o')
    installedVersion = $ResolvedVersion
    previousVersion = $PreviousVersion
    processStopped = $ProcessStopped
    oldStartupEntriesRemoved = $OldStartupEntriesRemoved
    finalProcessStarted = ($Outcome -in @("success", "partial"))
    localhostStatusOk = ($Outcome -in @("success", "partial"))
    websocketCapability = $true
    writtenAt = (Get-Date).ToString("o")
  }

  ($payload | ConvertTo-Json -Depth 4) | Set-Content -Path $InstallResultPath -Encoding ASCII
  New-Item -ItemType Directory -Force -Path $LifecycleDir | Out-Null
  ($payload | ConvertTo-Json -Depth 4) | Set-Content -Path (Join-Path $LifecycleDir 'install-result.json') -Encoding UTF8
}

function Read-PreviousVersion {
  $candidates = @(
    (Join-Path $BinDir "mscqr-local-print-agent.exe"),
    (Join-Path $env:LOCALAPPDATA "Programs\MSCQR Connector\bin\mscqr-local-print-agent.exe"),
    (Join-Path $env:LOCALAPPDATA "MSCQR Connector\bin\mscqr-local-print-agent.exe")
  ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Select-Object -Unique

  foreach ($candidate in $candidates) {
    if (-not (Test-Path $candidate)) {
      continue
    }
    try {
      $output = & $candidate --version 2>$null
      $version = [string]$output
      if (-not [string]::IsNullOrWhiteSpace($version)) {
        return $version.Trim()
      }
    } catch {
    }
  }

  return $null
}

function Get-PrinterSetupUrl {
  if ([string]::IsNullOrWhiteSpace($WebAppBaseUrl)) {
    return $null
  }

  return "$WebAppBaseUrl/printer-setup"
}

function Open-PrinterSetup {
  param(
    [string]$TargetUrl
  )

  if ($env:MSCQR_SETUP_SILENT -eq "1" -or [string]::IsNullOrWhiteSpace($TargetUrl)) {
    return $false
  }

  try {
    Start-Process $TargetUrl | Out-Null
    return $true
  } catch {
    Write-Warning "Could not open Printer Setup automatically. Open this URL manually: $TargetUrl"
    return $false
  }
}

function Build-CompatibilitySetupVerification {
  param(
    $StatusPayload
  )

  $printers = @()
  if ($null -ne $StatusPayload.printers) {
    $printers = @($StatusPayload.printers)
  }

  $selectedPrinterId = $null
  if ($null -ne $StatusPayload.selectedPrinterId) {
    $selectedPrinterId = [string]$StatusPayload.selectedPrinterId
  } elseif ($null -ne $StatusPayload.printerId) {
    $selectedPrinterId = [string]$StatusPayload.printerId
  }

  $selectedPrinterName = $null
  if ($null -ne $StatusPayload.selectedPrinterName) {
    $selectedPrinterName = [string]$StatusPayload.selectedPrinterName
  } elseif ($null -ne $StatusPayload.printerName) {
    $selectedPrinterName = [string]$StatusPayload.printerName
  }

  $onlinePrinterCount = @($printers | Where-Object { $_.online -eq $true }).Count
  $printerCount = $printers.Count
  $state = "PRINTER_UNAVAILABLE"
  $message = [string]$StatusPayload.error
  $selectionSource = "none"

  if ($printerCount -eq 0) {
    $state = "NO_PRINTERS"
    if ([string]::IsNullOrWhiteSpace($message)) {
      $message = "Windows did not report any printers yet."
    }
  } elseif ($StatusPayload.connected -eq $true) {
    $state = "READY"
    $selectionSource = "first_available"
    if ([string]::IsNullOrWhiteSpace($message)) {
      if ([string]::IsNullOrWhiteSpace($selectedPrinterName)) {
        $message = "MSCQR detected a usable online printer."
      } else {
        $message = "$selectedPrinterName is installed, reachable, and ready to print."
      }
    }
  } else {
    $selectionSource = "first_available"
    if ([string]::IsNullOrWhiteSpace($message)) {
      if ([string]::IsNullOrWhiteSpace($selectedPrinterName)) {
        $message = "Printers were detected, but MSCQR could not resolve a usable printer yet."
      } else {
        $message = "$selectedPrinterName is installed, but Windows is not exposing it as an online printer yet."
      }
    }
  }

  return [pscustomobject]@{
    state = $state
    success = ($state -eq "READY")
    message = $message
    printerCount = $printerCount
    onlinePrinterCount = $onlinePrinterCount
    selectedPrinterId = $selectedPrinterId
    selectedPrinterName = $selectedPrinterName
    selectionSource = $selectionSource
  }
}

function Get-SetupVerification {
  param(
    $StatusPayload
  )

  if ($null -ne $StatusPayload.setupVerification -and $null -ne $StatusPayload.setupVerification.state) {
    return $StatusPayload.setupVerification
  }

  return Build-CompatibilitySetupVerification -StatusPayload $StatusPayload
}

function Wait-ForVerifiedStatus {
  param(
    [string]$TargetUrl,
    [string]$ExpectedVersion,
    [int]$MaxAttempts = 24,
    [int]$DelayMs = 500
  )

  $lastPartial = $null
  for ($attempt = 0; $attempt -lt $MaxAttempts; $attempt++) {
    Start-Sleep -Milliseconds $DelayMs
    try {
      $response = Invoke-WebRequest -Uri $TargetUrl -UseBasicParsing -TimeoutSec 2
      if ([string]::IsNullOrWhiteSpace($response.Content)) {
        continue
      }

      $statusPayload = $response.Content | ConvertFrom-Json
      if ($null -eq $statusPayload) {
        continue
      }

      if ([string]$statusPayload.agentVersion -ne $ExpectedVersion -or [string]$statusPayload.buildVersion -ne $ExpectedVersion) {
        Write-UpgradeLog "Status endpoint responded with stale version agent=$($statusPayload.agentVersion) build=$($statusPayload.buildVersion); waiting for $ExpectedVersion."
        continue
      }

      if ([string]$statusPayload.protocolVersion -ne "local-agent-direct-v2") {
        Write-UpgradeLog "Status endpoint protocolVersion=$($statusPayload.protocolVersion); waiting for local-agent-direct-v2."
        continue
      }

      if ($null -eq $statusPayload.capabilities -or $statusPayload.capabilities.supportsPersistentPrintSession -ne $true) {
        Write-UpgradeLog "Status endpoint has not advertised persistent WebSocket capability yet."
        continue
      }

      if ($null -eq $statusPayload.websocket -or $statusPayload.websocket.supported -ne $true) {
        Write-UpgradeLog "Status endpoint has not reported WebSocket runtime support yet."
        continue
      }

      $setupVerification = Get-SetupVerification -StatusPayload $statusPayload
      if ($null -eq $setupVerification -or [string]::IsNullOrWhiteSpace([string]$setupVerification.state)) {
        $setupVerification = [pscustomobject]@{ state = "INVENTORY_PENDING"; message = "The connector is running. Waiting for printer discovery." }
      }

      if ($setupVerification.state -in @("READY", "NO_PRINTERS", "PRINTER_UNAVAILABLE", "ENUMERATION_FAILED", "ENUMERATION_TIMED_OUT", "INVENTORY_PENDING")) {
        $verified = [pscustomobject]@{
          status = $statusPayload
          setupVerification = $setupVerification
        }
        if ($setupVerification.state -eq "READY") { return $verified }
        # The listener can become ready before Windows printer enumeration has
        # settled. Keep using the existing bounded status retry window.
        $lastPartial = $verified
      }
    } catch {
    }
  }

  return $lastPartial
}

function Get-WrapperBody {
  param(
    [string]$ExecutableCommand,
    [string]$WorkingDirectory,
    [string]$AgentVersion,
    [string]$EnvironmentPath = $EnvFile,
    [string]$LauncherPath = $StartupLauncher,
    [string]$AgentLogDirectory = $LogDir,
    [string]$AppOrigin = $WebAppOrigin,
    [switch]$PinVersion
  )

  $versionCommands = if ($PinVersion) {
    "set `"PRINT_AGENT_VERSION=$AgentVersion`"`r`nset `"PRINT_AGENT_BUILD_VERSION=$AgentVersion`""
  } else {
    "if `"%PRINT_AGENT_VERSION%`"==`"`" set PRINT_AGENT_VERSION=$AgentVersion"
  }
  return @"
@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "ENV_FILE=$EnvironmentPath"
if exist "%ENV_FILE%" (
  for /f "usebackq eol=# tokens=1,* delims==" %%A in ("%ENV_FILE%") do (
    if not "%%~A"=="" set "%%~A=%%~B"
  )
)
if "%PRINT_AGENT_HOST%"=="" set PRINT_AGENT_HOST=127.0.0.1
if "%PRINT_AGENT_PORT%"=="" set PRINT_AGENT_PORT=17866
$versionCommands
if "%PRINT_AGENT_SESSION_MODE%"=="" set PRINT_AGENT_SESSION_MODE=websocket
set "PRINT_AGENT_WEB_APP_ORIGIN=$AppOrigin"
cd /d "$WorkingDirectory" || exit /b 1
if "%~1"=="" goto run
if /i "%~1"=="start" goto start
if /i "%~1"=="stop" goto stop
if /i "%~1"=="restart" goto restart
if /i "%~1"=="status" goto status
echo Usage: start-local-print-agent.cmd [start^|stop^|restart^|status] 1>&2
exit /b 2

:run
$ExecutableCommand >> "$AgentLogDirectory\agent.log" 2>&1
exit /b %errorlevel%

:restart
$ExecutableCommand --lifecycle-stop >nul
if errorlevel 1 exit /b %errorlevel%

:start
"%SystemRoot%\System32\wscript.exe" "$LauncherPath"
if errorlevel 1 exit /b %errorlevel%
$ExecutableCommand --lifecycle-wait
exit /b %errorlevel%

:stop
$ExecutableCommand --lifecycle-stop
exit /b %errorlevel%

:status
$ExecutableCommand --lifecycle-status
exit /b %errorlevel%
"@
}

function Install-StandaloneAgentFiles {
  $BackendDir = (Resolve-Path (Join-Path $ScriptRoot "..\..\..")).Path
  $NodeCommand = Get-Command node -ErrorAction SilentlyContinue
  $NpmCommand = Get-Command npm -ErrorAction SilentlyContinue

  if (-not $NodeCommand -or -not $NpmCommand) {
    throw "node and npm must be installed before the MSCQR print agent can be installed."
  }

  Push-Location $BackendDir
  try {
    & $NpmCommand.Source ci
    & $NpmCommand.Source run build
  } finally {
    Pop-Location
  }

  $ExecutableCommand = """$($NodeCommand.Source)"" ""$BackendDir\dist\local-print-agent\index.js"""
  $WrapperBody = Get-WrapperBody -ExecutableCommand $ExecutableCommand -WorkingDirectory $BackendDir -AgentVersion $ResolvedVersion
  Set-Content -Path $Wrapper -Value $WrapperBody -Encoding ASCII
}

function Install-PackagedAgentFiles {
  $SourceExe = Join-Path $PackageRoot "bin\mscqr-local-print-agent.exe"
  if (-not (Test-Path $SourceExe)) {
    Write-UpgradeLog "ERROR packaged connector binary missing. source=$SourceExe destination=$CanonicalAgentExe packageRoot=$PackageRoot"
    throw "Connector package is incomplete. mscqr-local-print-agent.exe was not found at '$SourceExe'."
  }

  $TargetExe = $CanonicalAgentExe
  Write-UpgradeLog "Installing new connector binary to canonical path: $TargetExe"
  if (Test-SamePath -Left $SourceExe -Right $TargetExe) {
    Write-UpgradeLog "Packaged connector binary is already staged at canonical path: $TargetExe"
  } else {
    try {
      Copy-Item -Path $SourceExe -Destination $TargetExe -Force -ErrorAction Stop
    } catch {
      Write-UpgradeLog "ERROR packaged connector binary copy failed. source=$SourceExe destination=$TargetExe error=$($_.Exception.Message)"
      throw "Connector package could not copy mscqr-local-print-agent.exe from '$SourceExe' to '$TargetExe'."
    }
  }

  if (-not (Test-Path $TargetExe)) {
    Write-UpgradeLog "ERROR canonical connector binary missing after install. source=$SourceExe destination=$TargetExe"
    throw "Connector package did not install mscqr-local-print-agent.exe at '$TargetExe'."
  }

  try {
    $versionOutput = & $TargetExe --version 2>&1
    $installedVersion = [string]$versionOutput
    if ($LASTEXITCODE -ne 0 -or $installedVersion.Trim() -ne $ResolvedVersion) {
      Write-UpgradeLog "ERROR canonical connector binary version check failed. expected=$ResolvedVersion actual=$($installedVersion.Trim()) exitCode=$LASTEXITCODE path=$TargetExe"
      throw "Installed connector binary reported version '$($installedVersion.Trim())' instead of '$ResolvedVersion'."
    }
    Write-UpgradeLog "Canonical connector binary version verified: $ResolvedVersion"
  } catch {
    Write-UpgradeLog "ERROR canonical connector binary version check failed. path=$TargetExe error=$($_.Exception.Message)"
    throw
  }

  $ExecutableCommand = """$TargetExe"""
  $WrapperBody = Get-WrapperBody -ExecutableCommand $ExecutableCommand -WorkingDirectory $BinDir -AgentVersion $ResolvedVersion -PinVersion
  Set-Content -Path $Wrapper -Value $WrapperBody -Encoding ASCII
}

function Ensure-AgentEnvFile {
  if (-not (Test-Path $EnvFile)) {
@"
# Optional MSCQR connector overrides.
# Example:
# PRINT_GATEWAY_BACKEND_URL=https://mscqr.example.com/api
# PRINT_GATEWAY_ID=gw_1234567890
# PRINT_GATEWAY_SECRET=replace-with-bootstrap-secret
"@ | Set-Content -Path $EnvFile -Encoding ASCII
  }
}

function Initialize-AgentIdentity {
  $retainedDiscovery = $null
  $previousStateOverride = $env:PRINT_AGENT_STATE_FILE
  if ($RetainedReinstall) {
    $retainedDiscovery = Resolve-MscqrUpgradeState $env:USERPROFILE $AgentHome $CanonicalAgentExe
    Assert-MscqrNoTemporaryMaintenanceHold $retainedDiscovery.selectedPath
    Get-MscqrDispatchJournalFiles (Join-Path $env:USERPROFILE '.mscqr\dispatch-journal') | Out-Null
    $env:PRINT_AGENT_STATE_FILE = $retainedDiscovery.selectedPath
  }
  try {
  if ($PackagedInstall) {
    $output = & $CanonicalAgentExe $(if ($RetainedReinstall) { '--validate-state' } else { '--initialize-state' }) 2>&1
  } else {
    $backendDir = (Resolve-Path (Join-Path $ScriptRoot "..\..\..")).Path
    $nodeCommand = Get-Command node -ErrorAction Stop
    Push-Location $backendDir
    try { $output = & $nodeCommand.Source (Join-Path $backendDir 'dist\local-print-agent\index.js') --initialize-state 2>&1 }
    finally { Pop-Location }
  }
  if ($LASTEXITCODE -ne 0) { throw 'Connector identity validation or initialization failed; preserve the configured state path before retrying.' }
  $evidence = ($output | Out-String) | ConvertFrom-Json -ErrorAction Stop
  $expectedStateFile = if ($RetainedReinstall) { $retainedDiscovery.selectedPath } else { Join-Path $env:USERPROFILE '.mscqr\local-print-agent-state.json' }
  if (-not $evidence.ok -or -not (Test-SamePath -Left ([string]$evidence.statePath) -Right $expectedStateFile) -or
      [string]$evidence.stateSha256 -notmatch '^[a-fA-F0-9]{64}$') {
    throw 'Connector identity evidence does not match the expected state location.'
  }
  if ($RetainedReinstall) {
    $script:RetainedStateFile = $retainedDiscovery.selectedPath
    Write-UpgradeLog 'Retained connector identity validated and reused.'
  }
  else { Write-UpgradeLog 'Connector first-install identity initialized and validated at the canonical state location.' }
  } finally { $env:PRINT_AGENT_STATE_FILE = $previousStateOverride }
}

function Register-StartupLauncher {
  Write-UpgradeLog "Registering startup launcher: $StartupLauncher"
  $LauncherBody = @"
Set WshShell = CreateObject("WScript.Shell")
WshShell.Run chr(34) & "$Wrapper" & chr(34), 0, False
"@
  Set-Content -Path $StartupLauncher -Value $LauncherBody -Encoding ASCII
}

function Cleanup-LegacyTask {
  $tasks = @(Get-ScheduledTask -ErrorAction Stop)
  foreach ($name in $LegacyTaskNames) {
    if (@($tasks | Where-Object { $_.TaskName -eq $name }).Count) {
      throw "Legacy task '$name' requires verified migration; it has been preserved."
    }
  }
}

function Cleanup-LegacyServices {
  $services = @(Get-Service -ErrorAction Stop)
  foreach ($name in $LegacyServiceNames) {
    if (@($services | Where-Object { $_.Name -eq $name -or $_.DisplayName -eq $name }).Count) {
      throw "Legacy service '$name' requires verified migration; it has been preserved."
    }
  }
}

function Remove-LegacyRunRegistryEntries {
  foreach ($key in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')) {
    foreach ($name in $LegacyRunValueNames) {
      if (Get-ItemProperty -LiteralPath $key -Name $name -ErrorAction SilentlyContinue) {
        throw "Legacy startup registration '$name' requires verified migration; it has been preserved."
      }
    }
  }
}
function Get-AgentProcessCandidates {
  $agentProcesses = @()
  try {
    $agentProcesses = Get-CimInstance Win32_Process | Where-Object {
      $name = [string]$_.Name
      $commandLine = [string]$_.CommandLine
      $name -in @("mscqr-local-print-agent.exe", "local-print-agent.exe", "mscqr-print-agent.exe") -or
        ($name -ieq "node.exe" -and $commandLine -match "local-print-agent")
    }
  } catch {
    throw "Cannot prove connector process state: $($_.Exception.Message)"
  }

  return ,@($agentProcesses | Sort-Object ProcessId -Unique)
}

function Stop-RunningAgent {
  $runningAgents = Get-AgentProcessCandidates
  if ($runningAgents.Count -ne 0) {
    throw 'Connector process is present. Maintenance authorization and reconciliation are required; no process was stopped.'
  }
}

function Remove-LegacyStartupEntries {
  if (Test-Path -LiteralPath $StartupLauncher) {
    throw 'Existing connector startup registration has been preserved; verified migration is required.'
  }
}

function Remove-LegacyRuntimeFiles {
  foreach ($root in $LegacyInstallRoots) {
    if (Test-Path -LiteralPath $root) {
      Write-UpgradeLog "Preserving install path and all unknown, pending and recovery data: $root"
    }
  }
}
function Start-AgentProcess {
  Write-UpgradeLog "Starting newly installed connector via wrapper: $Wrapper"
  Start-Process -FilePath "cmd.exe" -ArgumentList "/c", "`"$Wrapper`"" -WindowStyle Hidden
}

function Assert-PostInstallProcessState {
  $activeAgents = @(Get-AgentProcessCandidates)
  if ($activeAgents.Count -ne 1) {
    $summary = ($activeAgents | ForEach-Object { "pid=$($_.ProcessId) path=$($_.ExecutablePath)" }) -join "; "
    throw "Post-install verification expected exactly one MSCQR connector process, found $($activeAgents.Count). $summary"
  }

  $activePath = [string]$activeAgents[0].ExecutablePath
  Write-UpgradeLog "Post-install verification found exactly one MSCQR connector process: pid=$($activeAgents[0].ProcessId) path=$activePath"
  if ([string]::IsNullOrWhiteSpace($activePath) -or -not (Test-SamePath -Left $activePath -Right $CanonicalAgentExe)) {
    throw "Post-install verification found connector running from '$activePath' instead of canonical path '$CanonicalAgentExe'."
  }
}

function Assert-RetainedReinstallFence {
  if (-not $RetainedReinstall) { return }
  $script:RetainedFencePresent = $false
  $script:RetainedFenceCanRelease = $false
  if ([string]::IsNullOrWhiteSpace([string]$script:RetainedStateFile)) { throw 'Retained connector state path was not verified.' }
  $marker = Join-Path ([IO.Path]::GetDirectoryName($script:RetainedStateFile)) 'maintenance-fence.json'
  $pending = "$marker.release-pending"
  $holdPending = "$marker.hold-release-pending"
  Assert-MscqrPlainPath $marker
  Assert-MscqrPlainPath $pending
  Assert-MscqrPlainPath $holdPending
  if (Test-Path -LiteralPath $pending) { throw 'Interrupted maintenance fence release requires reviewed recovery.' }
  $holdReleasePending = Test-Path -LiteralPath $holdPending -PathType Leaf
  if ($holdReleasePending) { $marker = $holdPending }
  if (-not (Test-Path -LiteralPath $marker)) { return }
  $fence = Read-MscqrJson $marker
  if ($fence.version -ne 1 -or $fence.state -cne 'FENCED') { throw 'Retained maintenance fence is invalid.' }

  $snapshotPath = Join-Path $LifecycleDir 'uninstall-preservation.json'
  $resultPath = Join-Path $LifecycleDir 'uninstall-result.json'
  Assert-MscqrPlainPath $snapshotPath
  Assert-MscqrPlainPath $resultPath
  if (-not (Test-Path -LiteralPath $snapshotPath -PathType Leaf) -or
      -not (Test-Path -LiteralPath $resultPath -PathType Leaf)) { throw 'Retained fence lacks a completed local uninstall record.' }
  $snapshot = Read-MscqrJson $snapshotPath
  $uninstall = Read-MscqrJson $resultPath
  if ($uninstall.operation -cne 'uninstall' -or
      -not (Test-SamePath -Left $snapshot.live -Right $AgentHome) -or
      -not (Test-SamePath -Left $snapshot.wrapper -Right $Wrapper) -or
      -not (Test-SamePath -Left $snapshot.startup -Right $StartupLauncher) -or
      [string]$snapshot.fenceSha256 -notmatch '^[a-fA-F0-9]{64}$' -or
      (Get-FileHash -LiteralPath $marker -Algorithm SHA256).Hash -ine $snapshot.fenceSha256) {
    throw 'Retained fence is not bound to this completed uninstall.'
  }
  $stateRecorded = $false
  foreach ($record in @($snapshot.files)) {
    Assert-MscqrPlainPath ([string]$record.path)
    if (Test-SamePath -Left ([string]$record.path) -Right $script:RetainedStateFile) { $stateRecorded = $true }
    if (-not (Test-Path -LiteralPath $record.path -PathType Leaf) -or
        (Get-FileHash -LiteralPath $record.path -Algorithm SHA256).Hash -ine $record.sha256) {
      throw 'Retained identity, configuration or journal changed since uninstall.'
    }
  }
  if (-not $stateRecorded) { throw 'Retained identity is missing from the uninstall preservation record.' }
  $script:RetainedFenceHash = $snapshot.fenceSha256
  $script:RetainedFencePresent = $true
  $script:RetainedFenceCanRelease = $uninstall.stage -ceq 'complete' -and $uninstall.outcome -ceq 'success' -and
    -not $holdReleasePending -and ($snapshot.allowFenceRelease -eq $true -or -not $snapshot.shutdown)
}

function Complete-RetainedReinstallFence {
  param($VerifiedStatus)
  if (-not $RetainedReinstall -or -not $script:RetainedFencePresent) { return $VerifiedStatus }
  if (-not $script:RetainedFenceCanRelease) {
    Write-UpgradeLog 'Connector reinstalled with the local print fence retained after an interrupted or forced shutdown.'
    return $VerifiedStatus
  }
  Assert-MscqrNoTemporaryMaintenanceHold $script:RetainedStateFile
  $marker = Join-Path ([IO.Path]::GetDirectoryName($script:RetainedStateFile)) 'maintenance-fence.json'
  $pending = "$marker.release-pending"
  Assert-MscqrPlainPath $marker
  Assert-MscqrPlainPath $pending
  if (-not (Test-Path -LiteralPath $marker -PathType Leaf) -or (Test-Path -LiteralPath $pending) -or
      (Get-FileHash -LiteralPath $marker -Algorithm SHA256).Hash -ine $script:RetainedFenceHash) {
    throw 'Retained uninstall fence changed before verified release.'
  }
  $runtimeHash = (Get-FileHash -LiteralPath $CanonicalAgentExe -Algorithm SHA256).Hash
  Stop-MscqrVerifiedRuntime $CanonicalAgentExe $runtimeHash
  [IO.File]::Move($marker, $pending)
  try {
    Start-AgentProcess
    $restarted = Wait-ForVerifiedStatus -TargetUrl $StatusUrl -ExpectedVersion $ResolvedVersion
    if ($null -eq $restarted) { throw 'Reinstalled connector did not restart after local fence release.' }
    Assert-PostInstallProcessState
    Remove-Item -LiteralPath $pending -Force -ErrorAction Stop
    if ((Test-Path -LiteralPath $marker) -or (Test-Path -LiteralPath $pending)) {
      throw 'Retained maintenance fence release did not complete.'
    }
    Write-UpgradeLog 'Completed verified local fence release after retained-state reinstall.'
    return $restarted
  } catch {
    $failure = $_
    if (Test-Path -LiteralPath $pending) {
      if (Test-Path -LiteralPath $marker) {
        if ((Read-MscqrJson $marker).state -cne 'FENCED') { throw 'Conflicting reinstall fences require reviewed recovery.' }
        Remove-Item -LiteralPath $pending -Force -ErrorAction Stop
      } else { [IO.File]::Move($pending, $marker) }
    }
    if (-not (Test-Path -LiteralPath $marker -PathType Leaf)) { throw 'Reinstall fence could not be restored safely.' }
    if (@(Get-MscqrRuntimeProcesses).Count) { Stop-MscqrVerifiedRuntime $CanonicalAgentExe $runtimeHash }
    throw $failure
  }
}

function Complete-Install {
  param(
    [int]$ExitCode,
    [string]$State,
    [string]$Message,
    [string]$Icon,
    [string]$PrinterName,
    [string]$PrinterId,
    [string]$PrinterSetupUrl
  )

  Write-InstallResult `
    -Outcome $(if ($ExitCode -eq 0) { "success" } elseif ($ExitCode -in @(10,11)) { "partial" } else { "failure" }) `
    -State $State `
    -Message $Message `
    -PrinterName $PrinterName `
    -PrinterId $PrinterId `
    -PrinterSetupUrl $PrinterSetupUrl `
    -LogPath $SetupLog

  Show-SetupDialog -Message $Message -Icon $Icon
  exit $ExitCode
}

# Refuse an uncoordinated legacy upgrade before writing installation state.
# This is not an idle snapshot or a substitute for a server maintenance fence.
try {
if (-not [string]::IsNullOrWhiteSpace([string]$env:PRINT_AGENT_STATE_FILE)) {
  throw 'An ambient connector state override requires verified persistent startup configuration; fresh initialization is refused.'
}
if (-not $RetainedReinstall -and ((Test-Path -LiteralPath $EnvFile) -or
    (Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.mscqr\local-print-agent-state.json')) -or
    (Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.authenticqr\local-print-agent-state.json')))) {
  throw 'Existing connector identity or configuration requires authenticated maintenance and reconciliation before initialization.'
}
Stop-RunningAgent
Cleanup-LegacyTask
Cleanup-LegacyServices
Remove-LegacyRunRegistryEntries
Remove-LegacyStartupEntries

  $script:InstallStage = 'files'
  New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
  New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
  New-Item -ItemType Directory -Force -Path $StartupDir | Out-Null

  Write-UpgradeLog "Starting MSCQR Connector install/upgrade to version $ResolvedVersion."
  $script:PreviousVersion = Read-PreviousVersion
  if (-not [string]::IsNullOrWhiteSpace($PreviousVersion)) {
    Write-UpgradeLog "Detected existing MSCQR Connector version $PreviousVersion."
  }
  Stop-RunningAgent
  Cleanup-LegacyTask
  Cleanup-LegacyServices
  Remove-LegacyRunRegistryEntries
  Remove-LegacyStartupEntries
  Remove-LegacyRuntimeFiles

  New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
  New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

  Ensure-AgentEnvFile

  if ($PackagedInstall) {
    Install-PackagedAgentFiles
  } else {
    Install-StandaloneAgentFiles
  }

  $script:InstallStage = 'identity'
  if ($RetainedReinstall) {
    if (-not $PackagedInstall) { throw 'Retained-state reinstall requires the signed packaged connector.' }
    $runtimeSignature = Get-AuthenticodeSignature -LiteralPath $CanonicalAgentExe
    foreach ($helper in @('connector-upgrade-transaction.ps1','connector-upgrade-staging.ps1',
        'connector-upgrade-backup.ps1','connector-upgrade-state.ps1')) {
      $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $ScriptRoot $helper)
      if ($signature.Status -ne 'Valid' -or -not $signature.TimeStamperCertificate -or
          $signature.SignerCertificate.Thumbprint -cne $runtimeSignature.SignerCertificate.Thumbprint) {
        throw 'Retained-state connector helper signature verification failed.'
      }
    }
    # Preflight and fence release also use these functions after identity validation returns.
    . (Join-Path $ScriptRoot 'connector-upgrade-transaction.ps1')
  }
  Initialize-AgentIdentity
  if ($RetainedReinstall) {
    $script:InstallStage = 'retained-state-preflight'
    Assert-RetainedReinstallFence
  }
  $script:InstallStage = 'startup'
  Register-StartupLauncher
  Start-AgentProcess

  $script:InstallStage = 'runtime-verification'
  $verificationResult = Wait-ForVerifiedStatus -TargetUrl $StatusUrl -ExpectedVersion $ResolvedVersion
  if ($null -eq $verificationResult) {
    throw "Connector installed, but the local status endpoint did not start at version $ResolvedVersion in time. Check $LogDir\agent.log and $SetupLog."
  }
  Assert-PostInstallProcessState
  if ($RetainedReinstall) {
    $script:InstallStage = 'fence-release'
    $verificationResult = Complete-RetainedReinstallFence -VerifiedStatus $verificationResult
  }
  Write-UpgradeLog "Post-install status verification passed for agentVersion/buildVersion $ResolvedVersion."

  if ($RetainedReinstall -and $script:RetainedFencePresent -and -not $script:RetainedFenceCanRelease) {
    Complete-Install -ExitCode 11 -State 'MAINTENANCE_FENCED' -Icon 'Information' `
      -Message 'MSCQR Connector is installed and running. Printing remains paused while the previous print state is unresolved.'
  }

  $setupVerification = $verificationResult.setupVerification
  $printerName = [string]$setupVerification.selectedPrinterName
  $printerId = [string]$setupVerification.selectedPrinterId
  $printerSetupUrl = Get-PrinterSetupUrl

  if ($setupVerification.state -eq "READY") {
    Write-Host ""
    Write-Host "MSCQR Connector installed and verified successfully."
    if (-not [string]::IsNullOrWhiteSpace($printerName)) {
      Write-Host "Detected printer: $printerName"
    }
    Write-Host "Status endpoint: $StatusUrl"
    Write-Host "Startup launcher: $StartupLauncher"

    $openedPrinterSetup = Open-PrinterSetup -TargetUrl $printerSetupUrl
    $message = "MSCQR Connector was installed successfully."
    if (-not [string]::IsNullOrWhiteSpace($printerName)) {
      $message += "`n`nDetected printer: $printerName"
    }
    $message += "`n`nMSCQR verified that the printer is online and ready."
    if (-not [string]::IsNullOrWhiteSpace($printerSetupUrl)) {
      if ($openedPrinterSetup) {
        $message += "`n`nMSCQR Printer Setup is opening now."
      } else {
        $message += "`n`nOpen Printer Setup manually: $printerSetupUrl"
      }
    }

    Complete-Install -ExitCode 0 -State $setupVerification.state -Message $message -Icon "Information" -PrinterName $printerName -PrinterId $printerId -PrinterSetupUrl $printerSetupUrl
  }

  Write-Host ""
  Write-Warning "MSCQR Connector installed, but printer verification is incomplete."
  if (-not [string]::IsNullOrWhiteSpace([string]$setupVerification.message)) {
    Write-Host $setupVerification.message
  }
  Write-Host "Status endpoint: $StatusUrl"
  Write-Host "Startup launcher: $StartupLauncher"

  $openedPrinterSetup = Open-PrinterSetup -TargetUrl $printerSetupUrl
  $message = "MSCQR Connector was installed and is running."
  if ($setupVerification.state -eq "NO_PRINTERS") {
    $message += "`n`nWindows did not report any printers yet."
  } else {
    if (-not [string]::IsNullOrWhiteSpace($printerName)) {
      $message += "`n`nSelected printer: $printerName"
    }
    $message += "`n`nWindows is not exposing a usable online printer yet."
  }
  if (-not [string]::IsNullOrWhiteSpace([string]$setupVerification.message)) {
    $message += "`n`n$([string]$setupVerification.message)"
  }
  if (-not [string]::IsNullOrWhiteSpace($printerSetupUrl)) {
    if ($openedPrinterSetup) {
      $message += "`n`nMSCQR Printer Setup is opening now so you can finish the printer checks."
    } else {
      $message += "`n`nOpen Printer Setup manually: $printerSetupUrl"
    }
  }

  Complete-Install -ExitCode 10 -State $setupVerification.state -Message $message -Icon "Warning" -PrinterName $printerName -PrinterId $printerId -PrinterSetupUrl $printerSetupUrl
} catch {
  $message = "MSCQR Connector setup did not complete during $script:InstallStage. Preserve local identity and journal evidence.`n`nReview the local log at:`n$SetupLog"
  Write-UpgradeLog "ERROR CONNECTOR_INSTALL_FAILED stage=$script:InstallStage type=$($_.Exception.GetType().Name) line=$($_.InvocationInfo.ScriptLineNumber); setup stopped. Preserve state for review."
  Write-Error "CONNECTOR_INSTALL_FAILED stage=$script:InstallStage. Review $SetupLog"
  Complete-Install -ExitCode 1 -State "FAILED" -Message $message -Icon "Error" -PrinterName $null -PrinterId $null -PrinterSetupUrl (Get-PrinterSetupUrl)
}
