param(
  [Parameter(Mandatory)][string]$Installer,
  [Parameter(Mandatory)][string]$SourceSha,
  [Parameter(Mandatory)][string]$ResultsDirectory,
  [Parameter(Mandatory)][switch]$IsolatedHost,
  [switch]$DisconnectedPrinterOnly
)

$ErrorActionPreference='Stop'
if(-not $IsolatedHost) {throw 'Use a disposable Windows host independent of production.'}
$version='2026.12.4.1'
$Installer=(Get-Item -LiteralPath $Installer).FullName
$live=Join-Path $env:LOCALAPPDATA 'MSCQR\local-print-agent'
$runtime=Join-Path $live 'bin\mscqr-local-print-agent.exe'
$uninstall=Join-Path $live 'unins000.exe'
$startup=Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\MSCQR Connector.vbs'
$shortcuts=Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\MSCQR Connector'
$registry='HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{D9B7502F-CB24-4A65-B84F-A5D9390C0D8A}_is1'
$state=Join-Path $env:USERPROFILE '.mscqr\local-print-agent-state.json'
$journal=Join-Path $env:USERPROFILE '.mscqr\dispatch-journal'
$outbox="$journal.completion-receipts-v1"
$lifecycle=Join-Path $env:LOCALAPPDATA 'MSCQR\lifecycle\uninstall-result.json'
$localUri='http://127.0.0.1:17866'
$installerCheck=Get-AuthenticodeSignature -LiteralPath $Installer
$publisher='L&D Health Ltd'
if($installerCheck.Status -ne 'Valid' -or -not $installerCheck.TimeStamperCertificate -or
   $installerCheck.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -cne $publisher) {
  throw 'Candidate installer signature, timestamp, or publisher is invalid.'
}
& gh attestation verify $Installer --repo T-ej2003/genuine-scan-main `
  --signer-workflow T-ej2003/genuine-scan-main/.github/workflows/windows-connector-signed-release.yml `
  --source-digest $SourceSha --deny-self-hosted-runners
if($LASTEXITCODE) {throw 'Candidate provenance verification failed.'}
foreach($path in @($live,$state,$startup,$registry,$journal,$outbox,(Join-Path $env:USERPROFILE '.authenticqr\local-print-agent-state.json'))) {
  if(Test-Path -LiteralPath $path) {throw 'The Windows user is not a clean first-install host.'}
}
if((Get-CimInstance Win32_Process -Filter "Name='mscqr-local-print-agent.exe'") -or
   (Get-NetTCPConnection -LocalPort 17866 -State Listen -ErrorAction SilentlyContinue)) {throw 'A connector or listener already exists on this host.'}
if(Get-ChildItem Env: | Where-Object Name -Match '^PRINT_(AGENT|GATEWAY)_') {throw 'Ambient print configuration is present.'}
[void](New-Item -ItemType Directory -Path $ResultsDirectory -Force)
$ResultsDirectory=(Get-Item -LiteralPath $ResultsDirectory).FullName
$report=[ordered]@{
  sourceSha=$SourceSha; installerSha256=(Get-FileHash -LiteralPath $Installer).Hash.ToLowerInvariant();
  runtimeSha256=''; publisher=$publisher; installerSignerThumbprint=$installerCheck.SignerCertificate.Thumbprint;
  installerTimestampSigner=$installerCheck.TimeStamperCertificate.Subject; version=$version; cycles=@();
  reboot='pending'; predecessorUpgrade='deferred'; manualIntervention='none'
}
function Write-Evidence {
  $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $ResultsDirectory 'qualification.json') -Encoding UTF8
}
function Invoke-Setup([string]$Path,[string]$Label) {
  $log=Join-Path $ResultsDirectory "$Label.log"
  $proc=Start-Process -FilePath $Path -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',('/LOG="'+$log+'"')) -PassThru
  try {
    if(-not $proc.WaitForExit(120000)) {throw "$Label timed out."}
    return $proc.ExitCode
  } finally {$proc.Dispose()}
}
function Get-VerifiedRuntime {
  $processes=@(Get-CimInstance Win32_Process -Filter "Name='mscqr-local-print-agent.exe'")
  $listeners=@(Get-NetTCPConnection -LocalPort 17866 -State Listen -ErrorAction SilentlyContinue)
  if($processes.Count -ne 1 -or $processes[0].ExecutablePath -ine $runtime -or
     $listeners.Count -ne 1 -or $listeners[0].LocalAddress -ne '127.0.0.1' -or $listeners[0].OwningProcess -ne $processes[0].ProcessId) {
    throw 'Runtime process or listener ownership mismatch.'
  }
  return $processes[0]
}
function Confirm-Install([string]$Label) {
  $wrapper=Join-Path $live 'bin\start-local-print-agent.cmd'
  if((Get-ItemPropertyValue -LiteralPath $registry -Name DisplayVersion) -cne $version -or
     (Get-ItemPropertyValue -LiteralPath $registry -Name UninstallString).Trim('"') -ine $uninstall -or
     -not (Test-Path -LiteralPath $startup -PathType Leaf) -or -not (Test-Path -LiteralPath $wrapper -PathType Leaf) -or
     -not (Get-Content -LiteralPath $startup -Raw).Contains($wrapper)) {throw 'Installed version or registration mismatch.'}
  $signature=Get-AuthenticodeSignature -LiteralPath $runtime
  $hash=(Get-FileHash -LiteralPath $runtime).Hash.ToLowerInvariant()
  if($signature.Status -ne 'Valid' -or -not $signature.TimeStamperCertificate -or
     $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -cne $publisher -or
     ($report.runtimeSha256 -and $report.runtimeSha256 -cne $hash)) {throw 'Installed runtime signature or digest mismatch.'}
  $report.runtimeSha256=$hash
  $report.runtimeTimestampSigner=$signature.TimeStamperCertificate.Subject
  Write-Evidence
  $null=Get-VerifiedRuntime
  $status=Invoke-RestMethod "$localUri/status" -TimeoutSec 10
  if($status.buildVersion -cne $version -or $status.protocolVersion -cne 'local-agent-direct-v2' -or
     $status.backendConfigured -ne $false -or -not $status.agentId -or -not $status.deviceFingerprint) {throw 'Unexpected status, identity, or backend configuration.'}
  $identity=(& $runtime --validate-state | Out-String) | ConvertFrom-Json
  if($LASTEXITCODE -or -not $identity.ok -or -not $identity.publicKeySha256) {throw 'Installed runtime did not validate its persisted identity.'}
  if((Get-Acl -LiteralPath $state).GetOwner([Security.Principal.SecurityIdentifier]).Value -ne
      [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) {throw 'Installed identity is not owned by the installation user.'}
  $report.identityOwner='installation user'
  Write-Host "PASS $Label, version $version and exactly one signed process and loopback listener, backend unconfigured."
  return $identity.publicKeySha256
}
function Confirm-Removal {
  $deadline=[Diagnostics.Stopwatch]::StartNew()
  do {
    $processes=@(Get-CimInstance Win32_Process -Filter "Name='mscqr-local-print-agent.exe'").Count
    $listeners=@(Get-NetTCPConnection -State Listen -LocalPort 17866 -ErrorAction SilentlyContinue).Count
    $remaining=@($runtime,$uninstall,$startup,$registry,$shortcuts,(Join-Path $live 'uninstall-support')) | Where-Object {Test-Path -LiteralPath $_}
    $record=$null
    if(Test-Path -LiteralPath $lifecycle -PathType Leaf) {
      try {$record=Get-Content -LiteralPath $lifecycle -Raw | ConvertFrom-Json} catch {}
    }
    if(-not $processes -and -not $listeners -and -not $remaining -and
       $record.outcome -ceq 'success' -and $record.stage -ceq 'complete') {break}
    Start-Sleep -Milliseconds 250
  } while($deadline.Elapsed.TotalSeconds -lt 20)
  if($processes -or $listeners -or $remaining) {throw 'Uninstall left a process, listener, binary, registration, or shortcut.'}
  if($record.outcome -cne 'success' -or $record.stage -cne 'complete') {throw 'Uninstaller did not record verified removal.'}
}
function Save-UninstallFailure([string]$Label) {
  $lifecycleDir=Split-Path $lifecycle
  foreach($name in @('uninstall-result.json','installer-result.json','uninstall.log','installer.log')) {
    $file=Join-Path $lifecycleDir $name
    if(Test-Path -LiteralPath $file -PathType Leaf) {
      Copy-Item -LiteralPath $file -Destination (Join-Path $ResultsDirectory "$Label-$name")
    }
  }
  $source=Join-Path $live 'uninstall-support\uninstall-startup-task.ps1'
  if(-not (Test-Path -LiteralPath $source -PathType Leaf)) {return}
  $depSignatures=Get-ChildItem -LiteralPath (Split-Path $source) -Filter '*.ps1' -File |
    ForEach-Object {Get-AuthenticodeSignature -LiteralPath $_.FullName}
  if(@($depSignatures).Count -ne 5 -or @($depSignatures | Where-Object {
      $_.Status -ne 'Valid' -or -not $_.TimeStamperCertificate -or
        $_.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -cne $publisher
    }).Count) {return}
  # Diagnostic rerun on the failed disposable install only. It is excluded from cycle results.
  $env:MSCQR_DIAGNOSTIC_HELPER=$source
  $log=Join-Path $ResultsDirectory "$Label-helper-diagnostic.log"
  $powershell=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $command='try { . $env:MSCQR_DIAGNOSTIC_HELPER; Invoke-MscqrUninstallPreflight } catch { Write-Output $_.Exception.Message; Write-Output $_.ScriptStackTrace; exit 1 }'
  & $powershell -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -Command $command *> $log
}
function Save-InstallFailure([string]$Label) {
  $folders=@((Split-Path $lifecycle),(Join-Path (Split-Path $live) 'connector-upgrade'),$live)
  foreach($folder in $folders) {
    foreach($name in @('setup.log','install-result.json','installer-result.json','installer.log','lifecycle-result.json','lifecycle.log')) {
      $file=Join-Path $folder $name
      if(Test-Path -LiteralPath $file -PathType Leaf) {
        Copy-Item -LiteralPath $file -Destination (Join-Path $ResultsDirectory "$Label-$(Split-Path $folder -Leaf)-$name")
      }
    }
  }
  if(-not $script:classifierProbe) {return}
  $env:MSCQR_PROBE_ROOT=$script:classifierProbe
  $env:MSCQR_PROBE_LIVE=$live
  $powershell=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $command=@'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$ErrorActionPreference = 'Stop'
$root = $env:MSCQR_PROBE_ROOT
$state = Join-Path $env:USERPROFILE '.mscqr\local-print-agent-state.json'
if (Test-Path -LiteralPath $state -PathType Leaf) {
  $actual = (Get-Acl -LiteralPath $state).GetOwner([Security.Principal.SecurityIdentifier]).Value
  $user = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  Write-Output "Owner is current user: $($actual -eq $user), SYSTEM: $($actual -eq 'S-1-5-18'), built-in Administrators: $($actual -eq 'S-1-5-32-544')."
}
try {
  . (Join-Path $root 'connector-upgrade-transaction.ps1')
  Get-MscqrInstallationClassification $env:USERPROFILE $env:MSCQR_PROBE_LIVE (Join-Path $root 'mscqr-local-print-agent.exe') '2026.12.4.1'
} catch {
  Write-Output $_.Exception.Message
  Write-Output $_.ScriptStackTrace
}
'@
  & $powershell -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -Command $command *> (Join-Path $ResultsDirectory "$Label-classifier-probe.log")
}
function Stop-TestRuntime {
  $found=Get-VerifiedRuntime
  $probe=Get-Process -Id $found.ProcessId -ErrorAction Stop
  try {
    $null=$probe.Handle
    if($probe.Path -ine $runtime) {throw 'Disposable runtime identity changed.'}
    $probe.Kill()
    if(-not $probe.WaitForExit(10000)) {throw 'Disposable test runtime did not stop.'}
  } finally {$probe.Dispose()}
}
function Get-SpoolInventory {
  if((Get-Service -Name Spooler).Status -ne 'Running') {return}
  $queues=Get-Printer -ErrorAction Stop
  foreach($queue in $queues) {
    Get-PrintJob -PrinterName $queue.Name -ErrorAction Stop | ForEach-Object { "$($queue.Name):$($_.Id)" }
  }
}
function Confirm-LocalDeviceProof {
  $env:MSCQR_QUALIFICATION_STATE=$state
  $check=@'
const assert = require('node:assert/strict');
const { randomUUID, randomBytes, verify } = require('node:crypto');
const { readFileSync } = require('node:fs');
const base = 'http://127.0.0.1:17866';
(async () => {
  const status = await (await fetch(`${base}/status`, { signal: AbortSignal.timeout(15000) })).json();
  const { publicKeyPem } = JSON.parse(readFileSync(process.env.MSCQR_QUALIFICATION_STATE, 'utf8').replace(/^\uFEFF/, ''));
  const challenge = {
    purpose: 'mscqr-connector-upgrade-device-proof-v1', attemptId: randomUUID(), challengeId: randomUUID(),
    nonce: randomBytes(32).toString('base64url'), agentId: status.agentId, deviceFingerprint: status.deviceFingerprint,
    manufacturerId: 'local-qualification-only', tenantId: null, printerId: randomUUID(), registrationId: randomUUID(),
    sourceVersion: status.buildVersion, currentVersion: status.buildVersion, targetVersion: status.buildVersion,
    expiresAt: new Date(Date.now() + 60000).toISOString()
  };
  const response = await fetch(`${base}/maintenance/device-proof`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(challenge),
    signal: AbortSignal.timeout(15000)
  });
  assert.equal(response.status, 200);
  const proof = await response.json();
  assert.equal(proof.attemptId, challenge.attemptId);
  assert.equal(verify(null, Buffer.from(JSON.stringify(Object.values(challenge))), publicKeyPem,
    Buffer.from(proof.signature, 'base64url')), true);
})().catch(error => { console.error(error.message); process.exitCode = 1; });
'@
  $file=Join-Path $ResultsDirectory 'local-device-proof.cjs'
  Set-Content -LiteralPath $file -Value $check -Encoding UTF8
  & node $file
  if($LASTEXITCODE) {throw 'Installed connector device-key proof failed.'}
  Remove-Item Env:\MSCQR_QUALIFICATION_STATE
}

if($DisconnectedPrinterOnly) {
  $queue='MSCQR disposable disconnected queue'
  $port='MSCQR disposable loopback port'
  $driver=Get-PrinterDriver | Where-Object Name -Like 'Microsoft Print To PDF*' | Select-Object -First 1
  if(-not $driver) {$driver=Get-PrinterDriver | Select-Object -First 1}
  if(-not $driver) {throw 'No Windows printer driver is available for the disposable queue.'}
  $loopback=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
  $report.disconnectedPrinter=[ordered]@{queue=$queue; physicalPrinter=false; stage='setting_up'}
  Write-Evidence
  try {
    $loopback.Start()
    $portNumber=$loopback.LocalEndpoint.Port
    Add-PrinterPort -Name $port -PrinterHostAddress 127.0.0.1 -PortNumber $portNumber
    Add-Printer -Name $queue -PortName $port -DriverName $driver.Name
    $spoolBefore=@(Get-SpoolInventory | Sort-Object)
    if(@(Get-PrintJob -PrinterName $queue).Count) {throw 'Test queue is not empty.'}
    $entry=$report.disconnectedPrinter
    $entry.installExitCode=Invoke-Setup $Installer 'disconnected-printer-install'
    if($entry.installExitCode -ne 0) {Save-InstallFailure 'disconnected-printer'; throw 'Signed installation failed.'}
    $null=Confirm-Install 'disconnected-printer setup'
    if($report.runtimeSha256 -cne 'f15cedccf458824b048863d75afa1c87d886dd46115d6176d8b45862cac4352f') {throw 'Signed runtime digest changed.'}
    $discovery=Invoke-RestMethod "$localUri/printers" -TimeoutSec 20
    $discovered=@($discovery.printers | Where-Object printerName -CEQ $queue)
    if($discovered.Count -ne 1) {throw 'Signed runtime did not discover the configured disposable Windows queue.'}
    $entry.discovered=true
    $probe=[Net.Sockets.TcpClient]::new()
    try {$probe.Connect('127.0.0.1',$portNumber)} finally {$probe.Dispose()}
    $loopback.Stop()
    if(Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort $portNumber -State Listen -ErrorAction SilentlyContinue) {
      throw 'The isolated printer endpoint is still listening.'
    }
    $beforeRemoval=Get-Printer -Name $queue
    if($beforeRemoval.PortName -cne $port) {throw 'Windows queue port changed before uninstall.'}
    $entry.port=$portNumber
    $entry.queuePresentBeforeRemoval=true
    $entry.endpointListeningAfterDisconnect=false
    $entry.stage='uninstalling'
    Write-Evidence
    $entry.uninstallExitCode=Invoke-Setup $uninstall 'disconnected-printer-uninstall'
    if($entry.uninstallExitCode -ne 0) {Save-UninstallFailure 'disconnected-printer'; throw 'Signed uninstall failed.'}
    Confirm-Removal
    $entry.removal='pass'
    if((Get-Printer -Name $queue).PortName -cne $port -or
       ($spoolBefore -join "`n") -cne (@(Get-SpoolInventory | Sort-Object) -join "`n") -or
       (Get-Service -Name Spooler).Status -ne 'Running') {throw 'The test queue, spooler or spool job inventory changed.'}
    $entry.queuePresentAfterRemoval=true
    $entry.spoolInventory='unchanged'
    $entry.stage='pass'
  } finally {
    $loopback.Stop()
    Write-Evidence
  }
  return
}

Write-Evidence
$spoolBefore=@(Get-SpoolInventory | Sort-Object)
$installExit=Invoke-Setup $Installer 'fresh-install'
if($installExit -ne 0) {Save-InstallFailure 'fresh'; throw "Fresh installation exit $installExit."}
$originalKey=Confirm-Install 'fresh install'
$script:classifierProbe=Join-Path $env:RUNNER_TEMP ('retained-classification-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $script:classifierProbe)
foreach($file in @($runtime)+@('connector-upgrade-transaction.ps1','connector-upgrade-state.ps1','connector-upgrade-backup.ps1','connector-upgrade-staging.ps1' | ForEach-Object {Join-Path $live $_})) {
  $signature=Get-AuthenticodeSignature -LiteralPath $file
  if($signature.Status -ne 'Valid' -or -not $signature.TimeStamperCertificate -or
     $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -cne $publisher) {throw 'Classifier diagnostic package was not trusted.'}
  Copy-Item -LiteralPath $file -Destination $script:classifierProbe
}
$report.freshInstallation='pass'
Write-Evidence
$discovery=Invoke-RestMethod "$localUri/printers" -TimeoutSec 20
if($discovery.success -ne $true -or -not $discovery.PSObject.Properties['printers']) {throw 'Installed connector printer discovery failed.'}
$report.printerDiscovery='pass'
Confirm-LocalDeviceProof
$report.localDeviceProof='pass'
Write-Evidence
foreach($cycle in 1..5) {
  if($cycle -eq 2) {Stop-TestRuntime}
  if($cycle -eq 3) {
    $rule=New-NetFirewallRule -DisplayName 'MSCQR disposable test egress block' -Direction Outbound -Program $runtime -Action Block -Profile Any
    if($rule.Enabled -ne 'True' -or $rule.Action -ne 'Block') {throw 'Could not isolate connector network access.'}
  }
  if($cycle -eq 4) {
    [void](New-Item -ItemType Directory -Path $journal,$outbox -Force)
    $reservation=Join-Path $journal (('a'*64)+'.json')
    $receipt=Join-Path $outbox (('b'*64)+'.receipt')
    [IO.File]::WriteAllText($reservation,'{"journalVersion":3,"state":"ATTEMPT_RESERVED"}')
    [IO.File]::WriteAllText($receipt,'synthetic original receipt with no backend registration')
    $retained=@(Get-FileHash -LiteralPath $reservation,$receipt)
  }
  $entry=[ordered]@{cycle=$cycle;installExitCode=$installExit;uninstallExitCode=$null}
  $report.cycles+=@($entry)
  Write-Evidence
  $entry.uninstallExitCode=Invoke-Setup $uninstall "cycle-$cycle-uninstall"
  Write-Evidence
  if($entry.uninstallExitCode -ne 0) {
    Save-UninstallFailure "cycle-$cycle"
    throw "Cycle $cycle uninstall exit $($entry.uninstallExitCode)."
  }
  Confirm-Removal
  $entry.removal='pass'
  Write-Evidence
  if(Test-Path -LiteralPath $live -PathType Container) {
    Get-ChildItem -LiteralPath $live -Force | Select-Object -ExpandProperty Name |
      Set-Content -LiteralPath (Join-Path $ResultsDirectory "cycle-$cycle-retained-app-entries.txt")
  }
  if($retained) {
    foreach($item in $retained) {if((Get-FileHash -LiteralPath $item.Path).Hash -cne $item.Hash) {throw 'Retained evidence changed.'}}
    $entry.recoveryEvidence='hashes preserved'
  }
  $installExit=Invoke-Setup $Installer "cycle-$cycle-reinstall"
  $entry.reinstallExitCode=$installExit
  Write-Evidence
  if($installExit -ne 0) {Save-InstallFailure "cycle-$cycle-reinstall"; throw "Cycle $cycle reinstall exit $installExit."}
  if((Confirm-Install "cycle $cycle reinstall") -cne $originalKey) {throw 'Reinstallation changed the original device key.'}
  $entry.reinstall='pass'
  if($retained) {
    foreach($item in $retained) {if((Get-FileHash -LiteralPath $item.Path).Hash -cne $item.Hash) {throw 'Reinstall changed retained evidence.'}}
  }
  if(($spoolBefore -join "`n") -cne (@(Get-SpoolInventory | Sort-Object) -join "`n")) {throw 'Windows spool job inventory changed.'}
  $entry.spoolInventory='unchanged'
  Write-Evidence
}

$dependency=Join-Path $live 'uninstall-support\connector-upgrade-backup.ps1'
$held=[IO.File]::Open($dependency,'Open','Read','None')
try {
  $exit=Invoke-Setup $uninstall 'interrupt-before-verified-removal'
  $null=Get-VerifiedRuntime
  if(-not (Test-Path -LiteralPath $startup) -or -not (Test-Path -LiteralPath $registry)) {throw 'Interrupted verification changed installation state.'}
  $report.interruptionExit=$exit
} finally {$held.Dispose()}
if((Invoke-Setup $uninstall 'interrupt-retry') -ne 0) {throw 'Interrupted removal retry failed.'}
Confirm-Removal
if((Invoke-Setup $Installer 'interrupt-reinstall') -ne 0 -or (Confirm-Install 'interrupted removal reinstall') -cne $originalKey) {throw 'Reinstall after interrupted removal failed.'}
$report.interruptedRemovalRetry='pass (interrupted before preflight)'
Write-Evidence

Stop-TestRuntime
Remove-Item -LiteralPath $runtime -Force
if((Invoke-Setup $Installer 'missing-runtime-repair') -ne 0 -or (Confirm-Install 'missing runtime repair') -cne $originalKey) {
  Save-InstallFailure 'missing-runtime-repair'
  throw 'Missing runtime repair failed.'
}
$report.missingRuntimeRepair='pass'
Write-Evidence
