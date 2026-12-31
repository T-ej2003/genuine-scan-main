param(
  [Parameter(Mandatory=$true)][string]$SourceInstaller,
  [Parameter(Mandatory=$true)][string]$TargetInstaller,
  [Parameter(Mandatory=$true)][string]$SourceVersion,
  [Parameter(Mandatory=$true)][string]$TargetVersion,
  [string]$SourceRuntimeSha256,
  [Parameter(Mandatory=$true)][string]$TargetRuntimeSha256,
  [Parameter(Mandatory=$true)][string]$EvidenceDirectory,
  [Parameter(Mandatory=$true)][string]$FixtureId,
  [switch]$CleanupOnly,
  [switch]$UpgradeOnly
)
$ErrorActionPreference='Stop'
# This test changes the disposable runner's installation. Never run it on an operator/customer machine.
if($env:OS -cne 'Windows_NT' -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
  throw 'Native version-pair acceptance requires a disposable GitHub-hosted Windows runner.'
}
$live=Join-Path $env:LOCALAPPDATA 'MSCQR\local-print-agent'
$stateRoot=Join-Path $env:USERPROFILE '.mscqr'
$startup=Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\MSCQR Connector.vbs'
$registry='HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{D9B7502F-CB24-4A65-B84F-A5D9390C0D8A}_is1'
if($FixtureId -cnotmatch '^[a-f0-9]{32}$') {throw 'Invalid disposable fixture identity.'}
$networkFence="mscqr-native-pair-$FixtureId"
$runtimePath=Join-Path $live 'bin\mscqr-local-print-agent.exe'
. "$PSScriptRoot\helpers\windowsConnectorNetworkFence.ps1"
. "$PSScriptRoot\helpers\windowsConnectorQualification.ps1"
function Assert-SignedRuntime($Runtime,$Version,$Digest) {
  if(!(Test-Path -LiteralPath $Runtime)){throw 'RUNTIME_MISSING'}
  $signature=Get-AuthenticodeSignature -LiteralPath $Runtime
  if($signature.Status -cne 'Valid' -or !$signature.TimeStamperCertificate -or
    $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -cne 'L&D Health Ltd' -or
    ($Digest -and (Get-FileHash -LiteralPath $Runtime).Hash.ToLowerInvariant() -cne $Digest)) {throw 'RUNTIME_SIGNATURE_OR_DIGEST_MISMATCH'}
  $process=Start-MscqrQualificationProcess $Runtime @('--version') -Capture
  try {
    $output=$process.StandardOutput.ReadToEndAsync()
    $null=$process.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
    if(!$process.WaitForExit(15000) -or !$output.Wait(2000)){throw 'RUNTIME_VERSION_TIMEOUT'}
    $reported=$output.Result.Trim()
    $versionExit=$process.ExitCode
  } finally {
    if(!$process.HasExited){$process.Kill($true)}
    $process.Dispose()
  }
  if($versionExit -ne 0 -or $reported -cne $Version) {throw 'RUNTIME_VERSION_MISMATCH'}
}
function Stop-DisposableRuntime {
  foreach($process in @(Get-CimInstance Win32_Process | Where-Object Name -eq 'mscqr-local-print-agent.exe')) {
    if([IO.Path]::GetFullPath($process.ExecutablePath) -ine (Join-Path $live 'bin\mscqr-local-print-agent.exe')) {
      throw 'Refusing to stop an unrelated runtime.'
    }
    # Unpaired disposable installation: no backend identity, jobs or physical printer exists.
    Stop-Process -Id $process.ProcessId -Force -ErrorAction Stop
    Wait-Process -Id $process.ProcessId -Timeout 15 -ErrorAction SilentlyContinue
  }
}
function Install-SignedPayload($Installer,$Version,$Digest) {
  $signature=Get-AuthenticodeSignature -LiteralPath $Installer
  if($signature.Status -cne 'Valid' -or !$signature.TimeStamperCertificate -or
    $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -cne 'L&D Health Ltd') {throw 'Invalid signed installer.'}
  $setup=Start-MscqrQualificationProcess $Installer @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART')
  try {
    if(!$setup.WaitForExit(120000) -or $setup.ExitCode -ne 0) {throw 'Disposable signed installation failed.'}
  } finally {if(!$setup.HasExited){$setup.Kill($true)};$setup.Dispose()}
  Assert-SignedRuntime (Join-Path $live 'bin\mscqr-local-print-agent.exe') $Version $Digest
  Stop-DisposableRuntime
}
function Read-NativeTransaction($Path) {
  if(!(Test-Path -LiteralPath $Path)){[Console]::WriteLine('MSCQR DIAG phase MISSING');throw 'TRANSACTION_MISSING'}
  try {$value=Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json}
  catch {[Console]::WriteLine('MSCQR DIAG phase INVALID');throw 'TRANSACTION_INVALID'}
  $phase=if($value.phase -cin @('AUTHORIZED','STAGED','BACKED_UP','ABORTED','STOPPING','STOPPED','ACTIVATED','ROLLBACK','RESTORED','RESTORATION_FAILED','RESTORATION_VERIFIED','VERIFIED','COMMITTED','COMMITTED_FENCED')){$value.phase}else{'UNKNOWN'}
  [Console]::WriteLine("MSCQR DIAG phase $phase")
  return $value
}
function Assert-NativeRetainedFiles($Before,$StateFile,$Environment,$Startup,$Stage) {
  $failure=$null
  foreach($file in $Before.Keys){
    $kind=if($file -eq $StateFile){'identity'}elseif($file -eq $Environment){'configuration'}elseif($file -eq $Startup){'startup'}else{'journal'}
    $result=if(!(Test-Path -LiteralPath $file)){'missing'}elseif((Get-FileHash -LiteralPath $file).Hash -cne $Before[$file]){'changed'}else{'matched'}
    [Console]::WriteLine("MSCQR DIAG retained $kind $result")
    if($result -ne 'matched' -and !$failure){$failure=$Stage+'_'+$kind.ToUpperInvariant()+'_MISMATCH'}
  }
  if($failure){throw $failure}
}
function Test-ActualInstallerPath {
  $stateFile=Join-Path $stateRoot 'local-print-agent-state.json'
  $transaction=Join-Path (Split-Path $live) 'connector-upgrade\transaction.json'
  $environment=Join-Path $live 'agent.env'
  $originalCa=$env:NODE_EXTRA_CA_CERTS
  $server=$null
  try {
    $tls=Initialize-MscqrQualificationTls $EvidenceDirectory $FixtureId
    $pem=$tls.pem
    $env:NODE_EXTRA_CA_CERTS=$pem
    $config,$before,$interrupt=Invoke-MscqrQualificationStep bind-retained-state-and-journal 30 {
      $identity=Get-Content $stateFile -Raw|ConvertFrom-Json
      $identity.backendUrl='https://mscqr.com';$identity.selectedPrinterId='qualification-no-physical-printer'
      [IO.File]::WriteAllText($stateFile,($identity|ConvertTo-Json -Depth 30))
      Add-Content -LiteralPath $environment -Value "`r`nNODE_EXTRA_CA_CERTS=$pem`r`nPRINT_AGENT_BACKEND_URL=https://mscqr.com`r`nPRINT_AGENT_SESSION_MODE=websocket"
      # The signed offline bridge creates its own private maintenance fence.
      $journal=Join-Path $stateRoot 'dispatch-journal'
      New-Item -ItemType Directory -Path $journal -Force | Out-Null
      $reservationKey=& node -e "process.stdout.write(require('./backend/dist/local-print-agent/dispatchJournal').dispatchReservationKey('qualification-job','qualification-item','qualification-attempt'))"
      if($LASTEXITCODE -ne 0 -or $reservationKey -cnotmatch '^[a-f0-9]{64}$'){throw 'Could not prepare a valid synthetic reservation.'}
      $entry=Join-Path $journal ($reservationKey+'.json')
      [IO.File]::WriteAllText($entry,'{"journalVersion":3,"state":"ATTEMPT_RESERVED","printJobId":"qualification-job","printItemId":"qualification-item","attemptId":"qualification-attempt","printerId":"qualification-no-physical-printer","payloadHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}')
      $before=@{};foreach($file in @($stateFile,$environment,$startup,$entry)) {$before[$file]=(Get-FileHash $file).Hash}
      $interrupt=Join-Path $EvidenceDirectory 'interrupt-installer'
      $config=@{stateFile=$stateFile;pfxFile=$tls.pfxFile;pfxPassphrase=$tls.pfxPassphrase;interruptFile=$interrupt;transactionFile=$transaction;
        sourceVersion=$SourceVersion;targetVersion=$TargetVersion;sourceRuntimeSha256=(Get-FileHash "$live\bin\mscqr-local-print-agent.exe").Hash.ToLowerInvariant();
        targetRuntimeSha256=$TargetRuntimeSha256;targetInstallerSha256=(Get-FileHash $TargetInstaller).Hash.ToLowerInvariant()}
      $config, $before, $interrupt
    }
    $server=Invoke-MscqrQualificationStep start-and-verify-loopback-https 30 {
      Start-MscqrQualificationAuthority $EvidenceDirectory $config
    }
    $arguments=@('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART')
    if(!$UpgradeOnly) {
    Invoke-MscqrQualificationStep interrupt-at-activated 330 {
      [IO.File]::WriteAllText($interrupt,'interrupt after real replacement')
      $installer=Start-MscqrQualificationProcess $TargetInstaller $arguments
      try {
        $deadline=[DateTime]::UtcNow.AddMinutes(5)
        while($true) {
          if($installer.HasExited){
            [Console]::WriteLine("MSCQR DIAG installer-exit $($installer.ExitCode)")
            foreach($resultFile in @(
              (Join-Path (Split-Path $live) 'lifecycle\installer-result.json'),
              (Join-Path (Split-Path $live) 'connector-upgrade\lifecycle-result.json')
            )) {
              if(Test-Path -LiteralPath $resultFile){
                $stage=(Get-Content -LiteralPath $resultFile -Raw|ConvertFrom-Json).stage
                if($stage -cin @('signature','classify','repair','recover','prepare','Classify','Acquire','Prepare','Activate','Commit','Recover')){
                  [Console]::WriteLine("MSCQR DIAG installer-stage $stage")
                }
              }
            }
            if(!(Test-Path -LiteralPath $transaction)){
              Invoke-MscqrQualificationStep diagnose-signed-preflight 100 {
                Invoke-MscqrQualificationInstallerDiagnostic $targetPayload $live $TargetInstaller $TargetVersion
              }
            }
            throw 'INTERRUPT_INSTALLER_EXITED'
          }
          if([DateTime]::UtcNow -gt $deadline){throw 'INTERRUPT_CHECKPOINT_TIMEOUT'}
          if((Test-Path $transaction) -and (Get-Content $transaction -Raw|ConvertFrom-Json).phase -eq 'ACTIVATED'){break}
          Start-Sleep -Milliseconds 100
        }
        & {
          . "$targetPayload\connector-upgrade-transaction.ps1"
          $fence=Join-Path $stateRoot 'maintenance-fence.json'
          Assert-MscqrPrivatePath $fence
          if((Read-MscqrJson $fence).state -cne 'FENCED'){throw 'FENCE_MISMATCH'}
        }
        # WaitForExit waits for the root only; verify the owned descendants have also exited.
        $processes=@(Get-CimInstance Win32_Process)
        $owned=@($processes|Where-Object ProcessId -eq $installer.Id)
        if($owned.Count -ne 1){throw 'INTERRUPT_ROOT_NOT_RUNNING'}
        do {
          $children=@($processes|Where-Object {$_.ParentProcessId -in $owned.ProcessId -and $_.ProcessId -notin $owned.ProcessId})
          $owned+=$children
        } while($children.Count)
        $installer.Kill($true)
        if(!$installer.WaitForExit(10000)){throw 'INTERRUPT_ROOT_TERMINATION_FAILED'}
        $stopped=[DateTime]::UtcNow.AddSeconds(10)
        $waited=$false
        do {
          $remaining=@(Get-CimInstance Win32_Process|Where-Object {$current=$_;@($owned|Where-Object {$_.ProcessId -eq $current.ProcessId -and $_.CreationDate -eq $current.CreationDate}).Count})
          if(!$remaining.Count){break}
          $waited=$true
          Start-Sleep -Milliseconds 100
        } while([DateTime]::UtcNow -lt $stopped)
        if($remaining.Count){throw 'INTERRUPT_DESCENDANTS_STILL_RUNNING'}
        [Console]::WriteLine(('MSCQR DIAG descendants '+$(if($waited){'waited'}else{'exited'})))
        $interrupted=Read-NativeTransaction $transaction
        if($interrupted.phase -cne 'ACTIVATED'){throw 'INTERRUPT_PHASE_MISMATCH'}
      } finally {if(!$installer.HasExited){$installer.Kill($true)};$installer.Dispose();Stop-DisposableRuntime}
    }
    Remove-Item -LiteralPath $interrupt
    Invoke-MscqrQualificationStep recover-interrupted-install 150 {
      try {$recovery=Start-MscqrQualificationProcess $TargetInstaller ($arguments+@('/MSCQRRECOVER=1'))}
      catch {throw 'RECOVERY_LAUNCH_FAILED'}
      try {
        if(!$recovery.WaitForExit(120000)){throw 'RECOVERY_TIMEOUT'}
        [Console]::WriteLine("MSCQR DIAG exit recovery $($recovery.ExitCode)")
        $restored=Read-NativeTransaction $transaction
        $runtimeDigest='MISSING'
        if(Test-Path -LiteralPath "$live\bin\mscqr-local-print-agent.exe"){
          try {$runtimeDigest=(Get-FileHash "$live\bin\mscqr-local-print-agent.exe").Hash.ToLowerInvariant()}
          catch {$runtimeDigest='UNREADABLE'}
        }
        [Console]::WriteLine("MSCQR DIAG runtime-sha256 $runtimeDigest")
        if($restored.phase -cne 'RESTORATION_VERIFIED'){
          try {Assert-NativeRetainedFiles $before $stateFile $environment $startup RECOVERY} catch {}
          # The replay can explain a failure but can never turn it into an acceptance pass.
          try {Invoke-MscqrQualificationInstallerDiagnostic $targetPayload $live $TargetInstaller $TargetVersion recover}
          finally {throw 'RECOVERY_PHASE_MISMATCH'}
        }
        if($recovery.ExitCode -ne 7){throw 'RECOVERY_EXIT_STATUS_MISMATCH'}
        Assert-SignedRuntime "$live\bin\mscqr-local-print-agent.exe" $SourceVersion $SourceRuntimeSha256
        Assert-NativeRetainedFiles $before $stateFile $environment $startup RECOVERY
        & {
          . "$targetPayload\connector-upgrade-transaction.ps1"
          try {
            Assert-MscqrPrivatePath (Join-Path $stateRoot 'maintenance-fence.json')
            if((Read-MscqrJson (Join-Path $stateRoot 'maintenance-fence.json')).state -cne 'FENCED'){throw 'Invalid fence'}
          } catch {throw 'RECOVERY_FENCE_MISMATCH'}
          try {Assert-MscqrDispatchJournalLive $restored.dispatchJournal}
          catch {throw 'RECOVERY_JOURNAL_MISMATCH'}
          try {
            $actual=Get-MscqrUninstallSnapshot $live|Sort-Object name|ConvertTo-Json -Depth 20 -Compress
            $expected=$restored.uninstall|Sort-Object name|ConvertTo-Json -Depth 20 -Compress
            if($actual -cne $expected){throw 'Invalid registry'}
          } catch {throw 'RECOVERY_REGISTRY_MISMATCH'}
        }
        $recoveryReceipt=@{phase=$restored.phase;runtimeSha256=$restored.binding.sourceSha256;
          sourceRuntimeSha256=$restored.binding.sourceSha256;targetRuntimeSha256=$restored.binding.targetSha256;
          actualInstaller=$true;processesSimulated=$false;installerExitCode=$recovery.ExitCode;physicalSubmissions=0}
        [IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'recovery.json'),($recoveryReceipt|ConvertTo-Json -Compress))
      } finally {if(!$recovery.HasExited){$recovery.Kill($true)};$recovery.Dispose()}
    }
    }
    Invoke-MscqrQualificationStep upgrade-and-verify-installed-runtime 270 {
      try {$upgrade=Start-MscqrQualificationProcess $TargetInstaller $arguments}
      catch {throw 'UPGRADE_LAUNCH_FAILED'}
      try {
        if(!$upgrade.WaitForExit(240000)){throw 'UPGRADE_TIMEOUT'}
        [Console]::WriteLine("MSCQR DIAG exit upgrade $($upgrade.ExitCode)")
        $completed=Read-NativeTransaction $transaction
        if($upgrade.ExitCode -ne 0){throw 'UPGRADE_EXIT_STATUS_MISMATCH'}
        if($completed.phase -cne 'COMMITTED'){throw 'UPGRADE_COMMIT_PHASE_MISMATCH'}
        Assert-SignedRuntime "$live\bin\mscqr-local-print-agent.exe" $TargetVersion $TargetRuntimeSha256
        Assert-NativeRetainedFiles $before $stateFile $environment $startup UPGRADE
        & {
          . "$targetPayload\connector-upgrade-transaction.ps1"
          try {Assert-MscqrDispatchJournalLive $completed.dispatchJournal}
          catch {throw 'UPGRADE_JOURNAL_MISMATCH'}
        }
        if((Get-ItemProperty $registry).DisplayVersion -cne $TargetVersion){throw 'UPGRADE_REGISTRY_MISMATCH'}
        $upgradeReceipt=@{phase=$completed.phase;runtimeSha256=$completed.binding.targetSha256;
          sourceRuntimeSha256=$completed.binding.sourceSha256;targetRuntimeSha256=$completed.binding.targetSha256;
          actualInstaller=$true;processesSimulated=$false;installerExitCode=0;physicalSubmissions=0}
        [IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'upgrade.json'),($upgradeReceipt|ConvertTo-Json -Compress))
      } finally {if(!$upgrade.HasExited){$upgrade.Kill($true)};$upgrade.Dispose()}
    }
  } finally {
    $env:NODE_EXTRA_CA_CERTS=$originalCa
    Invoke-MscqrQualificationStep stop-loopback-authority 20 {
      if($server){
        try {
          if(!$server.HasExited){$server.Kill($true)}
          if(!$server.WaitForExit(10000)){throw 'Disposable HTTPS authority did not stop.'}
        } finally {$server.Dispose()}
      }
    }
  }
}
if($CleanupOnly) {
  Invoke-MscqrQualificationStep cleanup-native-environment 60 {
    if(!(Test-Path -LiteralPath (Join-Path $EvidenceDirectory 'native-owner'))){return}
    if([IO.File]::ReadAllText((Join-Path $EvidenceDirectory 'native-owner')) -cne $FixtureId){throw 'Disposable cleanup ownership mismatch.'}
    Stop-DisposableRuntime
    try {Clear-MscqrQualificationTls $EvidenceDirectory $FixtureId}
    finally {Remove-MscqrQualificationNetworkFence $networkFence $runtimePath}
  }
  exit 0
}
Invoke-MscqrQualificationStep native-preflight 30 {
  # shortcut: reject these proven-broken bytes until the inputs name a corrected higher signed build.
  if((Get-FileHash -LiteralPath $TargetInstaller).Hash.ToLowerInvariant() -ceq '6c8c50bc66dddf4d311ba751c0a6abc950ff4d7bcc21ab6384b772240abd37b5'){
    throw 'RUNTIME_RECOVERY_DEFECT_REQUIRES_NEW_SIGNED_BUILD'
  }
foreach($existing in @((Split-Path $live),$stateRoot,(Join-Path $env:USERPROFILE '.authenticqr'),$startup,$registry)) {
  if(Test-Path -LiteralPath $existing) {throw 'Native qualification requires an empty disposable installation.'}
}
if(@(Get-CimInstance Win32_Process | Where-Object Name -eq 'mscqr-local-print-agent.exe').Count) {throw 'Existing runtime found.'}
New-Item -ItemType Directory -Path $EvidenceDirectory | Out-Null
[IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'native-owner'),$FixtureId)
}
$previousAgentVersion=$env:PRINT_AGENT_VERSION
$previousBuildVersion=$env:PRINT_AGENT_BUILD_VERSION
try {
  Invoke-MscqrQualificationStep apply-firewall-fence 25 {Add-MscqrQualificationNetworkFence $networkFence $runtimePath}
  $env:PRINT_AGENT_VERSION='';$env:PRINT_AGENT_BUILD_VERSION=''
  # Extract using the real signed installer; retain every generated file as private runner evidence.
  Invoke-MscqrQualificationStep install-signed-target 165 {Install-SignedPayload $TargetInstaller $TargetVersion $TargetRuntimeSha256}
  Invoke-MscqrQualificationStep retain-signed-target-payload 45 {
  $targetPayload=Join-Path $EvidenceDirectory 'target-payload'
  Copy-Item -LiteralPath $live -Destination $targetPayload -Recurse
  Move-Item -LiteralPath (Split-Path $live) -Destination (Join-Path $EvidenceDirectory 'target-installation')
  if(Test-Path -LiteralPath $stateRoot) {Move-Item -LiteralPath $stateRoot -Destination (Join-Path $EvidenceDirectory 'target-identity')}
  if(Test-Path -LiteralPath $startup) {Move-Item -LiteralPath $startup -Destination (Join-Path $EvidenceDirectory 'target-startup.vbs')}
  # Only the registration created above on this initially empty disposable runner.
  if(Test-Path -LiteralPath $registry) {Remove-Item -LiteralPath $registry -Recurse}
  }
  $targetPayload=Join-Path $EvidenceDirectory 'target-payload'
  Invoke-MscqrQualificationStep install-signed-source 165 {Install-SignedPayload $SourceInstaller $SourceVersion $SourceRuntimeSha256}
  $SourceRuntimeSha256=(Get-FileHash "$live\bin\mscqr-local-print-agent.exe").Hash.ToLowerInvariant()
  Invoke-MscqrQualificationStep signed-filesystem-transactions 180 {
  & "$PSScriptRoot\windowsConnectorTransaction.test.ps1" -SourcePayload $live -TargetPayload $targetPayload `
    -TargetInstaller $TargetInstaller -EvidenceDirectory $EvidenceDirectory
  }
  Test-ActualInstallerPath
  Invoke-MscqrQualificationStep verify-native-receipts 15 {
  foreach($name in $(if($UpgradeOnly){@('upgrade')}else{@('upgrade','recovery')})) {
    $file=Join-Path $EvidenceDirectory ($name+'.json')
    if(!(Test-Path -LiteralPath $file)){throw 'RECEIPT_MISSING'}
    try {$receipt=Get-Content -LiteralPath $file -Raw|ConvertFrom-Json}
    catch {throw 'RECEIPT_INVALID'}
    $phase=if($name -eq 'upgrade'){'COMMITTED'}else{'RESTORATION_VERIFIED'}
    $exitCode=if($name -eq 'upgrade'){0}else{7}
    $runtime=if($name -eq 'upgrade'){$TargetRuntimeSha256}else{$SourceRuntimeSha256}
    if($receipt.phase -cne $phase -or $receipt.installerExitCode -ne $exitCode -or $receipt.actualInstaller -ne $true -or
       $receipt.processesSimulated -ne $false -or $receipt.physicalSubmissions -ne 0 -or
       $receipt.runtimeSha256 -cne $runtime -or $receipt.sourceRuntimeSha256 -cne $SourceRuntimeSha256 -or
       $receipt.targetRuntimeSha256 -cne $TargetRuntimeSha256){throw 'RECEIPT_BINDING_MISMATCH'}
  }
  }
} finally {
  $env:PRINT_AGENT_VERSION=$previousAgentVersion
  $env:PRINT_AGENT_BUILD_VERSION=$previousBuildVersion
}
exit 0
