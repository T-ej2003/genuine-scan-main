param(
  [Parameter(Mandatory=$true)][string]$SourceInstaller,
  [Parameter(Mandatory=$true)][string]$TargetInstaller,
  [Parameter(Mandatory=$true)][string]$SourceVersion,
  [Parameter(Mandatory=$true)][string]$TargetVersion,
  [string]$SourceRuntimeSha256,
  [Parameter(Mandatory=$true)][string]$TargetRuntimeSha256,
  [Parameter(Mandatory=$true)][string]$EvidenceDirectory,
  [Parameter(Mandatory=$true)][string]$FixtureId,
  [switch]$CleanupOnly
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
  $signature=Get-AuthenticodeSignature -LiteralPath $Runtime
  if($signature.Status -cne 'Valid' -or !$signature.TimeStamperCertificate -or
    $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -cne 'L&D Health Ltd' -or
    ($Digest -and (Get-FileHash -LiteralPath $Runtime).Hash.ToLowerInvariant() -cne $Digest)) {throw 'Native signed runtime mismatch.'}
  $process=Start-MscqrQualificationProcess $Runtime @('--version') -Capture
  try {
    $output=$process.StandardOutput.ReadToEndAsync()
    $null=$process.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
    if(!$process.WaitForExit(15000) -or !$output.Wait(2000)){throw 'Signed runtime version timed out.'}
    $reported=$output.Result.Trim()
    $versionExit=$process.ExitCode
  } finally {
    if(!$process.HasExited){$process.Kill($true)}
    $process.Dispose()
  }
  if($versionExit -ne 0 -or $reported -cne $Version) {throw 'Native runtime version mismatch.'}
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
            throw 'Actual installer exited before the interruptible replacement checkpoint.'
          }
          if([DateTime]::UtcNow -gt $deadline){throw 'Actual installer did not reach the interruptible replacement checkpoint.'}
          if((Test-Path $transaction) -and (Get-Content $transaction -Raw|ConvertFrom-Json).phase -eq 'ACTIVATED'){break}
          Start-Sleep -Milliseconds 100
        }
        & {
          . "$targetPayload\connector-upgrade-transaction.ps1"
          $fence=Join-Path $stateRoot 'maintenance-fence.json'
          Assert-MscqrPrivatePath $fence
          if((Read-MscqrJson $fence).state -cne 'FENCED'){throw 'Actual installer did not retain the maintenance fence.'}
        }
        # Only the signed installer launched above and its descendants on this disposable runner.
        $installer.Kill($true)
        if(!$installer.WaitForExit(10000)){throw 'Owned installer did not terminate.'}
      } finally {if(!$installer.HasExited){$installer.Kill($true)};$installer.Dispose();Stop-DisposableRuntime}
    }
    Remove-Item -LiteralPath $interrupt
    Invoke-MscqrQualificationStep recover-interrupted-install 150 {
      $recovery=Start-MscqrQualificationProcess $TargetInstaller ($arguments+@('/MSCQRRECOVER=1'))
      try {
        if(!$recovery.WaitForExit(120000)){throw 'Actual installer recovery timed out.'}
        $restored=Get-Content $transaction -Raw|ConvertFrom-Json
        if($restored.phase -cne 'RESTORATION_VERIFIED' -or $recovery.ExitCode -eq 0){throw 'Recovery must restore and cancel the interrupted upgrade.'}
        Assert-SignedRuntime "$live\bin\mscqr-local-print-agent.exe" $SourceVersion $SourceRuntimeSha256
        foreach($file in $before.Keys){if((Get-FileHash $file).Hash -cne $before[$file]){throw 'Actual recovery changed retained state.'}}
        $recoveryReceipt=@{phase=$restored.phase;runtimeSha256=$restored.binding.sourceSha256;
          sourceRuntimeSha256=$restored.binding.sourceSha256;targetRuntimeSha256=$restored.binding.targetSha256;
          actualInstaller=$true;processesSimulated=$false;installerExitCode=$recovery.ExitCode;physicalSubmissions=0}
        [IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'recovery.json'),($recoveryReceipt|ConvertTo-Json -Compress))
      } finally {if(!$recovery.HasExited){$recovery.Kill($true)};$recovery.Dispose()}
    }
    Invoke-MscqrQualificationStep upgrade-and-verify-installed-runtime 270 {
      $upgrade=Start-MscqrQualificationProcess $TargetInstaller $arguments
      try {
        if(!$upgrade.WaitForExit(240000) -or $upgrade.ExitCode -ne 0){throw 'Actual signed installer upgrade failed.'}
        $completed=Get-Content $transaction -Raw|ConvertFrom-Json
        if($completed.phase -cne 'COMMITTED'){throw 'Actual installer did not commit.'}
        Assert-SignedRuntime "$live\bin\mscqr-local-print-agent.exe" $TargetVersion $TargetRuntimeSha256
        foreach($file in $before.Keys){if((Get-FileHash $file).Hash -cne $before[$file]){throw 'Actual upgrade changed retained state.'}}
        if((Get-ItemProperty $registry).DisplayVersion -cne $TargetVersion){throw 'Installer registration was not updated.'}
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
  if(!(Test-Path (Join-Path $EvidenceDirectory 'upgrade.json')) -or !(Test-Path (Join-Path $EvidenceDirectory 'recovery.json'))) {
    throw 'Native upgrade/recovery receipts are missing.'
  }
  }
} finally {
  $env:PRINT_AGENT_VERSION=$previousAgentVersion
  $env:PRINT_AGENT_BUILD_VERSION=$previousBuildVersion
}
exit 0
