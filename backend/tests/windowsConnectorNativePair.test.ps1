param(
  [Parameter(Mandatory=$true)][string]$SourceInstaller,
  [Parameter(Mandatory=$true)][string]$TargetInstaller,
  [Parameter(Mandatory=$true)][string]$SourceVersion,
  [Parameter(Mandatory=$true)][string]$TargetVersion,
  [string]$SourceRuntimeSha256,
  [Parameter(Mandatory=$true)][string]$TargetRuntimeSha256,
  [Parameter(Mandatory=$true)][string]$EvidenceDirectory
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
foreach($existing in @((Split-Path $live),$stateRoot,(Join-Path $env:USERPROFILE '.authenticqr'),$startup,$registry)) {
  if(Test-Path -LiteralPath $existing) {throw 'Native qualification requires an empty disposable installation.'}
}
if(@(Get-CimInstance Win32_Process | Where-Object Name -eq 'mscqr-local-print-agent.exe').Count) {throw 'Existing runtime found.'}
New-Item -ItemType Directory -Path $EvidenceDirectory | Out-Null
$networkFence='mscqr-native-pair-'+[guid]::NewGuid().ToString('N')
$networkFenceActive=$false
# Signed production-origin bytes stay unchanged; the disposable runtime cannot contact production.
. "$PSScriptRoot\helpers\windowsConnectorNetworkFence.ps1"
function Assert-SignedRuntime($Runtime,$Version,$Digest) {
  $signature=Get-AuthenticodeSignature -LiteralPath $Runtime
  if($signature.Status -cne 'Valid' -or !$signature.TimeStamperCertificate -or
    $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -cne 'L&D Health Ltd' -or
    ($Digest -and (Get-FileHash -LiteralPath $Runtime).Hash.ToLowerInvariant() -cne $Digest)) {throw 'Native signed runtime mismatch.'}
  $reported=(& $Runtime --version | Out-String).Trim()
  if($LASTEXITCODE -ne 0 -or $reported -cne $Version) {throw 'Native runtime version mismatch.'}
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
  $setup=Start-Process -FilePath $Installer -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -PassThru
  if(!$setup.WaitForExit(120000) -or $setup.ExitCode -ne 0) {throw 'Disposable signed installation failed.'}
  Assert-SignedRuntime (Join-Path $live 'bin\mscqr-local-print-agent.exe') $Version $Digest
  Stop-DisposableRuntime
}
function Test-ActualInstallerPath {
  $stateFile=Join-Path $stateRoot 'local-print-agent-state.json'
  $transaction=Join-Path (Split-Path $live) 'connector-upgrade\transaction.json'
  $environment=Join-Path $live 'agent.env'
  $hosts=Join-Path $env:WINDIR 'System32\drivers\etc\hosts'
  $originalHosts=[IO.File]::ReadAllBytes($hosts)
  if([Text.Encoding]::UTF8.GetString($originalHosts) -match '(?im)^[^#\r\n]*\bmscqr\.com\b') {throw 'Unexpected qualification host binding.'}
  $originalCa=$env:NODE_EXTRA_CA_CERTS
  $server=$null;$rootCert=$null;$leaf=$null
  try {
    $rootCert=New-SelfSignedCertificate -Type Custom -Subject ('CN=MSCQR disposable qualification '+[guid]::NewGuid()) `
      -KeyUsage CertSign,CRLSign,DigitalSignature -TextExtension '2.5.29.19={critical}{text}ca=true' `
      -KeyExportPolicy Exportable -CertStoreLocation Cert:\CurrentUser\My
    $leaf=New-SelfSignedCertificate -DnsName mscqr.com,www.mscqr.com -Signer $rootCert -CertStoreLocation Cert:\CurrentUser\My
    $pem=Join-Path $EvidenceDirectory 'disposable-ca.pem'
    [IO.File]::WriteAllText($pem,"-----BEGIN CERTIFICATE-----`n"+[Convert]::ToBase64String($rootCert.RawData,[Base64FormattingOptions]::InsertLineBreaks)+"`n-----END CERTIFICATE-----`n")
    $store=New-Object Security.Cryptography.X509Certificates.X509Store('Root','CurrentUser')
    $store.Open('ReadWrite');try {$store.Add($rootCert)}finally{$store.Close()}
    $pfx=Join-Path $EvidenceDirectory 'disposable-server.pfx'
    $pfxPassphrase=[guid]::NewGuid().ToString('N')
    Export-PfxCertificate -Cert $leaf -FilePath $pfx -Password (ConvertTo-SecureString $pfxPassphrase -AsPlainText -Force) | Out-Null
    [IO.File]::AppendAllText($hosts,"`r`n127.0.0.1 mscqr.com www.mscqr.com`r`n")
    Clear-DnsClientCache
    $env:NODE_EXTRA_CA_CERTS=$pem
    $identity=Get-Content $stateFile -Raw|ConvertFrom-Json
    $identity.backendUrl='https://mscqr.com';$identity.selectedPrinterId='qualification-no-physical-printer'
    [IO.File]::WriteAllText($stateFile,($identity|ConvertTo-Json -Depth 30))
    Add-Content -LiteralPath $environment -Value "`r`nNODE_EXTRA_CA_CERTS=$pem`r`nPRINT_AGENT_BACKEND_URL=https://mscqr.com`r`nPRINT_AGENT_SESSION_MODE=websocket"
    $fence=Join-Path $stateRoot 'maintenance-fence.json'
    [IO.File]::WriteAllText($fence,'{"version":1,"state":"FENCED"}')
    $journal=Join-Path $stateRoot 'dispatch-journal'
    New-Item -ItemType Directory -Path $journal -Force | Out-Null
    $reservationKey=& node -e "process.stdout.write(require('./backend/dist/local-print-agent/dispatchJournal').dispatchReservationKey('qualification-job','qualification-item','qualification-attempt'))"
    if($LASTEXITCODE -ne 0 -or $reservationKey -cnotmatch '^[a-f0-9]{64}$'){throw 'Could not prepare a valid synthetic reservation.'}
    $entry=Join-Path $journal ($reservationKey+'.json')
    [IO.File]::WriteAllText($entry,'{"journalVersion":3,"state":"ATTEMPT_RESERVED","printJobId":"qualification-job","printItemId":"qualification-item","attemptId":"qualification-attempt","printerId":"qualification-no-physical-printer","payloadHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}')
    $before=@{};foreach($file in @($stateFile,$environment,$startup,$entry)) {$before[$file]=(Get-FileHash $file).Hash}
    $ready=Join-Path $EvidenceDirectory 'authority-ready'
    $interrupt=Join-Path $EvidenceDirectory 'interrupt-installer'
    $config=Join-Path $EvidenceDirectory 'authority-config.json'
    @{stateFile=$stateFile;pfxFile=$pfx;pfxPassphrase=$pfxPassphrase;readyFile=$ready;interruptFile=$interrupt;transactionFile=$transaction;
      sourceVersion=$SourceVersion;targetVersion=$TargetVersion;sourceRuntimeSha256=(Get-FileHash "$live\bin\mscqr-local-print-agent.exe").Hash.ToLowerInvariant();
      targetRuntimeSha256=$TargetRuntimeSha256;targetInstallerSha256=(Get-FileHash $TargetInstaller).Hash.ToLowerInvariant()}|
      ConvertTo-Json|Set-Content -LiteralPath $config
    $helper=Join-Path $PSScriptRoot 'helpers\connectorInstallerAuthority.js'
    $server=Start-Process -FilePath (Get-Command node).Source -ArgumentList @("`"$helper`"","`"$config`"") -PassThru -WindowStyle Hidden
    $deadline=[DateTime]::UtcNow.AddSeconds(20)
    while(!(Test-Path $ready)){if($server.HasExited -or [DateTime]::UtcNow -gt $deadline){throw 'Disposable TLS authority failed to start.'};Start-Sleep -Milliseconds 100}
    $arguments=@('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART')
    [IO.File]::WriteAllText($interrupt,'interrupt after real replacement')
    $installer=Start-Process -FilePath $TargetInstaller -ArgumentList $arguments -PassThru
    try {
      $deadline=[DateTime]::UtcNow.AddMinutes(5)
      while($true) {
        if($installer.HasExited -or [DateTime]::UtcNow -gt $deadline){throw 'Actual installer did not reach the interruptible replacement checkpoint.'}
        if((Test-Path $transaction) -and (Get-Content $transaction -Raw|ConvertFrom-Json).phase -eq 'ACTIVATED'){break}
        Start-Sleep -Milliseconds 100
      }
      # Only the signed installer launched above and its descendants on this disposable runner.
      & taskkill.exe /PID $installer.Id /T /F | Out-Null
      if($LASTEXITCODE -ne 0){throw 'Could not interrupt the owned installer process tree.'}
    } finally {if(!$installer.HasExited){& taskkill.exe /PID $installer.Id /T /F | Out-Null};Stop-DisposableRuntime}
    Remove-Item -LiteralPath $interrupt
    $recovery=Start-Process -FilePath $TargetInstaller -ArgumentList ($arguments+@('/MSCQRRECOVER=1')) -PassThru
    if(!$recovery.WaitForExit(120000)){throw 'Actual installer recovery timed out.'}
    $restored=Get-Content $transaction -Raw|ConvertFrom-Json
    if($restored.phase -cne 'RESTORATION_VERIFIED' -or $recovery.ExitCode -eq 0){throw 'Recovery must restore and cancel the interrupted upgrade.'}
    Assert-SignedRuntime "$live\bin\mscqr-local-print-agent.exe" $SourceVersion $SourceRuntimeSha256
    foreach($file in $before.Keys){if((Get-FileHash $file).Hash -cne $before[$file]){throw 'Actual recovery changed retained state.'}}
    $recoveryReceipt=@{phase=$restored.phase;runtimeSha256=$restored.binding.sourceSha256;
      sourceRuntimeSha256=$restored.binding.sourceSha256;targetRuntimeSha256=$restored.binding.targetSha256;
      actualInstaller=$true;processesSimulated=$false;installerExitCode=$recovery.ExitCode;physicalSubmissions=0}
    [IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'recovery.json'),($recoveryReceipt|ConvertTo-Json -Compress))
    $upgrade=Start-Process -FilePath $TargetInstaller -ArgumentList $arguments -PassThru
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
  } finally {
    if($server -and !$server.HasExited){Stop-Process -Id $server.Id -Force}
    [IO.File]::WriteAllBytes($hosts,$originalHosts);Clear-DnsClientCache
    $env:NODE_EXTRA_CA_CERTS=$originalCa
    if($rootCert){Remove-Item -LiteralPath "Cert:\CurrentUser\Root\$($rootCert.Thumbprint)" -ErrorAction SilentlyContinue;Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($rootCert.Thumbprint)" -ErrorAction SilentlyContinue}
    if($leaf){Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($leaf.Thumbprint)" -ErrorAction SilentlyContinue}
  }
}
$previousAgentVersion=$env:PRINT_AGENT_VERSION
$previousBuildVersion=$env:PRINT_AGENT_BUILD_VERSION
try {
  Add-MscqrQualificationNetworkFence $networkFence (Join-Path $live 'bin\mscqr-local-print-agent.exe')
  $networkFenceActive=$true
  $env:PRINT_AGENT_VERSION='';$env:PRINT_AGENT_BUILD_VERSION=''
  # Extract using the real signed installer; retain every generated file as private runner evidence.
  Install-SignedPayload $TargetInstaller $TargetVersion $TargetRuntimeSha256
  $targetPayload=Join-Path $EvidenceDirectory 'target-payload'
  Copy-Item -LiteralPath $live -Destination $targetPayload -Recurse
  Move-Item -LiteralPath (Split-Path $live) -Destination (Join-Path $EvidenceDirectory 'target-installation')
  if(Test-Path -LiteralPath $stateRoot) {Move-Item -LiteralPath $stateRoot -Destination (Join-Path $EvidenceDirectory 'target-identity')}
  if(Test-Path -LiteralPath $startup) {Move-Item -LiteralPath $startup -Destination (Join-Path $EvidenceDirectory 'target-startup.vbs')}
  # Only the registration created above on this initially empty disposable runner.
  if(Test-Path -LiteralPath $registry) {Remove-Item -LiteralPath $registry -Recurse}
  Install-SignedPayload $SourceInstaller $SourceVersion $SourceRuntimeSha256
  $SourceRuntimeSha256=(Get-FileHash "$live\bin\mscqr-local-print-agent.exe").Hash.ToLowerInvariant()
  & "$PSScriptRoot\windowsConnectorTransaction.test.ps1" -SourcePayload $live -TargetPayload $targetPayload `
    -TargetInstaller $TargetInstaller -EvidenceDirectory $EvidenceDirectory
  Test-ActualInstallerPath
  if(!(Test-Path (Join-Path $EvidenceDirectory 'upgrade.json')) -or !(Test-Path (Join-Path $EvidenceDirectory 'recovery.json'))) {
    throw 'Native upgrade/recovery receipts are missing.'
  }
} finally {
  $env:PRINT_AGENT_VERSION=$previousAgentVersion
  $env:PRINT_AGENT_BUILD_VERSION=$previousBuildVersion
  try {Stop-DisposableRuntime} finally {if($networkFenceActive){Remove-MscqrQualificationNetworkFence $networkFence (Join-Path $live 'bin\mscqr-local-print-agent.exe')}}
}
