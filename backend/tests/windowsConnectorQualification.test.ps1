param([string]$Mode, [string]$Directory, [string]$FixtureId)
$ErrorActionPreference = 'Stop'
if($env:OS -cne 'Windows_NT' -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
  throw 'Qualification probes require a disposable GitHub-hosted Windows runner.'
}
. "$PSScriptRoot\helpers\windowsConnectorQualification.ps1"
. "$PSScriptRoot\helpers\windowsConnectorNetworkFence.ps1"

if (!$Mode) {
  $diagnosticRoot=Join-Path $env:RUNNER_TEMP ('mscqr-installer-diagnostic-'+[guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory $diagnosticRoot | Out-Null
  try {
    foreach($case in @(@('classify','acquire'),@('acquire','acquire'),@('none','acquire'),@('recover','recover'),@('none','recover'))) {
      $failure,$probeMode=$case
      $fixture=@'
function Get-MscqrInstallationClassification {
  if('__FAILURE__' -eq 'classify'){throw 'Private fixture exception must not enter logs.'}
}
function Acquire-MscqrUpgradeAuthorization {
  Write-Output 'Private fixture transport output must not enter logs.'
  if('__FAILURE__' -eq 'acquire'){throw 'Private fixture exception must not enter logs.'}
}
function Read-MscqrJson {return [pscustomobject]@{stateFile='synthetic-state'}}
function Assert-MscqrPrivatePath {}
function Invoke-MscqrUpgradeTransaction {
  if('__FAILURE__' -eq 'recover'){throw 'Private recovery exception must not enter logs.'}
}
'@
      [IO.File]::WriteAllText((Join-Path $diagnosticRoot 'connector-upgrade-transaction.ps1'),$fixture.Replace('__FAILURE__',$failure))
      $capture=[IO.StringWriter]::new()
      $previousOutput=[Console]::Out
      try {
        [Console]::SetOut($capture)
        Invoke-MscqrQualificationInstallerDiagnostic $diagnosticRoot $diagnosticRoot 'unused.exe' '2026.12.10.1' $probeMode
      } finally {[Console]::SetOut($previousOutput)}
      $expected=if($failure -eq 'none'){
        if($probeMode -eq 'recover'){'^MSCQR DIAG preflight recover-passed\r?\n$'}else{'^MSCQR DIAG preflight passed\r?\n$'}
      }else{"^MSCQR DIAG preflight $failure connector-upgrade-transaction\.ps1 [0-9]+\r?\nMSCQR DIAG preflight-error [A-Za-z0-9]+ -?[0-9]+\r?\n$"}
      if($capture.ToString() -cnotmatch $expected){throw 'Installer diagnostics must retain only the operation and source location.'}
      $capture.Dispose()
    }
    Write-Host 'PASS native-shell installer diagnostics preserve failure locations without private output.'
  } finally {Remove-Item -LiteralPath $diagnosticRoot -Recurse -Force}
}

if (!$Mode) {
  $FixtureId = [guid]::NewGuid().ToString('N')
  $Directory = Join-Path $env:RUNNER_TEMP "mscqr-native-probe-$FixtureId"
  New-Item -ItemType Directory $Directory | Out-Null
  $probeArgs = @('-Directory', $Directory, '-FixtureId', $FixtureId)
  try {
    try { Invoke-MscqrQualificationScript $PSCommandPath ($probeArgs + @('-Mode','legacy')) -MaxSeconds 50 }
    catch {
      if ($_.Exception.Message -notmatch '^Qualification deadline: legacy-user-root-import ') { throw }
      Write-Host 'Original CurrentUser Root import reproduced the silent block.'
    }
    Invoke-MscqrQualificationScript $PSCommandPath ($probeArgs + @('-Mode','cleanup')) -MaxSeconds 80
    foreach ($case in @('success','forced-timeout')) {
      try {
        Invoke-MscqrQualificationScript $PSCommandPath ($probeArgs + @('-Mode',$case)) -MaxSeconds 180
        if ($case -eq 'forced-timeout') { throw 'Watchdog timeout was not exercised.' }
      } catch {
        if ($case -ne 'forced-timeout' -or $_.Exception.Message -notmatch '^Qualification deadline: forced-stall ') { throw }
        Write-Host 'Watchdog terminated the blocked worker after the operation deadline.'
      } finally {
        Invoke-MscqrQualificationScript $PSCommandPath ($probeArgs + @('-Mode','cleanup')) -MaxSeconds 80
      }
    }
  } finally { Remove-Item -LiteralPath $Directory -Recurse -Force }
  exit 0
}
if ($FixtureId -cnotmatch '^[a-f0-9]{32}$' -or $Directory -cne (Join-Path $env:RUNNER_TEMP "mscqr-native-probe-$FixtureId")) {
  throw 'Unexpected fixture scope.'
}
$rule="mscqr-native-pair-$FixtureId"
$program=Join-Path $Directory 'disposable-connector.exe'
if ($Mode -eq 'cleanup') {
  Invoke-MscqrQualificationStep cleanup-probe 60 {
    try {Clear-MscqrQualificationTls $Directory $FixtureId}
    finally {Remove-MscqrQualificationNetworkFence $rule $program}
  }
  exit 0
}
if ($Mode -eq 'legacy') {
  $root = Invoke-MscqrQualificationStep create-legacy-probe-root 30 {
    New-SelfSignedCertificate -Type Custom -Subject "CN=MSCQR disposable qualification $FixtureId" -KeyUsage CertSign,CRLSign,DigitalSignature `
      -TextExtension '2.5.29.19={critical}{text}ca=true' -NotAfter (Get-Date).AddHours(1) -CertStoreLocation Cert:\CurrentUser\My
  }
  Invoke-MscqrQualificationStep legacy-user-root-import 8 {
    $store=[Security.Cryptography.X509Certificates.X509Store]::new('Root','CurrentUser')
    $store.Open('ReadWrite')
    try {$store.Add($root)} finally {$store.Close()}
  }
  exit 0
}
Invoke-MscqrQualificationStep apply-fixture-firewall 25 {Add-MscqrQualificationNetworkFence $rule $program}
$tls=Initialize-MscqrQualificationTls $Directory $FixtureId
$server=Invoke-MscqrQualificationStep launch-fixture-https 30 {
  $state=Join-Path $Directory 'test-state.json'
  [IO.File]::WriteAllText($state,'{"agentId":"disposable","deviceFingerprint":"disposable"}')
  Start-MscqrQualificationAuthority $Directory @{
    stateFile=$state; pfxFile=$tls.pfxFile; pfxPassphrase=$tls.pfxPassphrase; targetVersion='2026.12.10.1'
  }
}
try {
  if($Mode -eq 'forced-timeout'){Invoke-MscqrQualificationStep forced-stall 3 { Start-Sleep -Seconds 30 }}
} finally {
  Invoke-MscqrQualificationStep stop-fixture-https 20 {
    if(!$server.HasExited){$server.Kill($true)}
    if(!$server.WaitForExit(10000)){throw 'Fixture HTTPS process did not stop.'}
    $server.Dispose()
  }
}
exit 0
