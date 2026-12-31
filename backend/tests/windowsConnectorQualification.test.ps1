param([string]$Mode, [string]$Directory, [string]$FixtureId)
$ErrorActionPreference = 'Stop'
if($env:OS -cne 'Windows_NT' -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
  throw 'Qualification probes require a disposable GitHub-hosted Windows runner.'
}
. "$PSScriptRoot\helpers\windowsConnectorQualification.ps1"
. "$PSScriptRoot\helpers\windowsConnectorNetworkFence.ps1"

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
