# Shared only by native acceptance and its disposable hosted Windows fixture.
function Invoke-MscqrQualificationStep($Name, [int]$Seconds, [scriptblock]$Body) {
  $timer = [Diagnostics.Stopwatch]::StartNew()
  [Console]::WriteLine("MSCQR START $Name ${Seconds}s $([DateTime]::UtcNow.ToString('o'))")
  try {
    & $Body
    [Console]::WriteLine("MSCQR PASS $Name $($timer.ElapsedMilliseconds)ms $([DateTime]::UtcNow.ToString('o'))")
  } catch {
    if($_.Exception.Message -cmatch '^(?:RECOVERY|UPGRADE|RUNTIME|TRANSACTION|RECEIPT|FENCE|INTERRUPT)_[A-Z_]{1,64}$') {
      [Console]::WriteLine("MSCQR DIAG check $($_.Exception.Message)")
    }
    $source=[IO.Path]::GetFileName($_.InvocationInfo.ScriptName)
    if($source -cin @('windowsConnectorNativePair.test.ps1','windowsConnectorQualification.ps1')) {
      [Console]::WriteLine("MSCQR DIAG source $source $($_.InvocationInfo.ScriptLineNumber)")
    }
    [Console]::WriteLine("MSCQR FAIL $Name $($timer.ElapsedMilliseconds)ms $($_.Exception.GetType().Name) $([DateTime]::UtcNow.ToString('o'))")
    throw
  }
}

function Start-MscqrQualificationProcess([string]$File, [string[]]$Arguments, [switch]$Capture) {
  $info = [Diagnostics.ProcessStartInfo]::new($File)
  $info.UseShellExecute = $false
  $info.CreateNoWindow = $true
  $info.RedirectStandardOutput = $Capture
  $info.RedirectStandardError = $Capture
  foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
  [Diagnostics.Process]::Start($info)
}

function Invoke-MscqrQualificationInstallerDiagnostic($Payload, $Live, $Installer, $Version, [ValidateSet('acquire','recover')][string]$Mode='acquire') {
  # Failure-only replay cannot satisfy acceptance; it exposes the unchanged signed helper's rejection location.
  $command = @'
$ErrorActionPreference='Stop'
$env:PSModulePath=[IO.Path]::Combine($PSHOME,'Modules')
$operation='load-helper'
try {
  . (Join-Path $payload 'connector-upgrade-transaction.ps1')
  if($probeMode -eq 'recover') {
    $operation='recover'
    $root=Join-Path (Split-Path $live) 'connector-upgrade'
    Assert-MscqrPrivatePath (Join-Path $root 'transaction.json')
    $journal=Read-MscqrJson (Join-Path $root 'transaction.json')
    Invoke-MscqrUpgradeTransaction -Phase Recover -LiveDirectory $live -Payload $payload -Installer $installer -AuthFile (Join-Path $root 'authorization.json') -Version $version -StateFile $journal.stateFile -StartupFile (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\MSCQR Connector.vbs')
    [Console]::WriteLine('MSCQR DIAG preflight recover-passed')
    exit 0
  }
  $operation='classify'
  $candidate=Join-Path $payload 'bin\mscqr-local-print-agent.exe'
  Get-MscqrInstallationClassification $env:USERPROFILE $live $candidate $version | Out-Null
  $operation='acquire'
  Acquire-MscqrUpgradeAuthorization $live $payload $installer (Join-Path (Split-Path $live) 'connector-upgrade\diagnostic-authorization.json') $version
  [Console]::WriteLine('MSCQR DIAG preflight passed')
} catch {
  $file=[IO.Path]::GetFileName($_.InvocationInfo.ScriptName)
  $line=$_.InvocationInfo.ScriptLineNumber
  if($file -notmatch '^connector-upgrade(?:-state|-backup|-staging|-transaction)?\.ps1$'){$file='unknown'}
  [Console]::WriteLine("MSCQR DIAG preflight $operation $file $line")
  $cause=$_.Exception.GetBaseException()
  [Console]::WriteLine("MSCQR DIAG preflight-error $($cause.GetType().Name) $($cause.HResult)")
  exit 1
}
'@
  $bindings = @{
    payload=$Payload;live=$Live;installer=$Installer;version=$Version;probeMode=$Mode
  }
  foreach($name in $bindings.Keys){$command='$'+$name+"='"+$bindings[$name].Replace("'","''")+"'`n"+$command}
  $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
  $shell=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $probe=Start-MscqrQualificationProcess $shell @('-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-EncodedCommand',$encoded) -Capture
  try {
    $output=$probe.StandardOutput.ReadToEndAsync()
    $null=$probe.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
    if(!$probe.WaitForExit(90000) -or !$output.Wait(2000)){throw 'Signed preflight diagnostic timed out.'}
    foreach($line in ($output.Result -split '\r?\n')){
      if($line -cmatch '^MSCQR DIAG (?:preflight (?:passed|recover-passed|(?:load-helper|classify|acquire|recover) (?:connector-upgrade(?:-state|-backup|-staging|-transaction)?\.ps1|unknown) [0-9]+)|preflight-error [A-Za-z0-9]{1,64} -?[0-9]+)$'){
        [Console]::WriteLine($line)
      }
    }
  } finally {
    if(!$probe.HasExited){$probe.Kill($true)}
    $probe.Dispose()
  }
}

function Invoke-MscqrQualificationScript($File, [string[]]$Arguments, [int]$MaxSeconds = 1200) {
  # The deadline lives outside the process that can hang, including during CreateProcess.
  $overall = [Diagnostics.Stopwatch]::StartNew()
  $operation = 'process-bootstrap'
  $failedOperation = $null
  $operationClock = [Diagnostics.Stopwatch]::StartNew()
  $seconds = 30
  $process = Start-MscqrQualificationProcess (Get-Process -Id $PID).Path (@('-NoProfile','-NonInteractive','-File',$File) + $Arguments) -Capture
  try {
    $stderr = $process.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
    $line = $process.StandardOutput.ReadLineAsync()
    while ($true) {
      if ($overall.Elapsed.TotalSeconds -ge $MaxSeconds -or $operationClock.Elapsed.TotalSeconds -ge $seconds) {
        throw "Qualification deadline: $operation after $($operationClock.ElapsedMilliseconds)ms (pid=$($process.Id), exited=$($process.HasExited))."
      }
      if (!$line.Wait(100)) {
        if ($process.HasExited) { break }
        continue
      }
      $value = $line.Result
      if ($null -eq $value) { break }
      if ($value -cmatch '^MSCQR START ([a-z0-9-]+) ([0-9]+)s [0-9T:Z.+-]+$') {
        $operation = $Matches[1]
        $seconds = [int]$Matches[2]
        $operationClock.Restart()
        Write-Host $value
      } elseif ($value -cmatch '^MSCQR (PASS|FAIL) [a-z0-9-]+ [0-9]+ms (?:[A-Za-z0-9]+ )?[0-9T:Z.+-]+$') {
        if ($Matches[1] -eq 'FAIL') { $failedOperation = $value }
        Write-Host $value
      } elseif (
        $value -cmatch '^MSCQR DIAG (?:installer-exit -?[0-9]+|installer-stage (?:signature|classify|repair|recover|prepare|Classify|Acquire|Prepare|Activate|Commit|Recover))$' -or
        $value -cmatch '^MSCQR DIAG preflight (?:passed|recover-passed|(?:load-helper|classify|acquire|recover) (?:connector-upgrade(?:-state|-backup|-staging|-transaction)?\.ps1|unknown) [0-9]+)$' -or
        $value -cmatch '^MSCQR DIAG preflight-error [A-Za-z0-9]{1,64} -?[0-9]+$' -or
        $value -cmatch '^MSCQR DIAG check (?:RECOVERY|UPGRADE|RUNTIME|TRANSACTION|RECEIPT|FENCE|INTERRUPT)_[A-Z_]{1,64}$' -or
        $value -cmatch '^MSCQR DIAG source windowsConnector(?:NativePair\.test|Qualification)\.ps1 [0-9]+$' -or
        $value -cmatch '^MSCQR DIAG phase (?:MISSING|INVALID|UNKNOWN|AUTHORIZED|STAGED|BACKED_UP|ABORTED|STOPPING|STOPPED|ACTIVATED|ROLLBACK|RESTORED|RESTORATION_FAILED|RESTORATION_VERIFIED|VERIFIED|COMMITTED|COMMITTED_FENCED)$' -or
        $value -cmatch '^MSCQR DIAG exit (?:recovery|upgrade) -?[0-9]+$' -or
        $value -cmatch '^MSCQR DIAG retained (?:identity|configuration|startup|journal) (?:matched|missing|changed)$' -or
        $value -cmatch '^MSCQR DIAG (?:runtime-sha256 (?:[a-f0-9]{64}|MISSING|UNREADABLE)|descendants (?:waited|exited))$'
      ) {
        Write-Host $value
      }
      $line = $process.StandardOutput.ReadLineAsync()
    }
    if (!$process.WaitForExit(5000)) { throw "Qualification shell did not exit after $operation (pid=$($process.Id))." }
    if ($process.ExitCode -ne 0) { throw "Qualification failed at $($failedOperation ?? $operation) (pid=$($process.Id), exit=$($process.ExitCode))." }
  } finally {
    if (!$process.HasExited) {
      $process.Kill($true)
      if (!$process.WaitForExit(10000)) { throw "Qualification process did not terminate (pid=$($process.Id))." }
    }
    $process.Dispose()
  }
}

function Initialize-MscqrQualificationTls($Directory, $Id) {
  $subject = "CN=MSCQR disposable qualification $Id"
  $root = Invoke-MscqrQualificationStep create-root-certificate 30 {
    New-SelfSignedCertificate -Type Custom -Subject $subject -KeyUsage CertSign,CRLSign,DigitalSignature `
      -TextExtension '2.5.29.19={critical}{text}ca=true' -NotAfter (Get-Date).AddHours(2) -CertStoreLocation Cert:\CurrentUser\My
  }
  $leaf = Invoke-MscqrQualificationStep create-server-certificate 30 {
    New-SelfSignedCertificate -DnsName mscqr.com,www.mscqr.com -Signer $root -NotAfter (Get-Date).AddHours(1) -CertStoreLocation Cert:\CurrentUser\My
  }
  $pem = Join-Path $Directory 'disposable-ca.pem'
  $pfx = Join-Path $Directory 'disposable-server.pfx'
  $passphrase = [guid]::NewGuid().ToString('N')
  Invoke-MscqrQualificationStep export-disposable-certificates 30 {
    [IO.File]::WriteAllText($pem,"-----BEGIN CERTIFICATE-----`n"+[Convert]::ToBase64String($root.RawData,[Base64FormattingOptions]::InsertLineBreaks)+"`n-----END CERTIFICATE-----`n")
    $cer = Join-Path $Directory 'disposable-ca.cer'
    [IO.File]::WriteAllBytes($cer, $root.RawData)
    Export-PfxCertificate -Cert $leaf -FilePath $pfx -CryptoAlgorithmOption AES256_SHA256 -Password (ConvertTo-SecureString $passphrase -AsPlainText -Force) | Out-Null
  }
  Invoke-MscqrQualificationStep install-machine-root 30 {
    $imported = Import-Certificate -FilePath (Join-Path $Directory 'disposable-ca.cer') -CertStoreLocation Cert:\LocalMachine\Root
    if ($imported.Thumbprint -cne $root.Thumbprint) { throw 'Disposable trust binding mismatch.' }
  }
  Invoke-MscqrQualificationStep bind-loopback-hosts 20 {
    $hosts = Join-Path $env:WINDIR 'System32\drivers\etc\hosts'
    $original = [IO.File]::ReadAllBytes($hosts)
    if ([Text.Encoding]::UTF8.GetString($original) -match '(?im)^[^#\r\n]*\bmscqr\.com\b') { throw 'Unexpected qualification host binding.' }
    [IO.File]::WriteAllBytes((Join-Path $Directory 'hosts.original'), $original)
    [IO.File]::AppendAllText($hosts,"`r`n127.0.0.1 mscqr.com www.mscqr.com`r`n")
    Clear-DnsClientCache
    foreach ($hostname in @('mscqr.com','www.mscqr.com')) {
      $addresses = @([Net.Dns]::GetHostAddresses($hostname))
      if (!$addresses.Count -or @($addresses | Where-Object { !$_.Equals([Net.IPAddress]::Loopback) }).Count) { throw 'Qualification hostname escaped IPv4 loopback.' }
    }
  }
  @{pfxFile=$pfx; pfxPassphrase=$passphrase; pem=$pem}
}

function Start-MscqrQualificationAuthority($Directory, $Config) {
  $Config.readyFile = Join-Path $Directory 'authority-ready'
  $configPath = Join-Path $Directory 'authority-config.json'
  [IO.File]::WriteAllText($configPath, ($Config | ConvertTo-Json -Depth 10))
  $server = Start-MscqrQualificationProcess (Get-Command node).Source @((Join-Path $PSScriptRoot 'connectorInstallerAuthority.js'), $configPath) -Capture
  try {
    $null = $server.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null)
    $null = $server.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (!(Test-Path -LiteralPath $Config.readyFile)) {
      if ($server.HasExited -or $timer.Elapsed.TotalSeconds -ge 15) { throw 'Disposable HTTPS authority did not start.' }
      Start-Sleep -Milliseconds 100
    }
    $response = Invoke-RestMethod 'https://mscqr.com/api/public/connector/releases' -NoProxy -TimeoutSec 5 -MaximumRedirection 0
    if ($response.success -ne $true -or $response.data.releases[0].version -cne $Config.targetVersion) { throw 'Disposable HTTPS authority returned unexpected evidence.' }
    $server
  } catch {
    if (!$server.HasExited) { $server.Kill($true) }
    $server.Dispose()
    throw
  }
}

function Clear-MscqrQualificationTls($Directory, $Id) {
  $hosts = Join-Path $env:WINDIR 'System32\drivers\etc\hosts'
  $backup = Join-Path $Directory 'hosts.original'
  try {
    if (Test-Path -LiteralPath $backup) {
      $original = [IO.File]::ReadAllBytes($backup)
      [IO.File]::WriteAllBytes($hosts, $original)
      Clear-DnsClientCache
      if ([Convert]::ToBase64String([IO.File]::ReadAllBytes($hosts)) -cne [Convert]::ToBase64String($original)) { throw 'Hosts restoration differs.' }
      Remove-Item -LiteralPath $backup
    }
  } finally {
    $subject = "CN=MSCQR disposable qualification $Id"
    $mine = { $_.Subject -ceq $subject -or $_.Issuer -ceq $subject }
    foreach ($store in @('Cert:\LocalMachine\Root','Cert:\CurrentUser\Root','Cert:\CurrentUser\My')) {
      $certificates = @(Get-ChildItem $store | Where-Object $mine)
      foreach ($cert in $certificates) {
        if ($store -eq 'Cert:\CurrentUser\My') { Remove-Item -LiteralPath "$store\$($cert.Thumbprint)" -DeleteKey }
        else { Remove-Item -LiteralPath "$store\$($cert.Thumbprint)" }
      }
      if (@(Get-ChildItem $store | Where-Object $mine).Count) { throw 'Disposable certificate cleanup failed.' }
    }
    foreach ($file in @('disposable-ca.cer','disposable-ca.pem','disposable-server.pfx','authority-config.json','authority-ready')) {
      $path = Join-Path $Directory $file
      if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
    }
  }
}
