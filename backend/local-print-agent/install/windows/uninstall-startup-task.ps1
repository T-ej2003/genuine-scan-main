param([ValidateSet('Preflight','Complete')][string]$Operation='Preflight',[string]$LiveDirectory)
$ErrorActionPreference='Stop'
$lifecycleRoot=Join-Path $env:LOCALAPPDATA 'MSCQR\lifecycle'
$resultFile=Join-Path $lifecycleRoot 'uninstall-result.json'
$logFile=Join-Path $lifecycleRoot 'uninstall.log'
$snapshotFile=Join-Path $lifecycleRoot 'uninstall-preservation.json'
$live=Join-Path $env:LOCALAPPDATA 'MSCQR\local-print-agent'
$runtime=Join-Path $live 'bin\mscqr-local-print-agent.exe'
$wrapper=Join-Path $live 'bin\start-local-print-agent.cmd'
$startup=Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\MSCQR Connector.vbs'
$journalDirectory=Join-Path $env:USERPROFILE '.mscqr\dispatch-journal'

function Write-MscqrUninstallResult([string]$Stage,[string]$ErrorId,[string]$Message,[bool]$Usable,[bool]$Manual,[string]$Outcome) {
  [IO.Directory]::CreateDirectory($lifecycleRoot) | Out-Null
  $record=[ordered]@{operation='uninstall';stage=$Stage;errorId=$ErrorId;message=$Message;
    logPath=$logFile;previousInstallationUsable=$Usable;manualInterventionRequired=$Manual;
    timestamp=[DateTime]::UtcNow.ToString('o');outcome=$Outcome}
  [IO.File]::WriteAllText($resultFile,($record | ConvertTo-Json -Depth 4),[Text.Encoding]::UTF8)
  # Logs never contain state, authorization or journal content.
  [IO.File]::AppendAllText($logFile,"$($record.timestamp) $Stage $ErrorId $Outcome`r`n",[Text.Encoding]::UTF8)
}

function Get-MscqrPreservedHashes([string]$StateFile,[string]$EnvironmentFile) {
  # Preserve interrupted writes and original receipts as bytes, including outbox acknowledgements.
  $files=@(foreach($directory in @($journalDirectory,"$journalDirectory.completion-receipts-v1")) {
    Assert-MscqrPlainPath $directory
    if(Test-Path -LiteralPath $directory -PathType Container) {
      Get-ChildItem -LiteralPath $directory -Force -File | Where-Object {
        ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0
      } | Select-Object -ExpandProperty FullName
    }
  })
  if(-not [string]::IsNullOrWhiteSpace($StateFile)) {$files+=@($StateFile)}
  foreach($candidate in @((Join-Path $env:USERPROFILE '.mscqr\local-print-agent-state.json'),
      (Join-Path $env:USERPROFILE '.authenticqr\local-print-agent-state.json'))) {
    if(Test-Path -LiteralPath $candidate -PathType Leaf) {$files+=@($candidate)}
  }
  if($StateFile) {
    foreach($name in @('windows-execution-stop.json','maintenance-hold.json',
        'maintenance-fence.json.hold-release-pending','maintenance-fence.json.release-pending')) {
      $evidence=Join-Path (Split-Path $StateFile) $name
      Assert-MscqrPlainPath $evidence
      if(Test-Path -LiteralPath $evidence -PathType Leaf) {$files+=@($evidence)}
    }
  }
  if($EnvironmentFile -and (Test-Path -LiteralPath $EnvironmentFile -PathType Leaf)) {$files+=@($EnvironmentFile)}
  return @($files | Sort-Object -Unique | ForEach-Object {
    [pscustomobject]@{path=[IO.Path]::GetFullPath($_);sha256=(Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash.ToLowerInvariant()}
  })
}

function Get-MscqrRemovalStateFile([string]$EnvironmentFile) {
  $paths=@((Join-Path $env:USERPROFILE '.mscqr\local-print-agent-state.json'),
    (Join-Path $env:USERPROFILE '.authenticqr\local-print-agent-state.json'))
  if(Test-Path -LiteralPath $EnvironmentFile -PathType Leaf) {
    Assert-MscqrPlainPath $EnvironmentFile
    $settings=@([IO.File]::ReadAllLines($EnvironmentFile) | Where-Object {
      $_ -match '(?i)^(?:PRINT_AGENT_STATE_FILE|"PRINT_AGENT_STATE_FILE")='})
    if($settings.Count -gt 1) {throw 'Installation has conflicting state locations.'}
    if($settings.Count -eq 1) {
      $configured=$settings[0].Substring($settings[0].IndexOf('=')+1).Trim('"')
      if([string]::IsNullOrWhiteSpace($configured)) {throw 'Installation has an empty configured state location.'}
      if(-not [IO.Path]::IsPathRooted($configured)) {$configured=Join-Path (Join-Path $live 'bin') $configured}
      $paths=@([IO.Path]::GetFullPath($configured))
    }
  }
  $existing=@($paths | Where-Object {
    Assert-MscqrPlainPath $_
    Test-Path -LiteralPath $_ -PathType Leaf
  })
  return $(if($existing.Count) {$existing[0]} else {''})
}

function Test-MscqrEmptyGeneratedEnv([string]$EnvironmentFile) {
  if(-not(Test-Path -LiteralPath $EnvironmentFile -PathType Leaf)) {return $false}
  $default=@'
# Optional MSCQR connector overrides.
# Example:
# PRINT_GATEWAY_BACKEND_URL=https://mscqr.example.com/api
# PRINT_GATEWAY_ID=gw_1234567890
# PRINT_GATEWAY_SECRET=replace-with-bootstrap-secret
'@
  return ([IO.File]::ReadAllText($EnvironmentFile).Replace("`r`n","`n").Trim() -ceq
    $default.Replace("`r`n","`n").Trim())
}

function Get-MscqrRemovalFencePath([string]$StateFile) {
  $marker=Join-Path ([IO.Path]::GetDirectoryName($StateFile)) 'maintenance-fence.json'
  Assert-MscqrPlainPath $marker
  $pending="$marker.hold-release-pending"
  Assert-MscqrPlainPath $pending
  if(Test-Path -LiteralPath $pending) {return $pending}
  return $marker
}

function Enter-MscqrStoppedFence([string]$StateFile) {
  $marker=Get-MscqrRemovalFencePath $StateFile
  if(Test-Path -LiteralPath $marker) {
    $fence=Read-MscqrJson $marker
    if($fence.version -ne 1 -or $fence.state -cne 'FENCED') {throw 'Existing maintenance fence is invalid.'}
    return
  }
  $stream=[IO.File]::Open($marker,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try {
    $bytes=[Text.Encoding]::UTF8.GetBytes((@{version=1;state='FENCED';createdAt=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json -Compress))
    $stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)
  } finally {$stream.Dispose()}
  $acl=New-Object System.Security.AccessControl.FileSecurity
  $acl.SetAccessRuleProtection($true,$false)
  foreach($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User,(New-Object Security.Principal.SecurityIdentifier('S-1-5-18')))) {
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','Allow')))
  }
  Set-Acl -LiteralPath $marker -AclObject $acl
  Assert-MscqrPrivatePath $marker
}

function Get-MscqrOwnedRuntime {
  Get-MscqrRuntimeProcesses | Where-Object { $_.ExecutablePath -ieq $runtime }
}

function Stop-MscqrLocalRuntime([string]$StateFile,[int]$Port) {
  $owned=@(Get-MscqrOwnedRuntime)
  if($owned.Count -eq 0) {return 'already-stopped'}
  if($owned.Count -ne 1 -or -not $StateFile) {throw 'Running connector has no unique verified process or state location.'}
  Assert-MscqrSignedFile $runtime (Get-FileHash -LiteralPath $runtime -Algorithm SHA256).Hash
  $process=Get-Process -Id $owned[0].ProcessId -ErrorAction Stop
  # Keep the process handle open through the wait and fallback. Never terminate by name or by a newly resolved PID.
  try {
    $null=$process.Handle
    if($process.Path -ine $runtime) {throw 'Connector process identity changed.'}
    $listeners=@(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
    $localEndpoint=@($listeners | Where-Object { $_.LocalAddress -eq '127.0.0.1' -and $_.OwningProcess -eq $process.Id }).Count -eq 1
    $uri="http://127.0.0.1:$Port/maintenance"
    if($localEndpoint -and (Get-MscqrRemovalFencePath $StateFile) -notlike '*.hold-release-pending') {
      try {
        Invoke-RestMethod -Uri "$uri/fence" -Method Post -UseBasicParsing -TimeoutSec 2 -MaximumRedirection 0 | Out-Null
      } catch { }
    }
    Enter-MscqrStoppedFence $StateFile
    if($localEndpoint) {
      $deadline=[Diagnostics.Stopwatch]::StartNew()
      while(-not $process.HasExited -and $deadline.Elapsed.TotalSeconds -lt 12) {
        if(-not @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Where-Object {
          $_.LocalAddress -eq '127.0.0.1' -and $_.OwningProcess -eq $process.Id
        }).Count) {break}
        try {
          $checkpoint=Invoke-RestMethod -Uri "$uri/checkpoint" -UseBasicParsing -TimeoutSec 2 -MaximumRedirection 0
          if($checkpoint.fenced -eq $true -and $checkpoint.idle -eq $true -and
             $checkpoint.socketClosed -eq $true -and $checkpoint.active -eq 0) {
            Invoke-RestMethod -Uri "$uri/shutdown" -Method Post -UseBasicParsing -TimeoutSec 2 -MaximumRedirection 0 | Out-Null
            if($process.WaitForExit(3000)) {return 'graceful'}
            break
          }
        } catch { }
        Start-Sleep -Milliseconds 250
      }
    }
    if($process.HasExited) {return 'exited'}
    try {$process.Kill()} catch {if(-not $process.HasExited) {throw}}
    if(-not $process.WaitForExit(5000)) {throw 'Verified connector did not stop within the removal window.'}
    return 'forced-after-fence'
  } finally {$process.Dispose()}
}

function Invoke-MscqrUninstallPreflight {
  . (Join-Path $PSScriptRoot 'connector-upgrade-transaction.ps1')
  Get-MscqrUninstallSnapshot $live | Out-Null
  Assert-MscqrPlainPath $lifecycleRoot
  Assert-MscqrPlainPath $snapshotFile
  $environmentFile=Join-Path $live 'agent.env'
  $stateFile=Get-MscqrRemovalStateFile $environmentFile
  if($stateFile) {Assert-MscqrNoTemporaryMaintenanceHold $stateFile}
  Assert-MscqrPlainPath $runtime
  if(Test-Path -LiteralPath $runtime -PathType Leaf) {
    Assert-MscqrSignedFile $runtime (Get-FileHash -LiteralPath $runtime -Algorithm SHA256).Hash
  }
  Assert-MscqrPlainPath $wrapper
  if((Test-Path -LiteralPath $wrapper) -and
     (-not (Test-Path -LiteralPath $wrapper -PathType Leaf) -or -not (Get-Content -LiteralPath $wrapper -Raw).Contains($runtime))) {
    throw 'Startup wrapper does not target the verified connector.'
  }
  Assert-MscqrOwnedStartupLauncher $startup $wrapper
  $removeEmptyGeneratedEnv=-not $stateFile -and
    -not (Test-Path -LiteralPath $journalDirectory) -and
    -not (Test-Path -LiteralPath "$journalDirectory.completion-receipts-v1") -and
    (Test-MscqrEmptyGeneratedEnv $environmentFile)
  $preservedEnvironmentFile=if($removeEmptyGeneratedEnv){''}else{$environmentFile}
  $port=17866
  if(Test-Path -LiteralPath $environmentFile -PathType Leaf) {
    $settings=@([IO.File]::ReadAllLines($environmentFile) | Where-Object {$_ -match '(?i)^"?PRINT_AGENT_PORT"?='})
    if($settings.Count -eq 1 -and $settings[0].Substring($settings[0].IndexOf('=')+1).Trim('"') -match '^\d{1,5}$') {
      $port=[int]$Matches[0]
    }
  }
  $fencePath=if($stateFile){Get-MscqrRemovalFencePath $stateFile}else{''}
  $allowFenceRelease=$true
  if($fencePath -and (Test-Path -LiteralPath $fencePath)) {
    $allowFenceRelease=$false
    if(Test-Path -LiteralPath $snapshotFile -PathType Leaf) {
      $previous=Read-MscqrJson $snapshotFile
      $allowFenceRelease=$previous.allowFenceRelease -eq $true -and $previous.live -ieq $live -and
        $previous.fenceSha256 -ieq (Get-FileHash -LiteralPath $fencePath -Algorithm SHA256).Hash
    }
  }
  $shutdown=Stop-MscqrLocalRuntime $stateFile $port
  if($stateFile) {Enter-MscqrStoppedFence $stateFile}
  if($stateFile) {
    $fencePath=Get-MscqrRemovalFencePath $stateFile
    Assert-MscqrNoTemporaryMaintenanceHold $stateFile
  }
  if(@(Get-MscqrOwnedRuntime).Count) {throw 'Connector restarted before application removal.'}
  if($stateFile -and -not(Test-Path -LiteralPath $fencePath -PathType Leaf)) {
    throw 'Local maintenance fence was not retained after shutdown.'
  }
  # A graceful drain can legitimately write the last receipt or journal update.
  $after=@(Get-MscqrPreservedHashes $stateFile $preservedEnvironmentFile)
  [IO.Directory]::CreateDirectory($lifecycleRoot) | Out-Null
  [IO.File]::WriteAllText($snapshotFile,(@{files=$after;live=$live;wrapper=$wrapper;startup=$startup;shutdown=$shutdown;
    allowFenceRelease=($allowFenceRelease -and $shutdown -ne 'forced-after-fence');
    removedEmptyEnv=$removeEmptyGeneratedEnv;
    wrapperSha256=$(if(Test-Path -LiteralPath $wrapper -PathType Leaf){(Get-FileHash -LiteralPath $wrapper -Algorithm SHA256).Hash.ToLowerInvariant()}else{''});
    startupSha256=$(if(Test-Path -LiteralPath $startup -PathType Leaf){(Get-FileHash -LiteralPath $startup -Algorithm SHA256).Hash.ToLowerInvariant()}else{''});
    fenceSha256=$(if($stateFile){(Get-FileHash -LiteralPath $fencePath -Algorithm SHA256).Hash.ToLowerInvariant()}else{''})} | ConvertTo-Json -Depth 8),[Text.Encoding]::UTF8)
  if(Test-Path -LiteralPath $startup -PathType Leaf) {
    Assert-MscqrOwnedStartupLauncher $startup $wrapper
    Remove-Item -LiteralPath $startup -Force
  }
  if(@(Get-MscqrOwnedRuntime).Count) {throw 'Connector restarted before application removal.'}
  if(Test-Path -LiteralPath $wrapper -PathType Leaf) {
    Assert-MscqrPlainPath $wrapper
    if(-not (Get-Content -LiteralPath $wrapper -Raw).Contains($runtime)) {throw 'Startup wrapper changed before removal.'}
    Remove-Item -LiteralPath $wrapper -Force
  }
  $lock=Join-Path $live 'mscqr-local-print-agent.lock'
  Assert-MscqrPlainPath $lock
  if(Test-Path -LiteralPath $lock -PathType Leaf) {Remove-Item -LiteralPath $lock -Force}
  if($removeEmptyGeneratedEnv) {Remove-Item -LiteralPath $environmentFile -Force -ErrorAction Stop}
  Write-MscqrUninstallResult 'preflight' 'NONE' "Connector shutdown: $shutdown. Persistent state is retained. Accepted physical output may still complete." $false $false 'ready'
  return $shutdown
}

function Invoke-MscqrUninstallComplete {
  if(-not(Test-Path -LiteralPath $snapshotFile -PathType Leaf)) {throw 'Uninstall preservation record is missing.'}
  $snapshot=[IO.File]::ReadAllText($snapshotFile) | ConvertFrom-Json -ErrorAction Stop
  if([IO.Path]::GetFullPath([string]$snapshot.live).TrimEnd('\') -ine [IO.Path]::GetFullPath($live).TrimEnd('\') -or
     [IO.Path]::GetFullPath([string]$snapshot.startup) -ine [IO.Path]::GetFullPath($startup) -or
     [IO.Path]::GetFullPath([string]$snapshot.wrapper) -ine [IO.Path]::GetFullPath($wrapper)) {throw 'Uninstall preservation record does not match this installation.'}
  $registry='HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{D9B7502F-CB24-4A65-B84F-A5D9390C0D8A}_is1'
  if((Test-Path -LiteralPath $runtime) -or (Test-Path -LiteralPath $registry)) {
    throw 'Inno did not remove the owned executable and installation registration.'
  }
  if($snapshot.removedEmptyEnv -eq $true -and (Test-Path -LiteralPath (Join-Path $live 'agent.env'))) {
    throw 'Empty installer-generated configuration was not removed.'
  }
  foreach($record in @($snapshot.files)) {
    if(-not(Test-Path -LiteralPath $record.path -PathType Leaf) -or
       (Get-FileHash -LiteralPath $record.path -Algorithm SHA256).Hash -ine $record.sha256) {
      throw 'Retained connector identity, configuration or journal differs from its pre-removal hash.'
    }
  }
  foreach($owned in @(@{path=$startup;hash=$snapshot.startupSha256;target=$wrapper},
      @{path=$wrapper;hash=$snapshot.wrapperSha256;target=$runtime})) {
    if(-not(Test-Path -LiteralPath $owned.path)) {continue}
    if(-not(Test-Path -LiteralPath $owned.path -PathType Leaf) -or
       ((Get-Item -LiteralPath $owned.path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
       [string]::IsNullOrWhiteSpace([string]$owned.hash) -or
       (Get-FileHash -LiteralPath $owned.path -Algorithm SHA256).Hash -ine $owned.hash -or
       -not (Get-Content -LiteralPath $owned.path -Raw).Contains($owned.target)) {
      throw 'Owned startup file changed after uninstall preflight.'
    }
    Remove-Item -LiteralPath $owned.path -Force -ErrorAction Stop
  }
  if((Test-Path -LiteralPath $startup) -or (Test-Path -LiteralPath $wrapper)) {
    throw 'Owned startup files could not be removed.'
  }
  Write-MscqrUninstallResult 'complete' 'NONE' "Connector application removed after shutdown ($($snapshot.shutdown)). Persistent identity, configuration and journal retained. Accepted physical output may still complete." $false $false 'success'
}

if($MyInvocation.InvocationName -ne '.') {
  try {
    if($LiveDirectory -and [IO.Path]::GetFullPath($LiveDirectory).TrimEnd('\') -ine $live) {throw 'Uninstall directory does not match the per-user connector installation.'}
    if($Operation -eq 'Preflight') {
      if((Invoke-MscqrUninstallPreflight) -eq 'forced-after-fence') {exit 10}
    }
    else {Invoke-MscqrUninstallComplete}
    exit 0
  } catch {
    $stage=if($Operation -eq 'Preflight'){'preflight'}else{'complete'}
    $code=if($Operation -eq 'Preflight'){'UNINSTALL_PREFLIGHT_FAILED'}else{'UNINSTALL_COMPLETION_FAILED'}
    $usable=$Operation -eq 'Preflight' -and (Test-Path -LiteralPath $runtime)
    $message=if($Operation -eq 'Preflight') {
      'Connector removal stopped before deleting application files. Keep identity and journal evidence and inspect the local uninstall log.'
    } else {
      'Connector removal could not verify preserved state. Keep identity and journal evidence and inspect the local uninstall log.'
    }
    try {Write-MscqrUninstallResult $stage $code $message $usable $true 'failure'} catch {}
    Write-Error "$code`: $message"
    exit 1
  }
}
