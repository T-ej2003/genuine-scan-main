param(
  [ValidateSet('Acquire','Prepare','Activate','Commit','Recover','Classify','Repair')][string]$Operation,
  [string]$PayloadDirectory,
  [string]$InstallerFile,
  [string]$LiveDirectory,
  [string]$AuthorizationFile,
  [string]$TargetVersion
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\connector-upgrade-staging.ps1"
. "$PSScriptRoot\connector-upgrade-backup.ps1"
. "$PSScriptRoot\connector-upgrade-state.ps1"

function Assert-MscqrPlainPath([string]$Path) {
  $part = [IO.Path]::GetFullPath($Path)
  while ($part) {
    if ((Test-Path -LiteralPath $part) -and ((Get-Item -LiteralPath $part -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      throw 'Upgrade paths cannot contain reparse points.'
    }
    $parent = [IO.Directory]::GetParent($part)
    if ($null -eq $parent) { break }
    $part = $parent.FullName
  }
}
function Assert-MscqrPrivatePath([string]$Path) {
  Assert-MscqrPlainPath $Path
  $acl = Get-Acl -LiteralPath $Path
  $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  foreach ($rule in $acl.Access) {
    if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin @($sid,'S-1-5-18')) {
      throw 'Upgrade authorization and journal must be private to the current user and SYSTEM.'
    }
  }
}
function Read-MscqrJson([string]$Path) {
  Assert-MscqrPlainPath $Path
  try {return [IO.File]::ReadAllText($Path) | ConvertFrom-Json -ErrorAction Stop}
  catch {throw 'Connector authorization, journal or identity JSON could not be read. Inspect the protected file locally; its contents have not been logged.'}
}
function Read-MscqrAuthorization([string]$Path) {
  Assert-MscqrPrivatePath $Path
  return Read-MscqrJson $Path
}
function Protect-MscqrDirectory([string]$Path) {
  Assert-MscqrPlainPath $Path
  New-Item -ItemType Directory -Path $Path -ErrorAction Stop | Out-Null
  $acl = New-Object System.Security.AccessControl.DirectorySecurity
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User, (New-Object Security.Principal.SecurityIdentifier('S-1-5-18')))) {
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
  }
  Set-Acl -LiteralPath $Path -AclObject $acl
}
function Write-MscqrUpgradeFailure([string]$Phase,[string]$Live) {
  $root=Join-Path ([IO.Path]::GetDirectoryName($Live)) 'connector-upgrade'
  if(Test-Path -LiteralPath $root) {Assert-MscqrPrivatePath $root}
  else {Protect-MscqrDirectory $root}
  $log=Join-Path $root 'lifecycle.log'
  $errorId='CONNECTOR_UPGRADE_'+$Phase.ToUpperInvariant()+'_FAILED'
  $record=[ordered]@{operation=if($Phase -eq 'Classify'){'install-classification'}else{'upgrade'};
    stage=$Phase;errorId=$errorId;message='Connector lifecycle operation stopped. Preserve identity and journal evidence; review the local transaction journal before retrying.';
    logPath=$log;previousInstallationUsable=($Phase -in @('Classify','Acquire','Prepare'));
    manualInterventionRequired=($Phase -notin @('Classify','Acquire'));
    timestamp=[DateTime]::UtcNow.ToString('o');outcome='failure'}
  [IO.File]::WriteAllText((Join-Path $root 'lifecycle-result.json'),($record | ConvertTo-Json -Depth 4),[Text.Encoding]::UTF8)
  [IO.File]::AppendAllText($log,"$($record.timestamp) $Phase $errorId failure`r`n",[Text.Encoding]::UTF8)
}
function Assert-MscqrSignedFile([string]$Path, [string]$Sha256) {
  Assert-MscqrPlainPath $Path
  $signature = Get-AuthenticodeSignature -LiteralPath $Path
  if ($signature.Status -ne 'Valid' -or -not $signature.TimeStamperCertificate -or
      $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -cne 'L&D Health Ltd' -or
      (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $Sha256) { throw 'Upgrade executable signature, publisher, timestamp or hash is invalid.' }
}
function Get-MscqrRuntimeProcesses {
  Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {
    $_.Name -in @('mscqr-local-print-agent.exe','local-print-agent.exe','mscqr-print-agent.exe') -or
    ($_.Name -ieq 'node.exe' -and $_.CommandLine -match 'local-print-agent')
  }
}
function Get-MscqrRuntimeVersion([string]$Runtime) {
  $value = (& $Runtime --version | Out-String).Trim()
  if ($LASTEXITCODE -ne 0) { throw 'Runtime version command failed.' }
  return $value
}
function Assert-MscqrStoppedInstallation {
  if (@(Get-MscqrRuntimeProcesses).Count -ne 0 -or
      @(Get-NetTCPConnection -LocalPort 17866 -State Listen -ErrorAction SilentlyContinue).Count -ne 0) {
    throw 'Offline upgrade requires the installed connector and its local listener to be stopped.'
  }
}
function Get-MscqrInstalledVersion([string]$Live,[string]$Runtime,[string]$ExpectedVersion,[string]$ExpectedSha256) {
  $versions=@(Get-MscqrUninstallSnapshot $Live | Where-Object name -eq 'DisplayVersion')
  Assert-MscqrSignedFile $Runtime $ExpectedSha256
  # --version exits before connector startup, lock acquisition or print workers.
  $oldAgentVersion=$env:PRINT_AGENT_VERSION;$oldBuildVersion=$env:PRINT_AGENT_BUILD_VERSION
  try {
    $env:PRINT_AGENT_VERSION='';$env:PRINT_AGENT_BUILD_VERSION=''
    $binaryVersion=Get-MscqrRuntimeVersion $Runtime
  } finally {
    $env:PRINT_AGENT_VERSION=$oldAgentVersion;$env:PRINT_AGENT_BUILD_VERSION=$oldBuildVersion
  }
  if ($versions.Count -ne 1 -or $versions[0].value -cne $ExpectedVersion -or
      $binaryVersion -cne $ExpectedVersion) {
    throw 'Installed connector executable and AppId version do not match the certified source.'
  }
  return $ExpectedVersion
}
function Get-MscqrCertifiedSource([Uri]$Authority,[string]$TargetVersion,[string]$InstallerSha256,[string]$Runtime,[string]$Live,[string]$AgentId,[string]$DeviceFingerprint) {
  $manifest=Invoke-RestMethod -Uri ($Authority.GetLeftPart([UriPartial]::Authority)+'/api/public/connector/releases') -TimeoutSec 20 -MaximumRedirection 0
  $releases=@($manifest.data.releases | Where-Object version -ceq $TargetVersion)
  if($manifest.success -ne $true -or $releases.Count -ne 1) {throw 'Target release is unavailable.'}
  $digest=(Get-FileHash -LiteralPath $Runtime -Algorithm SHA256).Hash.ToLowerInvariant()
  if($releases[0].platforms.windows.installationScope -cne 'certified-upgrade') {
    if($releases[0].publishedAt -ne $null -or $releases[0].productionSignedAvailable -eq $true -or
       $null -ne $releases[0].platforms.windows) {throw 'Target release is not an unpublished certification candidate.'}
    Assert-MscqrSignedFile $Runtime $digest
    $oldAgentVersion=$env:PRINT_AGENT_VERSION;$oldBuildVersion=$env:PRINT_AGENT_BUILD_VERSION
    try {
      $env:PRINT_AGENT_VERSION='';$env:PRINT_AGENT_BUILD_VERSION=''
      $sourceVersion=Get-MscqrRuntimeVersion $Runtime
    } finally {
      $env:PRINT_AGENT_VERSION=$oldAgentVersion;$env:PRINT_AGENT_BUILD_VERSION=$oldBuildVersion
    }
    if($sourceVersion -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?$' -or
       [version]$sourceVersion -ge [version]$TargetVersion) {throw 'Installed executable is not an older signed connector.'}
    $sourceVersion=Get-MscqrInstalledVersion $Live $Runtime $sourceVersion $digest
    $body=@{agentId=$AgentId;deviceFingerprint=$DeviceFingerprint;sourceVersion=$sourceVersion;
      sourceSha256=$digest;targetVersion=$TargetVersion;installerSha256=$InstallerSha256}|ConvertTo-Json -Compress
    $reply=Invoke-RestMethod -Uri ($Authority.GetLeftPart([UriPartial]::Authority)+'/api/connector-upgrade/certification-preflight') -Method Post -Body $body -ContentType 'application/json' -TimeoutSec 20 -MaximumRedirection 0
    if($reply.success -ne $true) {throw 'Controlled upgrade certification is unavailable.'}
    return $sourceVersion
  }
  if($releases[0].productionSignedAvailable -ne $true -or
     $releases[0].platforms.windows.sha256 -cne $InstallerSha256) {
    throw 'Target installer is not the certified upgrade release.'
  }
  $sources=@($releases[0].platforms.windows.certifiedUpgradeSources | Where-Object runtimeSha256 -ceq $digest)
  if($sources.Count -ne 1 -or $sources[0].version -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?$') {
    throw 'Installed executable does not match a certified offline upgrade source.'
  }
  if([version]$sources[0].version -ge [version]$TargetVersion) {
    throw 'Installed connector is already current or newer than this installer.'
  }
  Get-MscqrInstalledVersion $Live $Runtime ([string]$sources[0].version) $digest
}
function Start-MscqrOfflineBridge([string]$Candidate,[string]$StateFile,[string]$SourceVersion) {
  Assert-MscqrStoppedInstallation
  $marker=Join-Path ([IO.Path]::GetDirectoryName($StateFile)) 'maintenance-fence.json'
  Assert-MscqrPlainPath $marker
  if(Test-Path -LiteralPath $marker) {
    if((Read-MscqrJson $marker).state -cne 'FENCED') {throw 'Existing maintenance fence is invalid.'}
  } else {
    $file=[IO.File]::Open($marker,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {
      $bytes=[Text.Encoding]::UTF8.GetBytes((@{version=1;state='FENCED';createdAt=[DateTime]::UtcNow.ToString('o')}|ConvertTo-Json -Compress))
      $file.Write($bytes,0,$bytes.Length);$file.Flush($true)
    } finally {$file.Dispose()}
    $acl=New-Object System.Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true,$false)
    foreach($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User,(New-Object Security.Principal.SecurityIdentifier('S-1-5-18')))) {
      $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','Allow')))
    }
    Set-Acl -LiteralPath $marker -AclObject $acl
  }
  Assert-MscqrPrivatePath $marker
  $oldState=$env:PRINT_AGENT_STATE_FILE;$oldVersion=$env:MSCQR_OFFLINE_SOURCE_VERSION
  $oldAgentVersion=$env:PRINT_AGENT_VERSION;$oldBuildVersion=$env:PRINT_AGENT_BUILD_VERSION
  $oldHost=$env:PRINT_AGENT_HOST;$oldPort=$env:PRINT_AGENT_PORT
  try {
    $env:PRINT_AGENT_STATE_FILE=$StateFile;$env:MSCQR_OFFLINE_SOURCE_VERSION=$SourceVersion
    $env:PRINT_AGENT_VERSION='';$env:PRINT_AGENT_BUILD_VERSION=''
    $env:PRINT_AGENT_HOST='127.0.0.1';$env:PRINT_AGENT_PORT='17866'
    $process=Start-Process -FilePath $Candidate -ArgumentList '--offline-existing-install' -PassThru -WindowStyle Hidden
  } finally {
    $env:PRINT_AGENT_STATE_FILE=$oldState;$env:MSCQR_OFFLINE_SOURCE_VERSION=$oldVersion
    $env:PRINT_AGENT_VERSION=$oldAgentVersion;$env:PRINT_AGENT_BUILD_VERSION=$oldBuildVersion
    $env:PRINT_AGENT_HOST=$oldHost;$env:PRINT_AGENT_PORT=$oldPort
  }
  try {
  for($attempt=0;$attempt -lt 30;$attempt++) {
    if($process.HasExited) {throw 'The offline authorization bridge exited before verification.'}
    $listeners=@(Get-NetTCPConnection -LocalPort 17866 -State Listen -ErrorAction SilentlyContinue)
    if($listeners.Count -eq 1 -and $listeners[0].OwningProcess -eq $process.Id -and
       $listeners[0].LocalAddress -in @('127.0.0.1','::1')) {
      $status=Invoke-RestMethod -Uri 'http://127.0.0.1:17866/status' -TimeoutSec 5
      $identity=Read-MscqrJson $StateFile
      if($status.buildVersion -cne $SourceVersion -or $status.agentId -cne $identity.agentId -or
         $status.deviceFingerprint -cne $identity.deviceFingerprint -or
         $status.selectedPrinterId -cne $identity.selectedPrinterId -or
         [string]::IsNullOrWhiteSpace($status.protocolVersion)) {throw 'Offline device identity or printer differs from installed state.'}
      return [pscustomobject]@{process=$process;status=$status}
    }
    Start-Sleep -Milliseconds 500
  }
  throw 'Offline authorization bridge did not bind the expected local listener.'
  } catch {
    if(-not $process.HasExited) {$process.Kill();$process.WaitForExit()}
    throw
  }
}
function Stop-MscqrOfflineBridge($Bridge) {
  if($null -eq $Bridge) {return}
  if(-not $Bridge.process.HasExited) {
    $listeners=@(Get-NetTCPConnection -LocalPort 17866 -State Listen -ErrorAction Stop)
    if($listeners.Count -ne 1 -or $listeners[0].OwningProcess -ne $Bridge.process.Id) {
      throw 'Offline bridge listener ownership changed; refusing installer continuation.'
    }
    $reply=Invoke-RestMethod -Uri 'http://127.0.0.1:17866/maintenance/shutdown' -Method Post -TimeoutSec 5
    if($reply.success -ne $true -or -not $Bridge.process.WaitForExit(15000)) {throw 'Offline authorization bridge did not stop.'}
  }
  Assert-MscqrStoppedInstallation
}
function Assert-MscqrExistingIdentity([string]$Candidate,[string]$StateFile,$Binding) {
  $previous=$env:PRINT_AGENT_STATE_FILE
  try {
    $env:PRINT_AGENT_STATE_FILE=$StateFile
    $result=(& $Candidate --validate-state | Out-String) | ConvertFrom-Json
    if($LASTEXITCODE -ne 0 -or -not $result.ok -or $result.agentId -cne $Binding.agentId -or
        $result.deviceFingerprint -cne $Binding.deviceFingerprint -or $result.publicKeySha256 -cne $Binding.publicKeySha256) {throw 'Cryptographic identity differs from backend registration.'}
  } finally {$env:PRINT_AGENT_STATE_FILE=$previous}
}
function Get-MscqrSetupFiles {
  return [ordered]@{ setupScript='install-startup-task.ps1';uninstallScript='uninstall-startup-task.ps1';installCommand='Install Connector.cmd';uninstallCommand='Uninstall Connector.cmd' }
}
function Get-MscqrPayloadDigest([string]$Payload) {
  $lines=@(foreach($name in (Get-MscqrSetupFiles).Values | Sort-Object) {
    $file=Join-Path $Payload $name
    Assert-MscqrPlainPath $file
    "$name|$((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant())`n"
  }) -join ''
  $sha=[Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($lines)))).Replace('-','').ToLowerInvariant() } finally {$sha.Dispose()}
}
function Stage-MscqrUpgradeWrapper($Journal, [string]$StageDirectory) {
  # Extract only the renderer from the already hash-verified signed setup payload.
  $setup = Join-Path $StageDirectory 'install-startup-task.ps1'
  $parseErrors = $null
  $tree = [System.Management.Automation.Language.Parser]::ParseFile($setup,[ref]$null,[ref]$parseErrors)
  $renderer = @($tree.FindAll({param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-WrapperBody'
  },$false))
  if ($parseErrors.Count -or $renderer.Count -ne 1) { throw 'Target startup wrapper renderer is missing or invalid.' }
  . ([scriptblock]::Create($renderer[0].Extent.Text))
  $bin = [IO.Path]::GetDirectoryName($Journal.runtime)
  $logDir = Join-Path ([IO.Path]::GetDirectoryName($bin)) 'logs'
  # Escape literal percent characters in Windows paths for batch expansion.
  $content = Get-WrapperBody -ExecutableCommand ('"' + $Journal.runtime.Replace('%','%%') + '"') `
    -WorkingDirectory $bin.Replace('%','%%') -AgentVersion $Journal.expectedVersion -PinVersion `
    -EnvironmentPath $Journal.environmentFile.Replace('%','%%') -LauncherPath $Journal.startup.Replace('%','%%') `
    -AgentLogDirectory $logDir.Replace('%','%%') -AppOrigin '__MSCQR_WINDOWS_WRAPPER_UI_ORIGIN__'
  $staged = Join-Path $StageDirectory 'start-local-print-agent.cmd'
  Assert-MscqrPlainPath $staged
  [IO.File]::WriteAllText($staged, $content + "`r`n", [Text.Encoding]::ASCII)
  $Journal.targetWrapperSha256 = (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash
}

function Assert-MscqrTargetWrapper($Journal, [string]$Path) {
  Assert-MscqrPlainPath $Path
  if ($Journal.targetWrapperSha256 -notmatch '^[a-fA-F0-9]{64}$' -or
      (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $Journal.targetWrapperSha256) {
    throw 'Target startup wrapper hash mismatch.'
  }
}

function Assert-MscqrBackupBindings($Journal) {
  $stateSource=@($Journal.stateDiscovery.candidates | Where-Object {$_.path -ieq $Journal.stateFile})
  if($stateSource.Count -ne 1 -or $stateSource[0].ownerSid -notin @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value,'S-1-5-18') -or
      @($Journal.records | Where-Object {$_.name -ceq 'state' -and $_.ownerSid -ceq $stateSource[0].ownerSid}).Count -ne 1 -or
      (Get-MscqrStateDiscoveryDigest $Journal.stateDiscovery.candidates) -cne $Journal.binding.stateDiscoverySha256) {throw 'Backup state owner differs from authenticated discovery.'}
  $expected=@{runtime=@($Journal.runtime,$Journal.binding.sourceSha256);environment=@($Journal.environmentFile,$Journal.binding.configurationSha256);state=@($Journal.stateFile,$Journal.binding.stateSha256);startup=@($Journal.startup,$Journal.binding.startupSha256);wrapper=@($Journal.wrapper,$Journal.binding.wrapperSha256)}
  $live=[IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($Journal.runtime))
  $expected.uninstaller=@((Join-Path $live 'unins000.exe'),$Journal.binding.uninstallerSha256)
  $expected.uninstallData=@((Join-Path $live 'unins000.dat'),$Journal.binding.uninstallDataSha256)
  $names=@($expected.Keys)+@((Get-MscqrSetupFiles).Keys)
  if($Journal.records.Count -ne $names.Count -or @($Journal.records.name | Select-Object -Unique).Count -ne $names.Count -or
      @($Journal.records | Where-Object {$_.name -notin $names}).Count) {throw 'Unexpected or duplicate backup manifest records.'}
  if((Get-MscqrUninstallDigest $Journal.uninstall) -cne $Journal.binding.uninstallRegistrationSha256) {throw 'Uninstall backup differs from authenticated binding.'}
  foreach($name in $expected.Keys) {
    $records=@($Journal.records | Where-Object {$_.name -ceq $name})
    if($records.Count -ne 1 -or $records[0].original -ine $expected[$name][0] -or $records[0].sha256 -ine $expected[$name][1]) {throw 'Backup manifest differs from authenticated binding.'}
  }
  $lines=@(foreach($name in (Get-MscqrSetupFiles).Keys | Sort-Object {(Get-MscqrSetupFiles)[$_]}) {
    $record=@($Journal.records | Where-Object {$_.name -ceq $name})
    if($record.Count -ne 1 -or $record[0].original -ine (Join-Path ([IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($Journal.runtime))) (Get-MscqrSetupFiles)[$name])) {throw 'Invalid setup backup ownership.'}
    "$((Get-MscqrSetupFiles)[$name])|$($record[0].sha256.ToLowerInvariant())`n"
  }) -join ''
  $sha=[Security.Cryptography.SHA256]::Create()
  try {$digest=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($lines)))).Replace('-','').ToLowerInvariant()} finally {$sha.Dispose()}
  if($digest -cne $Journal.binding.sourcePayloadSha256) {throw 'Previous setup payload backup differs from authenticated binding.'}
}
function Get-MscqrUninstallSnapshot([string]$Live) {
  $path='HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{D9B7502F-CB24-4A65-B84F-A5D9390C0D8A}_is1'
  $matches=@(foreach ($root in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
    if(Test-Path -LiteralPath $root) {Get-ChildItem -LiteralPath $root | Where-Object {
      $name=[string]$_.GetValue('DisplayName')
      $name -ceq 'MSCQR Connector' -or $name -clike 'MSCQR Connector version *' -or
      ([string]$_.Name).EndsWith('\{D9B7502F-CB24-4A65-B84F-A5D9390C0D8A}_is1',[StringComparison]::OrdinalIgnoreCase)
    }}
  })
  if($matches.Count -ne 1 -or -not (Test-Path -LiteralPath $path)) {throw 'Expected exactly one owned uninstall entry.'}
  $key=Get-Item -LiteralPath $path
  $version=[string]$key.GetValue('DisplayVersion')
  $name=[string]$key.GetValue('DisplayName')
  if($matches[0].Name -ine $key.Name -or
     ($name -cne 'MSCQR Connector' -and
      ($version -cnotmatch '^\d+\.\d+\.\d+(?:\.\d+)?$' -or $name -cne "MSCQR Connector version $version"))) {
    throw 'Uninstall registration ownership mismatch.'
  }
  if([IO.Path]::GetFullPath([string]$key.GetValue('InstallLocation')).TrimEnd('\') -ine $Live) {throw 'Uninstall registration ownership mismatch.'}
  $uninstaller=Join-Path $Live 'unins000.exe'
  if([string]$key.GetValue('UninstallString') -notin @($uninstaller,('"'+$uninstaller+'"'))) {throw 'Uninstall command does not target the canonical owned uninstaller.'}
  return @($key.GetValueNames() | ForEach-Object { [pscustomobject]@{name=$_;kind=$key.GetValueKind($_).ToString();value=$key.GetValue($_,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)} })
}
function Restore-MscqrUninstallSnapshot($Snapshot) {
  $subkey='Software\Microsoft\Windows\CurrentVersion\Uninstall\{D9B7502F-CB24-4A65-B84F-A5D9390C0D8A}_is1'
  $path='HKCU:\'+$subkey
  if(-not (Test-Path -LiteralPath $path)) {New-Item -Path $path -Force | Out-Null}
  # Get-Item returns a read-only RegistryKey even when this user may modify the registration.
  $key=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($subkey,$true)
  if(-not $key){throw 'Owned uninstall registration could not be opened for restoration.'}
  try {
    foreach($name in $key.GetValueNames()) {if($name -notin @($Snapshot.name)){$key.DeleteValue($name)}}
    foreach($record in $Snapshot) {
      $kind=[Microsoft.Win32.RegistryValueKind]$record.kind
      $value=$record.value
      if($kind -in @([Microsoft.Win32.RegistryValueKind]::Binary,[Microsoft.Win32.RegistryValueKind]::None)){$value=[byte[]]@($value)}
      elseif($kind -eq [Microsoft.Win32.RegistryValueKind]::MultiString){$value=[string[]]@($value)}
      $key.SetValue([string]$record.name,$value,$kind)
    }
  } finally {$key.Dispose()}
}
function Get-MscqrUninstallDigest($Snapshot) {
  $json=ConvertTo-Json -InputObject @($Snapshot | Sort-Object name) -Depth 20 -Compress
  $sha=[Security.Cryptography.SHA256]::Create()
  try {return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($json)))).Replace('-','').ToLowerInvariant()} finally {$sha.Dispose()}
}
function Acquire-MscqrUpgradeAuthorization([string]$Live,[string]$Payload,[string]$Installer,[string]$AuthFile,[string]$Version) {
  $candidate=Join-Path $Payload 'bin\mscqr-local-print-agent.exe'
  $runtime=Join-Path $Live 'bin\mscqr-local-print-agent.exe'
  $discovery=Resolve-MscqrUpgradeState $env:USERPROFILE $Live $candidate
  $stateFile=$discovery.selectedPath
  $identity=Read-MscqrJson $stateFile
  $evidence=Get-MscqrIdentityEvidence $candidate $stateFile
  $offline=@(Get-MscqrRuntimeProcesses).Count -eq 0
  if($offline -and $stateFile -ine [IO.Path]::GetFullPath((Join-Path $env:USERPROFILE '.mscqr\local-print-agent-state.json')) -and
     -not([IO.File]::ReadAllText((Join-Path $Live 'agent.env')) -match '(?im)^\s*"?PRINT_AGENT_STATE_FILE"?=')) {
    throw 'Legacy connector identity path is not bound to persistent startup configuration.'
  }
  $authority=[Uri]$identity.backendUrl
  if($authority.Scheme -cne 'https' -or $authority.UserInfo -or $authority.Query -or $authority.Fragment -or
     $authority.GetLeftPart([UriPartial]::Authority) -cne '__MSCQR_MAINTENANCE_API_ORIGIN__') {throw 'Connector backend does not match the signed maintenance authority.'}
  $installerSha256=(Get-FileHash -LiteralPath $Installer -Algorithm SHA256).Hash.ToLowerInvariant()
  $sourceVersion=Get-MscqrCertifiedSource $authority $Version $installerSha256 $runtime $Live $identity.agentId $identity.deviceFingerprint
  $startup=Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\MSCQR Connector.vbs'
  $bridge=$null
  if($offline) {
    Assert-MscqrSignedFile $Installer (Get-FileHash -LiteralPath $Installer -Algorithm SHA256).Hash
    Assert-MscqrSignedFile $candidate (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash
    Assert-MscqrSignedFile $runtime (Get-FileHash -LiteralPath $runtime -Algorithm SHA256).Hash
    $bridge=Start-MscqrOfflineBridge $candidate $stateFile $sourceVersion
  }
  try {
  $status=if($offline){$bridge.status}else{Assert-MscqrRuntime $runtime $sourceVersion $stateFile $startup (Get-FileHash -LiteralPath $startup -Algorithm SHA256).Hash}
  $binding=[ordered]@{
    agentId=[string]$identity.agentId; deviceFingerprint=[string]$identity.deviceFingerprint
    upgradeMode=$(if($offline){'OFFLINE_EXISTING_INSTALL'}else{'LIVE_MAINTENANCE'})
    sourceVersion=$sourceVersion; targetVersion=$Version; statePath=$stateFile
    protocolVersion=[string]$status.protocolVersion; publicKeySha256=[string]$evidence.publicKeySha256
    sourceSha256=(Get-FileHash -LiteralPath $runtime -Algorithm SHA256).Hash.ToLowerInvariant()
    targetSha256=(Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
    installerSha256=$installerSha256
    stateSha256=(Get-FileHash -LiteralPath $stateFile -Algorithm SHA256).Hash.ToLowerInvariant()
    stateDiscoverySha256=$discovery.sha256
    configurationSha256=(Get-FileHash -LiteralPath (Join-Path $Live 'agent.env') -Algorithm SHA256).Hash.ToLowerInvariant()
    startupSha256=(Get-FileHash -LiteralPath $startup -Algorithm SHA256).Hash.ToLowerInvariant()
    wrapperSha256=(Get-FileHash -LiteralPath (Join-Path $Live 'bin\start-local-print-agent.cmd') -Algorithm SHA256).Hash.ToLowerInvariant()
    payloadSha256=(Get-MscqrPayloadDigest $Payload); sourcePayloadSha256=(Get-MscqrPayloadDigest $Live)
    uninstallerSha256=(Get-FileHash -LiteralPath (Join-Path $Live 'unins000.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
    uninstallDataSha256=(Get-FileHash -LiteralPath (Join-Path $Live 'unins000.dat') -Algorithm SHA256).Hash.ToLowerInvariant()
    uninstallRegistrationSha256=(Get-MscqrUninstallDigest (Get-MscqrUninstallSnapshot $Live))
  }
  if([version]$Version -le [version]$sourceVersion -or $binding.agentId -cne $status.agentId -or
     $binding.deviceFingerprint -cne $status.deviceFingerprint) {throw 'Existing connector version or identity is incompatible with this upgrade.'}
  Assert-MscqrSignedFile $Installer $binding.installerSha256
  Assert-MscqrSignedFile $candidate $binding.targetSha256
  Assert-MscqrSignedFile $runtime $binding.sourceSha256
  $pairingId=[guid]::NewGuid().ToString()
  $secretBytes=New-Object byte[] 32
  [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($secretBytes)
  $secret=([BitConverter]::ToString($secretBytes)).Replace('-','').ToLowerInvariant()
  $base=$authority.GetLeftPart([UriPartial]::Authority)
  $request=@{pairingId=$pairingId;secret=$secret;binding=$binding}|ConvertTo-Json -Depth 20 -Compress
  $created=Invoke-RestMethod -Uri "$base/api/connector-upgrade/pairing" -Method Post -Body $request -ContentType 'application/json' -TimeoutSec 20 -MaximumRedirection 0
  if($created.success -isnot [bool] -or -not $created.success -or $created.pairingId -cne $pairingId) {throw 'Upgrade pairing was not accepted.'}
  Start-Process -FilePath ('__MSCQR_WEB_APP_BASE_URL__/connector-download?upgradePairing='+$pairingId) | Out-Null
  $reply=$null
  for($index=0;$index -lt 30;$index++) {
    Start-Sleep -Seconds 30
    $response=Invoke-WebRequest -Uri "$base/api/connector-upgrade/pairing/poll" -UseBasicParsing -Method Post -Body (@{pairingId=$pairingId;secret=$secret}|ConvertTo-Json -Compress) -ContentType 'application/json' -TimeoutSec 20 -MaximumRedirection 0
    if($response.StatusCode -eq 202) {continue}
    if($response.StatusCode -ne 200) {throw 'Upgrade authorization pairing was rejected.'}
    $reply=$response.Content | ConvertFrom-Json -ErrorAction Stop
    break
  }
  if(-not $reply -or $reply.success -isnot [bool] -or -not $reply.success -or $reply.token -notmatch '^[a-f0-9]{64}$') {throw 'Upgrade authorization was not received.'}
  foreach($key in $binding.Keys) {if($reply.binding.$key -cne $binding[$key]) {throw 'Upgrade authorization does not match the installed connector.'}}
  $root=[IO.Path]::GetDirectoryName($AuthFile)
  if(-not(Test-Path -LiteralPath $root)) {Protect-MscqrDirectory $root}
  Assert-MscqrPrivatePath $root
  $document=@{endpoint="$base/api/connector-upgrade/handoff";token=$reply.token;binding=$reply.binding}|ConvertTo-Json -Depth 20
  $next="$AuthFile.$([guid]::NewGuid().ToString('N')).next"
  [IO.File]::WriteAllText($next,$document,[Text.Encoding]::UTF8)
  Assert-MscqrPrivatePath $next
  if(Test-Path -LiteralPath $AuthFile) {[IO.File]::Replace($next,$AuthFile,"$AuthFile.previous")}
  else {[IO.File]::Move($next,$AuthFile)}
  Assert-MscqrPrivatePath $AuthFile
  } finally {Stop-MscqrOfflineBridge $bridge}
}
function Assert-MscqrRuntime([string]$Runtime, [string]$Version, [string]$StateFile, [string]$Startup, [string]$StartupHash) {
  $processes = @(Get-MscqrRuntimeProcesses)
  if ($processes.Count -ne 1 -or [IO.Path]::GetFullPath([string]$processes[0].ExecutablePath) -ine $Runtime) { throw 'Expected exactly one canonical connector process.' }
  $listeners=@(Get-NetTCPConnection -LocalPort 17866 -State Listen -ErrorAction Stop)
  if(@($listeners.OwningProcess | Select-Object -Unique).Count -ne 1 -or $listeners[0].OwningProcess -ne $processes[0].ProcessId -or
      @($listeners | Where-Object {$_.LocalAddress -notin @('127.0.0.1','::1')}).Count) {throw 'Local health endpoint is not owned exclusively by the intended connector.'}
  if ((Get-FileHash -LiteralPath $Startup -Algorithm SHA256).Hash -ine $StartupHash) { throw 'Startup registration changed.' }
  $identity = Read-MscqrJson $StateFile
  $status = Invoke-RestMethod -Uri 'http://127.0.0.1:17866/status?upgrade=1' -TimeoutSec 5 -ErrorAction Stop
  if ($status.buildVersion -cne $Version -or $status.agentId -cne $identity.agentId -or
      $status.deviceFingerprint -cne $identity.deviceFingerprint -or
      $status.selectedPrinterId -cne $identity.selectedPrinterId -or [string]::IsNullOrWhiteSpace($status.protocolVersion)) { throw 'Runtime health, version, identity, printer or protocol verification failed.' }
  return $status
}
function Write-MscqrTransaction([string]$Path, $Journal, [string]$Phase) {
  $Journal.phase = $Phase
  $Journal.updatedAt = [DateTime]::UtcNow.ToString('o')
  $bytes = [Text.Encoding]::UTF8.GetBytes(($Journal | ConvertTo-Json -Depth 30))
  Assert-MscqrPlainPath $Path
  Assert-MscqrPlainPath "$Path.previous"
  $temp = "$Path.$([guid]::NewGuid().ToString('N')).next"
  $stream = New-Object IO.FileStream($temp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
  if (Test-Path -LiteralPath $Path) { [IO.File]::Replace($temp,$Path,"$Path.previous") } else { [IO.File]::Move($temp,$Path) }
}
function Invoke-MscqrMaintenance($Auth, [string]$Action, $Binding) {
  $uri = [Uri]$Auth.endpoint
  if ($uri.Scheme -cne 'https' -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or
      $uri.GetLeftPart([UriPartial]::Authority) -cne '__MSCQR_MAINTENANCE_API_ORIGIN__' -or
      $uri.AbsolutePath -cne '/api/connector-upgrade/handoff') { throw 'Invalid authenticated maintenance endpoint.' }
  if ($Auth.headers -and @($Auth.headers.PSObject.Properties).Count) { throw 'Handoff cannot carry browser credentials.' }
  # TLS authentication is required, redirects are prohibited, and no credential
  # or bearer authorization is written into the transaction journal or logs.
  $body = @{ action=$Action; token=$Auth.token; binding=$Binding } | ConvertTo-Json -Depth 20
  $reply = Invoke-RestMethod -Uri $uri -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 20 -MaximumRedirection 0
  if ($reply.success -isnot [bool] -or -not $reply.success -or $reply.data.authorized -isnot [bool] -or -not $reply.data.authorized -or
      $reply.data.dispatchFenced -isnot [bool] -or -not $reply.data.dispatchFenced -or
      @($reply.data.binding.PSObject.Properties).Count -ne @($Binding.PSObject.Properties).Count) { throw 'Backend maintenance authorization was not verified.' }
  foreach ($property in $Binding.PSObject.Properties) {
    if ($reply.data.binding.($property.Name) -cne $property.Value) { throw 'Backend maintenance binding mismatch.' }
  }
}
function Wait-MscqrBackendRelease($Auth,$Binding,[int]$Attempts=8) {
  $uri=[Uri]$Auth.endpoint
  if($uri.Scheme -cne 'https' -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or
     $uri.GetLeftPart([UriPartial]::Authority) -cne '__MSCQR_MAINTENANCE_API_ORIGIN__' -or
     $uri.AbsolutePath -cne '/api/connector-upgrade/handoff') {throw 'Invalid maintenance release endpoint.'}
  $body=@{action='release-status';token=$Auth.token;binding=$Binding}|ConvertTo-Json -Depth 20
  for($index=0;$index -lt $Attempts;$index++) {
    try {
      $reply=Invoke-RestMethod -Uri $uri -Method Post -Body $body -ContentType 'application/json' -TimeoutSec 10 -MaximumRedirection 0
      if($reply.success -eq $true -and $reply.data.released -eq $true -and
         $reply.data.dispatchFenced -eq $false -and
         @($reply.data.binding.PSObject.Properties).Count -eq @($Binding.PSObject.Properties).Count) {
        $matches=$true
        foreach($property in $Binding.PSObject.Properties) {
          if($reply.data.binding.($property.Name) -cne $property.Value) {$matches=$false;break}
        }
        if($matches) {return $true}
      }
    } catch { }
    if($index -lt $Attempts-1) {Start-Sleep -Seconds 15}
  }
  return $false
}
function Stop-MscqrVerifiedRuntime([string]$Runtime, [string]$Hash) {
  Assert-MscqrSignedFile $Runtime $Hash
  $processes = @(Get-MscqrRuntimeProcesses)
  if ($processes.Count -gt 1) { throw 'Multiple connector processes; refusing shutdown.' }
  if ($processes.Count -eq 1) {
    if ([IO.Path]::GetFullPath([string]$processes[0].ExecutablePath) -ine $Runtime) { throw 'Unexpected connector path; refusing shutdown.' }
    # Backend authorization is checked before this call. The process-owned
    # checkpoint must also show that local work drained and acquisition stopped.
    $listeners=@(Get-NetTCPConnection -LocalPort 17866 -State Listen -ErrorAction Stop)
    if ($listeners.Count -eq 0 -or @($listeners | Where-Object { $_.OwningProcess -ne $processes[0].ProcessId -or
          $_.LocalAddress -notin @('127.0.0.1','::1') }).Count) { throw 'Connector checkpoint listener ownership is unverified.' }
    $shutdownRoute=Invoke-WebRequest -Uri 'http://127.0.0.1:17866/maintenance/shutdown' -UseBasicParsing -Method Options -TimeoutSec 5 -MaximumRedirection 0 -ErrorAction Stop
    if ($shutdownRoute.StatusCode -ne 200 -or [string]$shutdownRoute.Headers['Allow'] -notmatch '(^|,\s*)POST($|,)') {
      throw 'Installed connector does not support verified maintenance shutdown.'
    }
    $fence=Invoke-RestMethod -Uri 'http://127.0.0.1:17866/maintenance/fence' -Method Post -TimeoutSec 5 -ErrorAction Stop
    if ($fence.success -isnot [bool] -or -not $fence.success) { throw 'Connector did not persist its maintenance fence.' }
    $drained=$false
    for ($attempt=0; $attempt -lt 30; $attempt++) {
      $listeners=@(Get-NetTCPConnection -LocalPort 17866 -State Listen -ErrorAction Stop)
      if ($listeners.Count -eq 0 -or @($listeners | Where-Object { $_.OwningProcess -ne $processes[0].ProcessId -or
            $_.LocalAddress -notin @('127.0.0.1','::1') }).Count) { throw 'Connector checkpoint listener ownership is unverified.' }
      $checkpoint=Invoke-RestMethod -Uri 'http://127.0.0.1:17866/maintenance/checkpoint' -TimeoutSec 5 -ErrorAction Stop
      if ($checkpoint.fenced -isnot [bool] -or -not $checkpoint.fenced -or
          $checkpoint.idle -isnot [bool] -or $checkpoint.socketClosed -isnot [bool] -or
          $null -eq $checkpoint.active) { throw 'Connector maintenance checkpoint is invalid.' }
      if ($checkpoint.idle -and $checkpoint.socketClosed -and [int]$checkpoint.active -eq 0) { $drained=$true; break }
      Start-Sleep -Milliseconds 500
    }
    if (-not $drained) { throw 'Connector did not reach a drained maintenance checkpoint.' }
    $process = Get-Process -Id $processes[0].ProcessId -ErrorAction Stop
    if ($process.Path -ine $Runtime) { throw 'Connector process identity changed.' }
    $shutdown=Invoke-RestMethod -Uri 'http://127.0.0.1:17866/maintenance/shutdown' -Method Post -TimeoutSec 5 -ErrorAction Stop
    if ($shutdown.success -isnot [bool] -or -not $shutdown.success -or -not $process.WaitForExit(15000)) {
      throw 'Connector did not stop after its verified maintenance checkpoint.'
    }
  }
  if (@(Get-MscqrRuntimeProcesses).Count -ne 0) { throw 'Connector restarted during shutdown.' }
}
function Start-MscqrVerifiedRuntime([string]$Wrapper) {
  Start-Process -FilePath 'cmd.exe' -ArgumentList '/c', "`"$Wrapper`"" -WindowStyle Hidden | Out-Null
}
function Wait-MscqrRuntime($Journal) {
  $lastError = $null
  for ($index=0; $index -lt 30; $index++) {
    try { return Assert-MscqrRuntime $Journal.runtime $Journal.expectedVersion $Journal.stateFile $Journal.startup $Journal.startupHash }
    catch { $lastError = $_; Start-Sleep -Milliseconds 500 }
  }
  throw $lastError
}
function Wait-MscqrTrustedSession($Journal) {
  for($index=0;$index -lt 60;$index++) {
    $status=Assert-MscqrRuntime $Journal.runtime $Journal.expectedVersion $Journal.stateFile $Journal.startup $Journal.startupHash
    $heartbeat=[DateTime]::MinValue
    if([DateTime]::TryParse([string]$status.websocket.lastHeartbeatAt,[ref]$heartbeat) -and
       $status.websocket.connected -eq $true -and
       $status.websocket.registrationId -ceq $Journal.binding.registrationId -and
       $status.websocket.selectedPrinterId -ceq $status.selectedPrinterId -and
       ([DateTime]::UtcNow - $heartbeat.ToUniversalTime()).TotalSeconds -ge 0 -and
       ([DateTime]::UtcNow - $heartbeat.ToUniversalTime()).TotalSeconds -lt 120) {return $status}
    Start-Sleep -Seconds 1
  }
  throw 'Replacement connector did not restore the registered signed backend session.'
}
function Assert-MscqrJournalBinding($Journal,[string]$JournalPath) {
  Assert-MscqrNoTemporaryMaintenanceHold $Journal.stateFile
  $expected = [IO.Path]::GetFullPath((Join-Path $env:USERPROFILE '.mscqr\dispatch-journal'))
  $backup = [IO.Path]::GetFullPath((Join-Path ([IO.Path]::GetDirectoryName($JournalPath)) 'backup\dispatch-journal'))
  if (-not $Journal.dispatchJournal -or $Journal.dispatchJournal.directory -ine $expected -or
      $Journal.dispatchJournal.backup -ine $backup) { throw 'Dispatch journal snapshot binding is invalid.' }
  Assert-MscqrPlainPath $expected
  Assert-MscqrPlainPath $backup
  Assert-MscqrDispatchJournalBackup $Journal.dispatchJournal
  Assert-MscqrExecutionRecoveryBackup $Journal.executionRecovery $Journal.stateFile $expected (Join-Path ([IO.Path]::GetDirectoryName($JournalPath)) 'backup\execution-recovery')
}
function Restore-MscqrTransaction($Journal, [string]$JournalPath) {
  if ($Journal.phase -in @('AUTHORIZED','STAGED','ABORTED')) {
    Write-MscqrTransaction $JournalPath $Journal 'ABORTED'
    return
  }
  if ($Journal.phase -in @('COMMITTED','COMMITTED_FENCED')) { return }
  Assert-MscqrJournalBinding $Journal $JournalPath
  $executionMarker = Join-Path ([IO.Path]::GetDirectoryName($Journal.stateFile)) 'windows-execution-stop.json'
  if (Test-Path -LiteralPath $executionMarker) { throw 'A generation-aware recovery is required before restoring the prior runtime.' }
  if ($Journal.phase -eq 'RESTORATION_VERIFIED') {
    Assert-MscqrDispatchJournalLive $Journal.dispatchJournal
    Assert-MscqrStateDiscovery $Journal.stateDiscovery
    foreach($record in $Journal.records) {if((Get-FileHash -LiteralPath $record.original -Algorithm SHA256).Hash -ine $record.sha256){throw 'Previously restored installation changed.'}}
    $Journal.expectedVersion=$Journal.binding.sourceVersion
    if($Journal.binding.upgradeMode -eq 'OFFLINE_EXISTING_INSTALL') {Assert-MscqrStoppedInstallation}
    else {Wait-MscqrRuntime $Journal | Out-Null}
    return
  }
  Write-MscqrTransaction $JournalPath $Journal 'ROLLBACK'
  # An unknown process or damaged backup leaves the fence active and fails.
  # Never start a second runtime in that situation.
  $liveHash = (Get-FileHash -LiteralPath $Journal.runtime -Algorithm SHA256).Hash
  if ($liveHash -ine $Journal.binding.sourceSha256 -and $liveHash -ine $Journal.binding.targetSha256) { throw 'Unknown live executable; manual restoration required.' }
  if ($Journal.records.Count -lt 4) { throw 'Incomplete backup; restoration requires intervention.' }
  Assert-MscqrBackupBindings $Journal
  foreach ($record in $Journal.records) {
    $liveRoot=[IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($Journal.runtime))
    $allowed=@($Journal.runtime,$Journal.environmentFile,$Journal.stateFile,$Journal.startup,$Journal.wrapper,(Join-Path $liveRoot 'unins000.exe'),(Join-Path $liveRoot 'unins000.dat'))+@((Get-MscqrSetupFiles).Values | ForEach-Object {Join-Path $liveRoot $_})
    if ($record.original -notin $allowed -or
        [IO.Path]::GetDirectoryName([string]$record.backup) -ine (Join-Path ([IO.Path]::GetDirectoryName($JournalPath)) 'backup')) { throw 'Invalid backup destination.' }
    Assert-MscqrPlainPath $record.original
    Assert-MscqrPlainPath $record.backup
    if ((Get-FileHash -LiteralPath $record.backup -Algorithm SHA256).Hash -ine $record.sha256) { throw 'Backup corruption; refusing restoration.' }
  }
  Assert-MscqrSignedFile (Join-Path ([IO.Path]::GetDirectoryName($JournalPath)) 'backup\runtime.bak') $Journal.binding.sourceSha256
  Stop-MscqrVerifiedRuntime $Journal.runtime $liveHash
  Restore-MscqrUpgradeBackup -Records $Journal.records
  Restore-MscqrDispatchJournal $Journal.dispatchJournal
  Assert-MscqrSignedFile $Journal.runtime $Journal.binding.sourceSha256
  Restore-MscqrUninstallSnapshot $Journal.uninstall
  Write-MscqrTransaction $JournalPath $Journal 'RESTORED'
  $Journal.expectedVersion = $Journal.binding.sourceVersion
  try {
    if($Journal.binding.upgradeMode -ne 'OFFLINE_EXISTING_INSTALL') {
      Start-MscqrVerifiedRuntime $Journal.wrapper
      Wait-MscqrRuntime $Journal | Out-Null
    } else {Assert-MscqrStoppedInstallation}
    if((Get-MscqrUninstallSnapshot ([IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($Journal.runtime))) | Sort-Object name | ConvertTo-Json -Depth 20 -Compress) -cne ($Journal.uninstall | Sort-Object name | ConvertTo-Json -Depth 20 -Compress)) {throw 'Uninstall restoration was not verified.'}
    foreach ($record in $Journal.records | Where-Object { $_.name -ne 'runtime' }) {
      if ((Get-FileHash -LiteralPath $record.original -Algorithm SHA256).Hash -ine $record.sha256) { throw 'Restored persistent state changed during verification.' }
    }
    Assert-MscqrSignedFile $Journal.runtime $Journal.binding.sourceSha256
    Assert-MscqrStateDiscovery $Journal.stateDiscovery
  } catch {
    $failure=$_
    Stop-MscqrVerifiedRuntime $Journal.runtime $Journal.binding.sourceSha256
    Write-MscqrTransaction $JournalPath $Journal 'RESTORATION_FAILED'
    throw $failure
  }
  Write-MscqrTransaction $JournalPath $Journal 'RESTORATION_VERIFIED'
  # There is deliberately no unfence operation here, including on success.
}
function Invoke-MscqrUpgradeTransaction {
  param([string]$Phase,[string]$LiveDirectory,[string]$Payload,[string]$Installer,[string]$AuthFile,[string]$Version,[string]$StateFile,[string]$StartupFile,$StateDiscovery)
  $live = [IO.Path]::GetFullPath($LiveDirectory).TrimEnd('\')
  foreach ($p in @($live,$StateFile,$StartupFile)) { Assert-MscqrPlainPath $p }
  Assert-MscqrNoTemporaryMaintenanceHold $StateFile
  $root = Join-Path ([IO.Path]::GetDirectoryName($live)) 'connector-upgrade'
  if (-not (Test-Path -LiteralPath $root)) { Protect-MscqrDirectory $root }
  Assert-MscqrPrivatePath $root
  # FileShare.None serializes different processes and installer instances.
  $lock = [IO.File]::Open((Join-Path $root 'operation.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
  try {
    $journalPath = Join-Path $root 'transaction.json'
    Assert-MscqrPlainPath $journalPath
    if (Test-Path -LiteralPath $journalPath) {
      $journal = Read-MscqrJson $journalPath
      if($journal.binding.statePath -ine $journal.stateFile -or $journal.stateDiscovery.sha256 -cne $journal.binding.stateDiscoverySha256) {throw 'Journal state discovery binding mismatch.'}
      if ($journal.runtime -ine (Join-Path $live 'bin\mscqr-local-print-agent.exe') -or $journal.stateFile -ine $StateFile -or $journal.startup -ine $StartupFile) { throw 'Upgrade journal ownership mismatch.' }
      if ($Phase -eq 'Recover') {
        $pendingFence=Join-Path ([IO.Path]::GetDirectoryName($journal.stateFile)) 'maintenance-fence.json.release-pending'
        if ($journal.phase -eq 'COMMITTED_FENCED' -or
            ($journal.phase -eq 'VERIFIED' -and ((Test-Path -LiteralPath $pendingFence) -or
              (Wait-MscqrBackendRelease (Read-MscqrAuthorization $AuthFile) $journal.binding 1)))) { $Phase = 'Commit' }
        else {
          if ($journal.phase -notin @('AUTHORIZED','STAGED','ABORTED','COMMITTED','RESTORATION_VERIFIED')) {
            $auth = Read-MscqrAuthorization $AuthFile
            # A fresh, independently evidenced renewal can recover an expired
            # interrupted attempt. It retains exactly the same immutable binding.
            try { Invoke-MscqrMaintenance $auth 'verify' $journal.binding } catch {
              Invoke-MscqrMaintenance $auth 'consume' $journal.binding
              Invoke-MscqrMaintenance $auth 'verify' $journal.binding
            }
          }
          Restore-MscqrTransaction $journal $journalPath; return
        }
      }
      if ($Phase -eq 'Prepare') {
        if($journal.phase -notin @('COMMITTED','COMMITTED_FENCED','RESTORATION_VERIFIED','ABORTED')) {throw 'Interrupted upgrade requires reviewed recovery before a new attempt.'}
        $archive=Join-Path $root ('archive-'+[guid]::NewGuid().ToString('N'))
        Protect-MscqrDirectory $archive
        $names=@('transaction.json','transaction.json.previous','backup','stage','displaced.exe','displaced-launcher.cmd')+@((Get-MscqrSetupFiles).Values | ForEach-Object {"$_.displaced"})
        foreach($name in $names) {
          $sourcePath=[IO.Path]::GetFullPath((Join-Path $root $name));$targetPath=[IO.Path]::GetFullPath((Join-Path $archive $name))
          if(-not $sourcePath.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase) -or -not $targetPath.StartsWith($archive+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Invalid recovery archive path.'}
          Assert-MscqrPlainPath $sourcePath
          if(Test-Path -LiteralPath $sourcePath) {Move-Item -LiteralPath $sourcePath -Destination $targetPath -ErrorAction Stop}
        }
      }
    } elseif ($Phase -ne 'Prepare') { throw 'Upgrade journal is missing.' }
    if ($Phase -eq 'Prepare') {
      Assert-MscqrPrivatePath $AuthFile
      $auth = Read-MscqrAuthorization $AuthFile
      $binding = $auth.binding
      if(-not $StateDiscovery) {$snapshot=Get-MscqrStateSnapshot @($StateFile);$StateDiscovery=[pscustomobject]@{selectedPath=[IO.Path]::GetFullPath($StateFile);candidates=$snapshot;sha256=(Get-MscqrStateDiscoveryDigest $snapshot)}}
      if([IO.Path]::GetFullPath($StateFile) -ine $binding.statePath -or $StateDiscovery.selectedPath -ine $binding.statePath -or $StateDiscovery.sha256 -cne $binding.stateDiscoverySha256) {throw 'Selected identity location differs from authenticated upgrade authorization.'}
      Assert-MscqrStateDiscovery $StateDiscovery
      $runtime = Join-Path $live 'bin\mscqr-local-print-agent.exe'
      $environmentFile = Join-Path $live 'agent.env'
      $wrapper = Join-Path $live 'bin\start-local-print-agent.cmd'
      foreach ($p in @($AuthFile,$runtime,$environmentFile,$wrapper)) { Assert-MscqrPlainPath $p }
      if ($Version -cne $binding.targetVersion -or [version]$Version -le [version]$binding.sourceVersion -or
          $binding.attemptId -notmatch '^[a-fA-F0-9-]{36}$') { throw 'Upgrade version or attempt mismatch.' }
      Assert-MscqrSignedFile $Installer $binding.installerSha256
      Assert-MscqrSignedFile $runtime $binding.sourceSha256
      $source = Join-Path $Payload 'bin\mscqr-local-print-agent.exe'
      Assert-MscqrSignedFile $source $binding.targetSha256
      Assert-MscqrExistingIdentity $source $StateFile $binding
      if((Get-MscqrPayloadDigest $Payload) -cne $binding.payloadSha256) {throw 'Installer helper payload hash mismatch.'}
      if((Get-MscqrPayloadDigest $live) -cne $binding.sourcePayloadSha256) {throw 'Previous setup payload hash mismatch.'}
      foreach($name in @('unins000.exe','unins000.dat')) {if(-not (Test-Path -LiteralPath (Join-Path $live $name) -PathType Leaf)) {throw 'Previous uninstaller evidence is incomplete.'}}
      foreach($name in (Get-MscqrSetupFiles).Values) {
        if($name.EndsWith('.ps1')) {Assert-MscqrSignedFile (Join-Path $Payload $name) (Get-FileHash -LiteralPath (Join-Path $Payload $name)).Hash}
        if(-not (Test-Path -LiteralPath (Join-Path $live $name) -PathType Leaf)) {throw 'Unsupported incomplete legacy setup files; preserve and reconcile.'}
      }
      $oldVersion = if($binding.upgradeMode -eq 'OFFLINE_EXISTING_INSTALL'){
        Assert-MscqrStoppedInstallation
        Get-MscqrInstalledVersion $live $runtime $binding.sourceVersion $binding.sourceSha256
      } else {Get-MscqrRuntimeVersion $runtime}
      if ($oldVersion -cne $binding.sourceVersion) { throw 'Previous runtime version mismatch.' }
      $identity = Read-MscqrJson $StateFile
      if ([string]::IsNullOrWhiteSpace($identity.backendUrl) -or
          ([Uri]$auth.endpoint).GetLeftPart([UriPartial]::Authority) -cne ([Uri]$identity.backendUrl).GetLeftPart([UriPartial]::Authority)) { throw 'Maintenance authority does not match the paired backend.' }
      if ($identity.agentId -cne $binding.agentId -or $identity.deviceFingerprint -cne $binding.deviceFingerprint -or
          (Get-FileHash -LiteralPath $StateFile -Algorithm SHA256).Hash -ine $binding.stateSha256 -or
          (Get-FileHash -LiteralPath $environmentFile -Algorithm SHA256).Hash -ine $binding.configurationSha256) { throw 'Persistent identity or configuration mismatch.' }
      if (-not (Get-Content -LiteralPath $StartupFile -Raw).Contains($wrapper)) { throw 'Unrecognized startup ownership.' }
      # Only this known startup arrangement is supported. Unknown registrations
      # must be migrated separately; never delete or silently duplicate them.
      $related='mscqr|local-print-agent|authenticqr|genuine.?scan'
      if (@(Get-ScheduledTask -ErrorAction Stop | Where-Object { "$($_.TaskName) $($_.TaskPath) $($_.Actions.Execute -join ' ') $($_.Actions.Arguments -join ' ')" -match $related }).Count -or
          @(Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { "$($_.Name) $($_.DisplayName) $($_.PathName)" -match $related }).Count) { throw 'Additional startup registration requires explicit migration.' }
      foreach ($key in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\Run')) {
        if (Test-Path -LiteralPath $key) {
          if (@((Get-ItemProperty -LiteralPath $key).PSObject.Properties | Where-Object { "$($_.Name) $($_.Value)" -match $related }).Count) { throw 'Additional Run registration requires explicit migration.' }
        }
      }
      foreach($entry in Get-ChildItem -LiteralPath ([IO.Path]::GetDirectoryName($StartupFile)) -File -Force) {
        if($entry.FullName -ieq $StartupFile) {continue}
        $description=$entry.Name
        if($entry.Extension -in @('.vbs','.cmd','.bat','.ps1','.lnk')) {
          Assert-MscqrPlainPath $entry.FullName
          if($entry.Extension -eq '.lnk') {
            $shortcut=(New-Object -ComObject WScript.Shell).CreateShortcut($entry.FullName)
            $description+=" $($shortcut.TargetPath) $($shortcut.Arguments)"
          } else {$description+=' '+[IO.File]::ReadAllText($entry.FullName)}
        }
        if($description -match $related) {throw 'Additional Startup folder entry requires verified migration; it has been preserved.'}
      }
      $drive = New-Object IO.DriveInfo([IO.Path]::GetPathRoot($live))
      if ($drive.AvailableFreeSpace -lt ((Get-Item -LiteralPath $runtime).Length + (Get-Item -LiteralPath $source).Length)*3 + 104857600) { throw 'Insufficient space for verified staging and rollback.' }
      $startupHash = (Get-FileHash -LiteralPath $StartupFile -Algorithm SHA256).Hash
      if ($startupHash -ine $binding.startupSha256 -or
          (Get-FileHash -LiteralPath $wrapper -Algorithm SHA256).Hash -ine $binding.wrapperSha256) { throw 'Startup binding mismatch.' }
      $protocol=if($binding.upgradeMode -eq 'OFFLINE_EXISTING_INSTALL'){
        $marker=Join-Path ([IO.Path]::GetDirectoryName($StateFile)) 'maintenance-fence.json'
        if(-not(Test-Path -LiteralPath $marker -PathType Leaf) -or (Read-MscqrJson $marker).state -cne 'FENCED') {
          throw 'Offline maintenance fence is missing.'
        }
        [string]$binding.protocolVersion
      } else {
        $status = Assert-MscqrRuntime $runtime $oldVersion $StateFile $StartupFile $startupHash
        if($status.protocolVersion -cne $binding.protocolVersion) {throw 'Authorized connector protocol mismatch.'}
        [string]$status.protocolVersion
      }
      $uninstall = Get-MscqrUninstallSnapshot $live
      if(($uninstall | Where-Object name -eq 'DisplayVersion').value -cne $binding.sourceVersion) {throw 'Previous uninstall version mismatch.'}
      if((Get-MscqrUninstallDigest $uninstall) -cne $binding.uninstallRegistrationSha256 -or
          (Get-FileHash -LiteralPath (Join-Path $live 'unins000.exe')).Hash -ine $binding.uninstallerSha256 -or
          (Get-FileHash -LiteralPath (Join-Path $live 'unins000.dat')).Hash -ine $binding.uninstallDataSha256) {throw 'Previous uninstaller ownership binding mismatch.'}
      Invoke-MscqrMaintenance $auth 'consume' $binding
      $journal = [pscustomobject]@{ phase='AUTHORIZED'; updatedAt=''; binding=$binding; runtime=$runtime; environmentFile=$environmentFile; stateFile=$StateFile; stateDiscovery=$StateDiscovery; startup=$StartupFile; startupHash=$startupHash; wrapper=$wrapper; wrapperHash=(Get-FileHash -LiteralPath $wrapper -Algorithm SHA256).Hash; expectedVersion=$Version; records=@(); dispatchJournal=$null; staged=''; targetWrapperSha256=''; protocol=$protocol; uninstall=$uninstall; localReleaseStarted=$false }
      Write-MscqrTransaction $journalPath $journal 'AUTHORIZED'
      $stage = Join-Path $root 'stage'
      Protect-MscqrDirectory $stage
      $subject = (Get-AuthenticodeSignature -LiteralPath $source).SignerCertificate.Subject
      $journal.staged = New-MscqrUpgradeStage -SourceFile $source -StageDirectory $stage -LiveDirectory $live -ExpectedSha256 $binding.targetSha256 -ExpectedSignerSubject $subject
      foreach($name in (Get-MscqrSetupFiles).Values) {[IO.File]::Copy((Join-Path $Payload $name),(Join-Path $stage $name),$false)}
      if((Get-MscqrPayloadDigest $stage) -cne $binding.payloadSha256) {throw 'Staged helper payload changed.'}
      Stage-MscqrUpgradeWrapper $journal $stage
      Write-MscqrTransaction $journalPath $journal 'STAGED'
      $extras = [ordered]@{ wrapper=$wrapper; uninstaller=(Join-Path $live 'unins000.exe'); uninstallData=(Join-Path $live 'unins000.dat') }
      foreach($name in (Get-MscqrSetupFiles).Keys) {$extras[$name]=Join-Path $live (Get-MscqrSetupFiles)[$name]}
      $journal.records = @(New-MscqrUpgradeBackup -BackupDirectory (Join-Path $root 'backup') -RuntimeFile $runtime -RuntimeSha256 $binding.sourceSha256 -RuntimeSignerSubject (Get-AuthenticodeSignature -LiteralPath $runtime).SignerCertificate.Subject -EnvironmentFile $environmentFile -StateFile $StateFile -StartupFile $StartupFile -AdditionalFiles $extras)
      if ($env:PRINT_AGENT_DISPATCH_JOURNAL_DIR -or (Get-Content -LiteralPath $environmentFile -Raw) -match '(?m)^\s*PRINT_AGENT_DISPATCH_JOURNAL_DIR\s*=') { throw 'Custom dispatch journal location requires separate compatibility review.' }
      $journalDirectory = [IO.Path]::GetFullPath((Join-Path $env:USERPROFILE '.mscqr\dispatch-journal'))
      Assert-MscqrPlainPath $journalDirectory
      $journal.dispatchJournal = New-MscqrDispatchJournalBackup $journalDirectory (Join-Path $root 'backup\dispatch-journal')
      $journal | Add-Member -NotePropertyName executionRecovery -NotePropertyValue (New-MscqrExecutionRecoveryBackup $StateFile $journalDirectory (Join-Path $root 'backup\execution-recovery'))
      Assert-MscqrBackupBindings $journal
      Assert-MscqrStateDiscovery $journal.stateDiscovery
      Write-MscqrTransaction $journalPath $journal 'BACKED_UP'
      return
    }
    if ($Phase -eq 'Activate') {
      if ($journal.phase -cne 'BACKED_UP') { throw 'Upgrade is not ready for activation.' }
      Assert-MscqrJournalBinding $journal $journalPath
      Assert-MscqrDispatchJournalLive $journal.dispatchJournal
      $auth = Read-MscqrAuthorization $AuthFile
      Invoke-MscqrMaintenance $auth 'verify' $journal.binding
      Assert-MscqrBackupBindings $journal
      Assert-MscqrStateDiscovery $journal.stateDiscovery
      foreach ($record in $journal.records) {
        if (($record.name -notin @('uninstaller','uninstallData') -and (Get-FileHash -LiteralPath $record.original -Algorithm SHA256).Hash -ine $record.sha256) -or
            (Get-FileHash -LiteralPath $record.backup -Algorithm SHA256).Hash -ine $record.sha256) { throw 'Live state or backup changed; refusing shutdown.' }
      }
      if ((Get-FileHash -LiteralPath $journal.wrapper -Algorithm SHA256).Hash -ine $journal.wrapperHash) { throw 'Startup wrapper changed.' }
      $stagedWrapper = Join-Path $root 'stage\start-local-print-agent.cmd'
      Assert-MscqrTargetWrapper $journal $stagedWrapper
      Write-MscqrTransaction $journalPath $journal 'STOPPING'
      try {
        Stop-MscqrVerifiedRuntime $journal.runtime $journal.binding.sourceSha256
        Write-MscqrTransaction $journalPath $journal 'STOPPED'
        Assert-MscqrSignedFile $journal.staged $journal.binding.targetSha256
        # Same-volume File.Replace preserves a displaced copy and handles file
        # locks as an error. A locked file never falls back to a destructive copy.
        [IO.File]::Replace($journal.staged,$journal.runtime,(Join-Path $root 'displaced.exe'))
        Write-MscqrTransaction $journalPath $journal 'ACTIVATED'
        if((Get-MscqrPayloadDigest (Join-Path $root 'stage')) -cne $journal.binding.payloadSha256) {throw 'Staged setup payload changed before activation.'}
        foreach($name in (Get-MscqrSetupFiles).Values) {
          [IO.File]::Replace((Join-Path $root "stage\$name"),(Join-Path $live $name),(Join-Path $root "$name.displaced"))
        }
        Assert-MscqrSignedFile $journal.runtime $journal.binding.targetSha256
        Assert-MscqrTargetWrapper $journal $stagedWrapper
        [IO.File]::Replace($stagedWrapper,$journal.wrapper,(Join-Path $root 'displaced-launcher.cmd'))
        Assert-MscqrTargetWrapper $journal $journal.wrapper
        Start-MscqrVerifiedRuntime $journal.wrapper
        $status = Wait-MscqrRuntime $journal
        Assert-MscqrTargetWrapper $journal $journal.wrapper
        if ($status.protocolVersion -cne $journal.protocol) { throw 'Replacement protocol mismatch.' }
        foreach ($record in $journal.records | Where-Object { $_.name -in @('state','environment','startup') }) {
          if ((Get-FileHash -LiteralPath $record.original -Algorithm SHA256).Hash -ine $record.sha256) { throw 'Persistent state changed during startup.' }
        }
        try {Invoke-MscqrMaintenance $auth 'verify' $journal.binding}
        catch {if(-not(Wait-MscqrBackendRelease $auth $journal.binding 3)) {throw}}
        Assert-MscqrDispatchJournalLive $journal.dispatchJournal
        Assert-MscqrStateDiscovery $journal.stateDiscovery
        Write-MscqrTransaction $journalPath $journal 'VERIFIED'
      } catch {
        $failure = $_
        try { Restore-MscqrTransaction $journal $journalPath } catch {
          $restorationFailure=$_
          # Journal persistence itself can fail (for example a full disk).
          # Still stop a provably owned runtime; do not leave a replacement
          # running merely because the failure state could not be written.
          try {
            $hash=(Get-FileHash -LiteralPath $journal.runtime -Algorithm SHA256).Hash
            if($hash -notin @($journal.binding.sourceSha256,$journal.binding.targetSha256)) {throw 'Unrecognized executable after failed restoration.'}
            Stop-MscqrVerifiedRuntime $journal.runtime $hash
          } catch { throw "Upgrade and restoration failed; runtime shutdown is NOT verified. Keep dispatch fenced. $($_.Exception.Message)" }
          throw "Upgrade failed; restoration is NOT verified and the owned runtime is stopped. Keep dispatch fenced. $($restorationFailure.Exception.Message)"
        }
        throw "Upgrade failed; previous runtime restoration verified. Dispatch remains fenced. $($failure.Exception.Message)"
      }
    } elseif ($Phase -eq 'Commit') {
      if ($journal.phase -notin @('VERIFIED','COMMITTED_FENCED')) { throw 'Unverified upgrade cannot commit.' }
      Assert-MscqrJournalBinding $journal $journalPath
      Assert-MscqrDispatchJournalLive $journal.dispatchJournal
      Assert-MscqrTargetWrapper $journal $journal.wrapper
      $marker=Join-Path ([IO.Path]::GetDirectoryName($journal.stateFile)) 'maintenance-fence.json'
      $pending="$marker.release-pending"
      if (Test-Path -LiteralPath $pending) {
        Assert-MscqrPlainPath $pending
        if ((Read-MscqrJson $pending).state -cne 'FENCED') {throw 'Interrupted local fence transition is invalid.'}
        if (@(Get-MscqrRuntimeProcesses).Count) {Stop-MscqrVerifiedRuntime $journal.runtime $journal.binding.targetSha256}
        if (Test-Path -LiteralPath $marker) {
          if ((Read-MscqrJson $marker).state -cne 'FENCED') {throw 'Conflicting maintenance fences require review.'}
          Remove-Item -LiteralPath $pending -Force -ErrorAction Stop
        } else {[IO.File]::Move($pending,$marker)}
        Start-MscqrVerifiedRuntime $journal.wrapper
      }
      if (@(Get-MscqrRuntimeProcesses).Count -eq 0) {
        Assert-MscqrSignedFile $journal.runtime $journal.binding.targetSha256
        if (Test-Path -LiteralPath $marker) {
          if ((Read-MscqrJson $marker).state -cne 'FENCED') {throw 'Recovery maintenance fence is invalid.'}
        } elseif ($journal.localReleaseStarted -ne $true) {throw 'Unfenced recovery lacks a committed release transition.'}
        Start-MscqrVerifiedRuntime $journal.wrapper
      }
      Wait-MscqrTrustedSession $journal | Out-Null
      Assert-MscqrStateDiscovery $journal.stateDiscovery
      $uninstall=Get-MscqrUninstallSnapshot $live
      if(($uninstall | Where-Object name -eq 'DisplayVersion').value -cne $journal.binding.targetVersion) {throw 'Replacement uninstall registration version mismatch.'}
      Assert-MscqrSignedFile (Join-Path $live 'unins000.exe') (Get-FileHash -LiteralPath (Join-Path $live 'unins000.exe') -Algorithm SHA256).Hash
      $auth=Read-MscqrAuthorization $AuthFile
      Assert-MscqrDispatchJournalLive $journal.dispatchJournal
      $released=Wait-MscqrBackendRelease $auth $journal.binding
      if(-not $released) {
        try {Invoke-MscqrMaintenance $auth 'verify' $journal.binding}
        catch {if(-not(Wait-MscqrBackendRelease $auth $journal.binding 3)) {throw};$released=$true}
      }
      if($released) {
        Assert-MscqrPlainPath $marker
        Assert-MscqrPlainPath $pending
        if ($journal.localReleaseStarted -eq $true -and -not(Test-Path -LiteralPath $marker) -and
            -not(Test-Path -LiteralPath $pending)) {
          Write-MscqrTransaction $journalPath $journal 'COMMITTED'
        } else {
          if(-not(Test-Path -LiteralPath $marker -PathType Leaf) -or (Test-Path -LiteralPath $pending) -or
             (Read-MscqrJson $marker).state -cne 'FENCED') {throw 'Local maintenance fence could not be released safely.'}
          $journal.localReleaseStarted=$true
          Write-MscqrTransaction $journalPath $journal 'COMMITTED_FENCED'
          try {
            Stop-MscqrVerifiedRuntime $journal.runtime $journal.binding.targetSha256
            [IO.File]::Move($marker,$pending)
            Start-MscqrVerifiedRuntime $journal.wrapper
            # The backend has already verified and released the fenced runtime.
            # Printer readiness and normal reconnection can recover after setup.
            Wait-MscqrRuntime $journal | Out-Null
            Remove-Item -LiteralPath $pending -Force -ErrorAction Stop
            Write-MscqrTransaction $journalPath $journal 'COMMITTED'
          } catch {
            # If restart or verification fails, preserve the local fence even
            # though the backend released it. Frozen unknown items remain blocked.
            if(Test-Path -LiteralPath $pending) {
              if(@(Get-MscqrRuntimeProcesses).Count) {Stop-MscqrVerifiedRuntime $journal.runtime $journal.binding.targetSha256}
              if(-not(Test-Path -LiteralPath $marker)) {[IO.File]::Move($pending,$marker)}
              else {Remove-Item -LiteralPath $pending -Force}
            }
            if(@(Get-MscqrRuntimeProcesses).Count -eq 0) {
              Start-MscqrVerifiedRuntime $journal.wrapper
              Wait-MscqrRuntime $journal | Out-Null
            }
            Write-MscqrTransaction $journalPath $journal 'COMMITTED_FENCED'
          }
        }
      } else {
        Write-MscqrTransaction $journalPath $journal 'COMMITTED_FENCED'
      }
      if ($journal.phase -eq 'COMMITTED') {
        Remove-Item -LiteralPath $AuthFile -Force -ErrorAction Stop
        Remove-Item -LiteralPath "$AuthFile.previous" -Force -ErrorAction SilentlyContinue
      }
    }
  } finally { $lock.Dispose() }
}

if ($MyInvocation.InvocationName -ne '.') {
  try {
    $live=[IO.Path]::GetFullPath($LiveDirectory)
    if ($live -ine [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'MSCQR\local-print-agent'))) {
      throw 'Previous connector installation directory requires separate compatibility verification.'
    }
    if($Operation -in @('Classify','Repair')) {
      if($Operation -eq 'Repair') {
        Assert-MscqrSignedFile $InstallerFile (Get-FileHash -LiteralPath $InstallerFile -Algorithm SHA256).Hash
      }
      $classification=Get-MscqrInstallationClassification $env:USERPROFILE $live (Join-Path $PayloadDirectory 'bin\mscqr-local-print-agent.exe') $TargetVersion -Repair:($Operation -eq 'Repair')
      switch($classification) {
        'CLEAN_INSTALL' {exit 30}
        'RETAINED_STATE_REINSTALL' {exit 31}
        'EXISTING_INSTALL_UPGRADE' {exit 32}
        'PARTIAL_INSTALL_REPAIR' {exit 33}
        default {throw 'INCONSISTENT_INSTALLATION: unsupported installation classification.'}
      }
    }
    $discovery=$null
    $recoveringFencedCommit=$false
    if($Operation -eq 'Acquire') {
      Acquire-MscqrUpgradeAuthorization $live $PayloadDirectory $InstallerFile $AuthorizationFile $TargetVersion
      exit 0
    }
    if($Operation -eq 'Prepare') {
      $authorization=Read-MscqrAuthorization $AuthorizationFile
      $candidate=Join-Path $PayloadDirectory 'bin\mscqr-local-print-agent.exe'
      Assert-MscqrSignedFile $InstallerFile $authorization.binding.installerSha256
      Assert-MscqrSignedFile $candidate $authorization.binding.targetSha256
      $discovery=Resolve-MscqrUpgradeState $env:USERPROFILE $live $candidate
      $selected=$discovery.selectedPath
    } else {
      $journalFile=Join-Path ([IO.Path]::GetDirectoryName($live)) 'connector-upgrade\transaction.json'
      Assert-MscqrPrivatePath $journalFile
      $existing=Read-MscqrJson $journalFile
      $selected=[string]$existing.stateFile
      $recoveringFencedCommit=$Operation -eq 'Recover' -and $existing.phase -in @('COMMITTED_FENCED','VERIFIED')
    }
    Invoke-MscqrUpgradeTransaction -Phase $Operation -LiveDirectory $live -Payload $PayloadDirectory -Installer $InstallerFile -AuthFile $AuthorizationFile -Version $TargetVersion -StateFile $selected -StateDiscovery $discovery -StartupFile (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\MSCQR Connector.vbs')
    $resultPhase=(Read-MscqrJson (Join-Path ([IO.Path]::GetDirectoryName($live)) 'connector-upgrade\transaction.json')).phase
    if($recoveringFencedCommit -and $resultPhase -eq 'COMMITTED') {exit 11}
    if($Operation -in @('Commit','Recover') -and $resultPhase -eq 'COMMITTED_FENCED') {exit 10}
    exit 0
  } catch {
    try {Write-MscqrUpgradeFailure $Operation ([IO.Path]::GetFullPath($LiveDirectory))} catch {}
    Write-Error "CONNECTOR_UPGRADE_$($Operation.ToUpperInvariant())_FAILED: review %LOCALAPPDATA%\MSCQR\connector-upgrade\lifecycle-result.json and transaction.json."
    exit 1
  }
}
