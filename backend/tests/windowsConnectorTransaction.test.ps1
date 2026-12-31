param([string]$SourcePayload, [string]$TargetPayload, [string]$TargetInstaller, [string]$EvidenceDirectory)
$ErrorActionPreference = 'Stop'
$nativePair = [bool]$EvidenceDirectory
if ($nativePair) {
  if ($env:OS -cne 'Windows_NT' -or !$SourcePayload -or !$TargetPayload -or !$TargetInstaller) {throw 'Native pair requires signed Windows payloads.'}
  . "$TargetPayload\connector-upgrade-transaction.ps1"
} else {
  . "$PSScriptRoot\..\local-print-agent\install\windows\connector-upgrade-transaction.ps1"
}
$realIdentityCheck = (Get-Command Assert-MscqrExistingIdentity).ScriptBlock
$realIdentityEvidence = (Get-Command Get-MscqrIdentityEvidence).ScriptBlock
$realSignedFileCheck = (Get-Command Assert-MscqrSignedFile).ScriptBlock
$realVersionCheck = (Get-Command Get-MscqrRuntimeVersion).ScriptBlock
$realUninstallRead=(Get-Command Get-MscqrUninstallSnapshot).ScriptBlock
$realUninstallRestore=(Get-Command Restore-MscqrUninstallSnapshot).ScriptBlock
$script:sourceRegistryOwned=$false
if(!$nativePair -and $env:GITHUB_ACTIONS -ceq 'true' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted') {
  # Only the initially absent canonical registration on an empty disposable runner is ours to remove.
  $registryFixture='HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{D9B7502F-CB24-4A65-B84F-A5D9390C0D8A}_is1'
  if(Test-Path -LiteralPath $registryFixture){throw 'Registry restoration fixture requires an empty disposable installation.'}
  try {
    New-Item -Path $registryFixture -Force | Out-Null
    New-ItemProperty -LiteralPath $registryFixture -Name stale -Value 'discard' -PropertyType String | Out-Null
    $readOnly=Get-Item -LiteralPath $registryFixture
    try {
      $rejected=$false
      try {$readOnly.SetValue('probe','value')} catch {
        if($_.Exception.GetBaseException() -isnot [UnauthorizedAccessException]){throw}
        $rejected=$true
      }
      if(!$rejected){throw 'Expected historical Get-Item registry handle to reject mutation.'}
    } finally {$readOnly.Dispose()}
    $snapshot=@(
      @{name='DisplayVersion';kind='String';value='2026.12.6.1'},
      @{name='EstimatedSize';kind='DWord';value=42},
      @{name='LargeValue';kind='QWord';value=[long]4294967297},
      @{name='BinaryValue';kind='Binary';value=[byte[]]@(0,127,255)},
      @{name='NoTypeValue';kind='None';value=[byte[]]@(1,2)},
      @{name='MultiValue';kind='MultiString';value=[string[]]@('one','two')},
      @{name='ExpandValue';kind='ExpandString';value='%TEMP%\MSCQR'},
      @{name='';kind='String';value='default value'}
    )|ConvertTo-Json -Depth 10|ConvertFrom-Json
    Restore-MscqrUninstallSnapshot $snapshot
    $restored=Get-Item -LiteralPath $registryFixture
    try {
      if('stale' -in $restored.GetValueNames()){throw 'Unexpected registry value survived restoration.'}
      foreach($record in $snapshot){
        $value=$restored.GetValue($record.name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if($restored.GetValueKind($record.name).ToString() -cne $record.kind -or
           (@($value)|ConvertTo-Json -Compress) -cne (@($record.value)|ConvertTo-Json -Compress)){throw 'Registry type or value changed during restoration.'}
      }
    } finally {$restored.Dispose()}
    Write-Host 'PASS real registry restoration: historical read-only failure reproduced; typed JSON snapshot restored.'
  } finally {Microsoft.PowerShell.Management\Remove-Item -LiteralPath $registryFixture -Recurse -Force}
}
& {
  function Get-CimInstance {param($ClassName) return $fixtureProcesses}
  function Get-NetTCPConnection {param($LocalPort,$State) return $fixtureListeners}
  $connector=[pscustomobject]@{Name='mscqr-local-print-agent.exe';ProcessId=1234}
  foreach($case in @(
    @{name='null';processes=$null;count=0;stopped=$true},
    @{name='empty array';processes=@();count=0;stopped=$true},
    @{name='unrelated process';processes=@([pscustomobject]@{Name='notepad.exe';ProcessId=5678});count=0;stopped=$true},
    @{name='one connector';processes=@($connector);count=1;stopped=$false},
    @{name='two connectors';processes=@($connector,$connector);count=2;stopped=$false}
  )) {
    $fixtureProcesses=$case.processes
    $fixtureListeners=@()
    $actual=@(Get-MscqrRuntimeProcesses).Count
    $stopped=$true
    try {Assert-MscqrStoppedInstallation} catch {$stopped=$false}
    if($actual -ne $case.count -or $stopped -ne $case.stopped) {
      throw "Stopped connector fixture failed: $($case.name)"
    }
  }
  $fixtureProcesses=@()
  $fixtureListeners=@([pscustomobject]@{LocalPort=17866;State='Listen'})
  try {Assert-MscqrStoppedInstallation; throw 'Listener was accepted as stopped.'}
  catch {if($_.Exception.Message -ne 'Offline upgrade requires the installed connector and its local listener to be stopped.') {throw}}
  Write-Host 'PASS stopped connector process and listener cardinality'
}
& {
  $live=Join-Path ([IO.Path]::GetTempPath()) 'mscqr-owned-installation'
  $root='HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall'
  $otherRoot='HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall'
  $path="$root\{D9B7502F-CB24-4A65-B84F-A5D9390C0D8A}_is1"
  function New-UninstallKey($Name,$Root,$DisplayName,$Version,$Location,$Command) {
    $key=[pscustomobject]@{Name=$Name;Root=$Root;Values=@{
      DisplayName=$DisplayName;DisplayVersion=$Version;InstallLocation=$Location;UninstallString=$Command
    }}
    $key | Add-Member ScriptMethod GetValue {param($Name,$Default,$Options) return $this.Values[$Name]}
    $key | Add-Member ScriptMethod GetValueNames {return @($this.Values.Keys)}
    $key | Add-Member ScriptMethod GetValueKind {param($Name) return [Microsoft.Win32.RegistryValueKind]::String}
    return $key
  }
  function Test-Path {param($LiteralPath) return ($LiteralPath -eq $path -or $LiteralPath -in @($root,$otherRoot))}
  function Get-ChildItem {param($LiteralPath) return @($registrations | Where-Object Root -eq $LiteralPath)}
  function Get-Item {param($LiteralPath) return $canonical}
  $uninstaller=Join-Path $live 'unins000.exe'
  foreach($case in @(
    @{name='unversioned';display='MSCQR Connector';version='2026.11.6.2';accept=$true},
    @{name='Inno versioned';display='MSCQR Connector version 2026.11.6.2';version='2026.11.6.2';accept=$true},
    @{name='version mismatch';display='MSCQR Connector version 2026.11.6.3';version='2026.11.6.2';accept=$false},
    @{name='unrelated name';display='Other Connector';version='2026.11.6.2';accept=$false},
    @{name='wrong install location';display='MSCQR Connector version 2026.11.6.2';version='2026.11.6.2';location='other';accept=$false},
    @{name='wrong uninstaller';display='MSCQR Connector version 2026.11.6.2';version='2026.11.6.2';command='other';accept=$false},
    @{name='duplicate registration';display='MSCQR Connector version 2026.11.6.2';version='2026.11.6.2';duplicate=$true;accept=$false},
    @{name='duplicate AppId';display='MSCQR Connector version 2026.11.6.2';version='2026.11.6.2';duplicate=$true;otherName="$otherRoot\{D9B7502F-CB24-4A65-B84F-A5D9390C0D8A}_is1";otherDisplay='Other Connector';accept=$false},
    @{name='other key owns name';display='Other Connector';version='2026.11.6.2';duplicate=$true;accept=$false}
  )) {
    $location=if($case.location){$case.location}else{$live}
    $command=if($case.command){$case.command}else{$uninstaller}
    $canonical=New-UninstallKey $path $root $case.display $case.version $location $command
    $registrations=@($canonical)
    if($case.duplicate){
      $otherName=if($case.otherName){$case.otherName}else{"$otherRoot\Unrelated_is1"}
      $otherDisplay=if($case.otherDisplay){$case.otherDisplay}else{'MSCQR Connector version 2026.11.6.2'}
      $registrations+=New-UninstallKey $otherName $otherRoot $otherDisplay '2026.11.6.2' $live $uninstaller
    }
    $accepted=$true
    try { $snapshot=Get-MscqrUninstallSnapshot $live } catch { $accepted=$false }
    if($accepted -ne $case.accept -or ($accepted -and @($snapshot | Where-Object name -eq 'DisplayName').Count -ne 1)) {
      throw "Uninstall registration fixture failed: $($case.name)"
    }
    Write-Host "PASS uninstall registration $($case.name)"
  }
}
$realWriteTransaction=(Get-Command Write-MscqrTransaction).ScriptBlock
$realFlushSnapshot=(Get-Command Flush-MscqrUpgradeSnapshot).ScriptBlock
function Flush-MscqrUpgradeSnapshot {
  param($Stream)
  if($script:injection -eq 'backup-flush') {throw 'fixture backup flush failed'}
  & $realFlushSnapshot $Stream
}
function Write-MscqrTransaction {
  param($Path,$Journal,$Phase)
  if($script:injection -eq 'journal-full' -and $Phase -in @('ACTIVATED','ROLLBACK')) {throw 'fixture journal disk full'}
  & $realWriteTransaction $Path $Journal $Phase
}

# Execute the production orchestration and real filesystem replacement/backup/
# journal. Only external certificate, backend, process and health boundaries are
# simulated. This is not signed-installer or legacy-binary certification.
function Assert-MscqrSignedFile([string]$Path,[string]$Sha256) {
  if($nativePair) { & $realSignedFileCheck $Path $Sha256; return }
  if($script:injection -eq 'stage' -and $Path -like '*connector-upgrade\stage\*') {throw 'fixture stage signature failure'}
  if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $Sha256) { throw 'fixture hash mismatch' }
}
function Get-AuthenticodeSignature {
  param($LiteralPath,$FilePath)
  if($nativePair) {return Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $(if($LiteralPath){$LiteralPath}else{$FilePath})}
  if($script:injection -eq 'stage' -and "$LiteralPath$FilePath" -like '*connector-upgrade\stage\*') {return [pscustomobject]@{Status='Invalid'}}
  return [pscustomobject]@{ Status='Valid'; TimeStamperCertificate='fixture timestamp'; SignerCertificate=[pscustomobject]@{Subject='fixture publisher'} }
}
function Get-MscqrRuntimeVersion { param($Runtime) if($nativePair){return & $realVersionCheck $Runtime}; return $script:sourceVersion }
function Assert-MscqrExistingIdentity {param($Candidate,$StateFile,$Binding) if($nativePair){& $realIdentityCheck $Candidate $StateFile $Binding}}
function Get-MscqrIdentityEvidence {param($Candidate,$StateFile) if($nativePair){return & $realIdentityEvidence $Candidate $StateFile}; return [pscustomobject]@{stateSemanticSha256=(Get-FileHash $StateFile).Hash.ToLowerInvariant()}}
function Get-ScheduledTask { return @() }
function Get-CimInstance { param($ClassName) return @() }
function Get-NetTCPConnection { param($LocalPort,$State) return @() }
function Get-MscqrUninstallSnapshot {
  param($Live)
  if($script:realRegistry){return & $realUninstallRead $Live}
  if($nativePair) {return @([pscustomobject]@{name='DisplayVersion';value=(Get-MscqrRuntimeVersion "$Live\bin\mscqr-local-print-agent.exe")})}
  $version=if([IO.File]::ReadAllText("$Live\bin\mscqr-local-print-agent.exe").StartsWith('replacement')) {$script:targetVersion} else {$script:sourceVersion}
  return @([pscustomobject]@{name='DisplayVersion';value=$version;kind='String'},[pscustomobject]@{name='fixture';value='fixture';kind='String'})
}
function Restore-MscqrUninstallSnapshot { param($Snapshot) if($script:realRegistry){& $realUninstallRestore $Snapshot} }
function Invoke-MscqrMaintenance {
  param($Auth,$Action,$Binding)
  if ($script:injection -eq 'authorization') { throw 'fixture backend unavailable' }
  if ($Action -eq 'consume') {
    if ($script:consumed) { throw 'fixture replay' }
    $script:consumed=$true
  }
}
function Assert-MscqrRuntime {
  param($Runtime,$Version,$StateFile,$Startup,$StartupHash)
  if ($script:processes -ne 1) { throw 'fixture process cardinality invalid' }
  return [pscustomobject]@{protocolVersion='1';buildVersion=$Version}
}
function Get-MscqrRuntimeProcesses {
  if($script:processes -eq 1) {return [pscustomobject]@{ExecutablePath=$script:runtime;ProcessId=1234}}
}
function Stop-MscqrVerifiedRuntime {
  param($Runtime,$Hash)
  if ($script:injection -eq 'stop') { throw 'fixture stop failed' }
  $script:processes=0
}
function Start-MscqrVerifiedRuntime {
  param($Wrapper)
  if($script:failCommitStarts -gt 0) {$script:failCommitStarts-=1; throw 'fixture post-release restart failed'}
  if($script:injection -eq 'start' -and [IO.File]::ReadAllText((Join-Path ([IO.Path]::GetDirectoryName($Wrapper)) 'mscqr-local-print-agent.exe')).StartsWith('replacement')) {throw 'fixture replacement startup failed'}
  $script:processes++; if ($script:processes -ne 1) { throw 'duplicate start' }
  if($script:injection -eq 'partial-unverified') {return 10}
}
function Wait-MscqrRuntime {
  param($Journal)
  if ($script:injection -in @('verify','restore-verify','legacy-rollback','partial-unverified') -and $Journal.expectedVersion -ne $script:sourceVersion) { throw 'fixture replacement health failure (partial initialization is not verification)' }
  if ($script:injection -eq 'restore-verify') { throw 'fixture restoration health failure' }
  if ($script:processes -ne 1) { throw 'fixture cardinality failure' }
  if($nativePair) {
    if((Get-MscqrRuntimeVersion $Journal.runtime) -cne $Journal.expectedVersion) {throw 'Native runtime execution/version failed.'}
    Assert-MscqrExistingIdentity $Journal.runtime $Journal.stateFile $Journal.binding
  }
  return [pscustomobject]@{protocolVersion='1'}
}
function Wait-MscqrTrustedSession {
  param($Journal)
  if($script:injection -eq 'backend-session') {throw 'fixture backend session unavailable'}
  return [pscustomobject]@{websocket=[pscustomobject]@{connected=$true;registrationId=$Journal.binding.registrationId}}
}
function Wait-MscqrBackendRelease {param($Auth,$Binding,$Attempts=12) return $script:backendReleased}

$fixture = Join-Path ([IO.Path]::GetTempPath()) ('mscqr-transaction-test-'+[guid]::NewGuid().ToString('N'))
Protect-MscqrDirectory $fixture
$nativeOriginalUserProfile=$env:USERPROFILE
try {
  $scenarios = @('success','commit-after-pending-deletion','commit-restart-failure','legacy-success','legacy-rollback','legacy-interrupted','offline-success','offline-interrupted','offline-missing-startup','missing-backend','mismatched-backend','authorization','stage','backup-flush','extra-startup','stop','start','locked','locked-helper','journal-full','verify','partial-unverified','restore-verify','interrupted','interrupted-activated','corrupt','tampered-manifest','duplicate-record','changed-identity','tampered-launcher','concurrent')
  if($nativePair) {$scenarios=@('success','interrupted-activated')}
  elseif($env:GITHUB_ACTIONS -ceq 'true' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted') {$scenarios+='source-sequential'}
  foreach ($scenario in $scenarios) {
    $script:realRegistry=$scenario -eq 'source-sequential'
    $offline=$scenario -like 'offline-*'
    $script:injection=$scenario; $script:consumed=$false; $script:processes=$(if($offline){0}else{1}); $script:backendReleased=$false; $script:failCommitStarts=0
    $script:sourceVersion=$(if($offline){'2026.11.6.2'}else{'2026.6.26'})
    $script:targetVersion=$(if($offline){'2026.11.19.1'}else{'2026.10.29.1'})
    if ($scenario -in @('success','verify')) {
      $script:sourceVersion='2026.12.6.1'
      $script:targetVersion='2026.12.9.1'
    }
    if($script:realRegistry){
      $script:sourceVersion='2026.12.6.1'
      $sourceText=Get-Content "$PSScriptRoot\..\src\local-print-agent\version.ts" -Raw
      $script:targetVersion=[regex]::Match($sourceText,'LOCAL_PRINT_AGENT_SOURCE_VERSION\s*=\s*"([^"]+)"').Groups[1].Value
    }
    $case=Join-Path $fixture $scenario
    $live=Join-Path $case 'live'; $payload=Join-Path $case 'payload'
    New-Item -ItemType Directory -Path "$live\bin","$payload\bin" -Force | Out-Null
    $runtime="$live\bin\mscqr-local-print-agent.exe"; $state="$case\state.json"; $startup="$case\startup.vbs"; $auth="$case\auth.json"; $installer="$case\setup.exe"
    $script:runtime=$runtime
    if($scenario -like 'legacy-*'){New-Item -ItemType Directory "$case\.authenticqr"|Out-Null;$state="$case\.authenticqr\local-print-agent-state.json"}
    [IO.File]::WriteAllText($runtime,'previous verified runtime fixture')
    [IO.File]::WriteAllText("$payload\bin\mscqr-local-print-agent.exe",'replacement verified runtime fixture')
    [IO.File]::WriteAllText($installer,'installer fixture')
    [IO.File]::WriteAllText("$live\unins000.exe",'previous uninstaller fixture')
    [IO.File]::WriteAllText("$live\unins000.dat",'previous uninstall log fixture')
    foreach($name in (Get-MscqrSetupFiles).Values) {
      [IO.File]::WriteAllText((Join-Path $live $name),'old setup fixture')
      [IO.File]::WriteAllText((Join-Path $payload $name),'new setup fixture')
    }
    Copy-Item -LiteralPath "$PSScriptRoot\..\local-print-agent\install\windows\install-startup-task.ps1" -Destination (Join-Path $payload 'install-startup-task.ps1') -Force
    [IO.File]::WriteAllText("$live\agent.env",'synthetic credentials')
    [IO.File]::WriteAllText("$live\bin\start-local-print-agent.cmd",'fixture startup wrapper')
    [IO.File]::WriteAllText($startup,"$live\bin\start-local-print-agent.cmd")
    [IO.File]::WriteAllText($state,'{"agentId":"synthetic","deviceFingerprint":"synthetic-device","backendUrl":"https://isolated.example.invalid","selectedPrinterId":"synthetic-printer","unknownRecovery":{"uncertain":true}}')
    # Elevated CI tokens default new file ownership to Administrators. Model
    # the supported per-user installation explicitly, without relaxing runtime
    # ownership validation to trust every administrator-owned state file.
    $stateAcl=Get-Acl -LiteralPath $state
    $stateAcl.SetOwner([Security.Principal.WindowsIdentity]::GetCurrent().User)
    Set-Acl -LiteralPath $state -AclObject $stateAcl
    [IO.File]::WriteAllText("$live\unknown-pending.json",'preserve uncertain evidence')
    if($script:realRegistry){
      if(Test-Path -LiteralPath $registryFixture){throw 'Source sequential fixture refuses an existing installation.'}
      New-Item -Path $registryFixture -Force | Out-Null
      $script:sourceRegistryOwned=$true
      foreach($property in @(
        @('DisplayName','MSCQR Connector'),@('DisplayVersion',$script:sourceVersion),
        @('InstallLocation',$live),@('UninstallString',('"'+$live+'\unins000.exe"'))
      )){New-ItemProperty -LiteralPath $registryFixture -Name $property[0] -Value $property[1] -PropertyType String | Out-Null}
      New-ItemProperty -LiteralPath $registryFixture -Name RetainedBinary -Value ([byte[]]@(0,127,255)) -PropertyType Binary | Out-Null
      $env:USERPROFILE=$case
      New-Item -ItemType Directory -Path "$case\.mscqr\dispatch-journal" -Force | Out-Null
      [IO.File]::WriteAllText((Join-Path "$case\.mscqr\dispatch-journal" (('a'*64)+'.json')),'{"journalVersion":3,"state":"ATTEMPT_RESERVED","printJobId":"synthetic-job","printItemId":"synthetic-item","attemptId":"synthetic-attempt"}')
      [IO.File]::WriteAllText((Join-Path $case 'maintenance-fence.json'),'{"version":1,"state":"FENCED"}')
    }
    if($nativePair) {
      $env:USERPROFILE=$case
      Copy-Item -Path "$SourcePayload\*" -Destination $live -Recurse -Force
      Copy-Item -Path "$TargetPayload\*" -Destination $payload -Recurse -Force
      Copy-Item -LiteralPath $TargetInstaller -Destination $installer -Force
      [IO.File]::WriteAllText("$live\agent.env", 'PRINT_AGENT_BACKEND_URL=https://isolated.example.invalid')
      [IO.File]::WriteAllText("$live\bin\start-local-print-agent.cmd", 'fixture startup wrapper')
      $script:sourceVersion=Get-MscqrRuntimeVersion $runtime
      $script:targetVersion=Get-MscqrRuntimeVersion "$payload\bin\mscqr-local-print-agent.exe"
      Remove-Item -LiteralPath $state
      $previousState=$env:PRINT_AGENT_STATE_FILE
      try {
        $env:PRINT_AGENT_STATE_FILE=$state
        $identity=(& $runtime --initialize-state | Out-String) | ConvertFrom-Json
        if($LASTEXITCODE -ne 0 -or !$identity.ok) {throw 'Signed source identity initialization failed.'}
      } finally {$env:PRINT_AGENT_STATE_FILE=$previousState}
      $stateAcl=Get-Acl -LiteralPath $state
      $stateAcl.SetOwner([Security.Principal.WindowsIdentity]::GetCurrent().User)
      Set-Acl -LiteralPath $state -AclObject $stateAcl
      New-Item -ItemType Directory -Path "$case\.mscqr\dispatch-journal" -Force | Out-Null
      [IO.File]::WriteAllText((Join-Path $case 'maintenance-fence.json'), '{"version":1,"state":"FENCED"}')
      # Retained uncertain evidence is never dispatched by this filesystem transaction test.
      [IO.File]::WriteAllText((Join-Path "$case\.mscqr\dispatch-journal" (('a'*64)+'.json')), '{"journalVersion":3,"state":"ATTEMPT_RESERVED","printItemId":"synthetic-uncertain"}')
    }
    $binding=[pscustomobject]@{ targetVersion=$script:targetVersion;sourceVersion=$script:sourceVersion;attemptId=[guid]::NewGuid().ToString();agentId='synthetic';deviceFingerprint='synthetic-device';sourceSha256=(Get-FileHash $runtime).Hash;targetSha256=(Get-FileHash "$payload\bin\mscqr-local-print-agent.exe").Hash;installerSha256=(Get-FileHash $installer).Hash;stateSha256=(Get-FileHash $state).Hash;configurationSha256=(Get-FileHash "$live\agent.env").Hash;startupSha256=(Get-FileHash $startup).Hash;wrapperSha256=(Get-FileHash "$live\bin\start-local-print-agent.cmd").Hash }
    if($nativePair) {
      $stateValue=Get-Content -LiteralPath $state -Raw | ConvertFrom-Json
      $stateValue.backendUrl='https://isolated.example.invalid'
      $stateValue.selectedPrinterId='synthetic-printer'
      [IO.File]::WriteAllText($state,($stateValue|ConvertTo-Json -Depth 30))
      $binding.stateSha256=(Get-FileHash $state).Hash
      $binding.agentId=$identity.agentId
      $binding.deviceFingerprint=$identity.deviceFingerprint
      $binding | Add-Member publicKeySha256 $identity.publicKeySha256
    }
    if($scenario -in @('missing-backend','mismatched-backend')) {
      $stateValue=Get-Content -LiteralPath $state -Raw | ConvertFrom-Json
      $stateValue.backendUrl=if($scenario -eq 'missing-backend') {$null} else {'https://unrelated.example.invalid'}
      [IO.File]::WriteAllText($state,($stateValue|ConvertTo-Json -Depth 30))
      $binding.stateSha256=(Get-FileHash $state).Hash
    }
    if($offline) {
      $binding | Add-Member upgradeMode 'OFFLINE_EXISTING_INSTALL'
      [IO.File]::WriteAllText((Join-Path ([IO.Path]::GetDirectoryName($state)) 'maintenance-fence.json'),' {"version":1,"state":"FENCED"}')
    }
    $binding | Add-Member payloadSha256 (Get-MscqrPayloadDigest $payload)
    $binding | Add-Member statePath ([IO.Path]::GetFullPath($state))
    $binding | Add-Member stateDiscoverySha256 (Get-MscqrStateDiscoveryDigest (Get-MscqrStateSnapshot @($state)))
    $binding | Add-Member sourcePayloadSha256 (Get-MscqrPayloadDigest $live)
    $binding | Add-Member protocolVersion '1'
    $binding | Add-Member uninstallerSha256 (Get-FileHash "$live\unins000.exe").Hash
    $binding | Add-Member uninstallDataSha256 (Get-FileHash "$live\unins000.dat").Hash
    $binding | Add-Member uninstallRegistrationSha256 (Get-MscqrUninstallDigest (Get-MscqrUninstallSnapshot $live))
    [IO.File]::WriteAllText($auth,(@{endpoint='https://isolated.example.invalid/api/connector-upgrade/handoff';binding=$binding;token='synthetic'}|ConvertTo-Json -Depth 10))
    $args=@{LiveDirectory=$live;Payload=$payload;Installer=$installer;AuthFile=$auth;Version=$binding.targetVersion;StateFile=$state;StartupFile=$startup}
    if($scenario -like 'legacy-*') {
      $discovery=Resolve-MscqrUpgradeState $case $live 'fixture'
      $args.StateFile=$discovery.selectedPath;$args.StateDiscovery=$discovery
      $binding.stateDiscoverySha256=$discovery.sha256
      [IO.File]::WriteAllText($auth,(@{endpoint='https://isolated.example.invalid/api/connector-upgrade/handoff';binding=$binding;token='synthetic'}|ConvertTo-Json -Depth 10))
    }
    $failed=$false
    if($scenario -eq 'extra-startup'){[IO.File]::WriteAllText("$case\unknown-legacy.vbs","$runtime")}
    if($scenario -eq 'offline-missing-startup'){Remove-Item -LiteralPath $startup}
    $operationLock=$null
    if($scenario -eq 'concurrent') {
      Protect-MscqrDirectory "$case\connector-upgrade"
      $operationLock=[IO.File]::Open("$case\connector-upgrade\operation.lock",[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    }
    try { Invoke-MscqrUpgradeTransaction -Phase Prepare @args } catch {
      $failed=$true
      if($scenario -in @('missing-backend','mismatched-backend') -and $_.Exception.Message -cne 'Maintenance authority does not match the paired backend.') {throw}
      if($scenario -notin @('authorization','stage','backup-flush','extra-startup','concurrent','offline-missing-startup','missing-backend','mismatched-backend')){throw}
    } finally {if($operationLock){$operationLock.Dispose()}}
    if($scenario -in @('authorization','stage','backup-flush','extra-startup','concurrent','offline-missing-startup','missing-backend','mismatched-backend')) {
      if(-not $failed -or (Get-FileHash $runtime).Hash -ne $binding.sourceSha256 -or $script:processes -ne $(if($offline){0}else{1})) {throw 'preflight mutated active installation'}
      if($scenario -eq 'backup-flush') {
        $phase=(Get-Content -LiteralPath "$case\connector-upgrade\transaction.json" -Raw|ConvertFrom-Json).phase
        if($phase -ne 'STAGED') {throw 'Backup flush failure advanced the upgrade past STAGED.'}
      }
      if($scenario -in @('stage','backup-flush')) {
        Invoke-MscqrUpgradeTransaction -Phase Recover @args
        if((Get-Content -LiteralPath "$case\connector-upgrade\transaction.json" -Raw|ConvertFrom-Json).phase -ne 'ABORTED') {
          throw 'Interrupted pre-activation upgrade did not record recovery.'
        }
      }
      Write-Host "PASS transaction $scenario refusal before live mutation"
      continue
    }
    $journal="$case\connector-upgrade\transaction.json"
    [IO.File]::WriteAllText("$journal.next",'unrelated recovery evidence')
    if((Get-Content $journal -Raw|ConvertFrom-Json).phase -ne 'BACKED_UP') {throw 'real orchestration did not stage and back up'}
    if($scenario -in @('interrupted','interrupted-activated','legacy-interrupted','offline-interrupted','source-sequential')) {
      # Persist the actual pre-replacement interruption state and execute the
      # same recovery entrypoint used by a subsequent installer process.
      $record=Get-Content $journal -Raw|ConvertFrom-Json
      Write-MscqrTransaction $journal $record 'STOPPED'; $script:processes=0
      if($scenario -in @('interrupted-activated','source-sequential')) {
        [IO.File]::Replace("$case\connector-upgrade\stage\mscqr-local-print-agent.exe",$runtime,"$case\connector-upgrade\crash-displaced.exe")
        if($script:realRegistry){Write-MscqrTransaction $journal $record 'ACTIVATED'}
      }
      Invoke-MscqrUpgradeTransaction -Phase Recover @args
    } elseif($scenario -in @('corrupt','tampered-manifest','duplicate-record','changed-identity','tampered-launcher')) {
      if($scenario -eq 'changed-identity') {[IO.File]::WriteAllText($state,'changed identity evidence')}
      if($scenario -eq 'tampered-launcher') {[IO.File]::AppendAllText("$case\connector-upgrade\stage\start-local-print-agent.cmd", 'tampered launcher')}
      if($scenario -notin @('duplicate-record','tampered-launcher')) {[IO.File]::WriteAllText("$case\connector-upgrade\backup\state.bak",'corrupt')}
      if($scenario -eq 'duplicate-record') {
        $record=Get-Content $journal -Raw|ConvertFrom-Json
        $injected=($record.records | Where-Object name -eq 'runtime') | ConvertTo-Json | ConvertFrom-Json
        $injected.name='injected'
        $record.records=@($record.records)+@($injected)
        Write-MscqrTransaction $journal $record 'BACKED_UP'
      }
      if($scenario -eq 'tampered-manifest') {
        $record=Get-Content $journal -Raw|ConvertFrom-Json
        ($record.records | Where-Object name -eq 'state').sha256=(Get-FileHash "$case\connector-upgrade\backup\state.bak").Hash
        Write-MscqrTransaction $journal $record 'BACKED_UP'
      }
      try { Invoke-MscqrUpgradeTransaction -Phase Activate @args; throw 'corruption was accepted' } catch { if($_.Exception.Message -eq 'corruption was accepted'){throw} }
      if($script:processes -ne 1 -or (Get-FileHash $runtime).Hash -ne $binding.sourceSha256) {throw 'corruption stopped old runtime'}
      Write-Host "PASS transaction $scenario refusal before shutdown"
      continue
    } else {
      $fileLock=$null
      if($scenario -eq 'locked') { $fileLock=[IO.File]::Open($runtime,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read) }
      if($scenario -eq 'locked-helper') { $fileLock=[IO.File]::Open("$live\Install Connector.cmd",[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read) }
      try { Invoke-MscqrUpgradeTransaction -Phase Activate @args } catch { $failed=$true } finally {if($fileLock){$fileLock.Dispose()}}
      if($scenario -eq 'stop') {
        if(-not $failed -or $script:processes -ne 1 -or (Get-FileHash $runtime).Hash -ne $binding.sourceSha256) {throw 'Shutdown failure activated or damaged the replacement'}
        $script:injection='none'
        Invoke-MscqrUpgradeTransaction -Phase Recover @args
      } elseif($scenario -eq 'journal-full') {
        if(-not $failed -or $script:processes -ne 0){throw 'journal persistence failure left a runtime running'}
        $script:injection='none'
        Invoke-MscqrUpgradeTransaction -Phase Recover @args
      } elseif($scenario -in @('locked','locked-helper')) {
        if(-not $failed){throw 'locked executable unexpectedly activated'}
        Invoke-MscqrUpgradeTransaction -Phase Recover @args
      } elseif($scenario -eq 'restore-verify') {
        if(-not $failed -or $script:processes -ne 0 -or (Get-Content $journal -Raw|ConvertFrom-Json).phase -ne 'RESTORATION_FAILED'){throw 'failed restoration was not left stopped'}
        Write-Host 'PASS transaction failed-restoration stayed stopped and fenced'
        continue
      } elseif($scenario -in @('success','commit-after-pending-deletion','commit-restart-failure','legacy-success','offline-success')) {
        if($failed){throw 'successful activation failed'}
        if($scenario -eq 'commit-restart-failure') {
          [IO.File]::WriteAllText((Join-Path ([IO.Path]::GetDirectoryName($state)) 'maintenance-fence.json'),'{"version":1,"state":"FENCED"}')
          $script:backendReleased=$true; $script:failCommitStarts=2
        }
        if($scenario -eq 'commit-restart-failure') {
          try {Invoke-MscqrUpgradeTransaction -Phase Commit @args; throw 'restart failure was accepted'}
          catch {if($_.Exception.Message -eq 'restart failure was accepted'){throw}}
        } else {Invoke-MscqrUpgradeTransaction -Phase Commit @args}
        $record=Get-Content $journal -Raw|ConvertFrom-Json
        if($record.phase -ne 'COMMITTED_FENCED' -or (Get-FileHash $runtime).Hash -ne $binding.targetSha256 -or
           ($scenario -eq 'commit-restart-failure' -and $record.localReleaseStarted -ne $true)){throw 'commit invalid'}
        if(-not(Test-Path -LiteralPath $auth)) {throw 'Fenced commit discarded its recovery credential'}
        if($scenario -in @('success','commit-after-pending-deletion','commit-restart-failure')) {
          $pendingFence=Join-Path ([IO.Path]::GetDirectoryName($state)) 'maintenance-fence.json.release-pending'
          if($scenario -eq 'success') {[IO.File]::WriteAllText($pendingFence,'{"version":1,"state":"FENCED"}')}
          elseif($scenario -eq 'commit-after-pending-deletion') {
            $record=Get-Content $journal -Raw|ConvertFrom-Json
            $record.localReleaseStarted=$true
            Write-MscqrTransaction $journal $record 'COMMITTED_FENCED'
          }
          $script:backendReleased=$true
          Invoke-MscqrUpgradeTransaction -Phase Recover @args
          if((Get-Content $journal -Raw|ConvertFrom-Json).phase -ne 'COMMITTED' -or
             (Test-Path -LiteralPath $auth) -or (Test-Path -LiteralPath $pendingFence)) {
            throw 'Fenced commit did not resume safely after backend release'
          }
        }
      } elseif(-not $failed) {throw 'verification failure did not fail upgrade'}
    }
    if($scenario -notin @('success','commit-after-pending-deletion','commit-restart-failure','legacy-success','offline-success') -and ((Get-Content $journal -Raw|ConvertFrom-Json).phase -ne 'RESTORATION_VERIFIED' -or (Get-FileHash $runtime).Hash -ne $binding.sourceSha256)) {throw 'operational restoration was not verified'}
    $installedWrapper = Join-Path $live 'bin\start-local-print-agent.cmd'
    $record = Get-Content $journal -Raw | ConvertFrom-Json
    if ($record.phase -in @('COMMITTED','COMMITTED_FENCED')) {
      if ((Get-FileHash -LiteralPath $installedWrapper).Hash -ine $record.targetWrapperSha256) {throw 'Upgraded wrapper differs from staged bytes'}
      $wrapperText = [IO.File]::ReadAllText($installedWrapper)
      foreach ($command in @('start','stop','restart','status')) {
        if (!$wrapperText.Contains("goto $command")) {throw "Missing upgraded launcher operation $command"}
      }
      if (!$wrapperText.Contains("PRINT_AGENT_BUILD_VERSION=$script:targetVersion")) {throw 'Upgraded wrapper does not pin the target version'}
    } elseif ((Get-FileHash -LiteralPath $installedWrapper).Hash -ine $binding.wrapperSha256) {
      throw 'Rollback did not restore the original launcher'
    }
    if($scenario -like 'legacy-*' -and (Test-Path -LiteralPath "$case\.mscqr\local-print-agent-state.json")){throw 'Legacy identity was silently migrated'}
    if($script:processes -ne $(if($scenario -eq 'offline-interrupted'){0}else{1}) -or (Get-FileHash $state).Hash -ne $binding.stateSha256 -or [IO.File]::ReadAllText("$live\unknown-pending.json") -ne 'preserve uncertain evidence' -or [IO.File]::ReadAllText("$journal.next") -ne 'unrelated recovery evidence') {throw 'identity, pending evidence or cardinality lost'}
    if($nativePair) {
      Assert-MscqrExistingIdentity $runtime $state $binding
      if((Get-FileHash "$live\agent.env").Hash -ine $binding.configurationSha256) {throw 'Native configuration changed.'}
      $expected=if($scenario -eq 'success'){$binding.targetSha256}else{$binding.sourceSha256}
      & $realSignedFileCheck $runtime $expected
      $name=if($scenario -eq 'success'){'upgrade'}else{'recovery'}
      $receipt=@{scenario=$scenario;phase=$record.phase;runtimeSha256=$expected;sourceRuntimeSha256=$binding.sourceSha256.ToLowerInvariant();targetRuntimeSha256=$binding.targetSha256.ToLowerInvariant();
        identityPreserved=$true;configurationPreserved=$true;journalPreserved=$true;uncertainWorkProtected=$true;
        boundaryModel='native-filesystem-and-runtimes;services-simulated'}
      [IO.File]::WriteAllText((Join-Path $EvidenceDirectory "$name.json"),($receipt|ConvertTo-Json -Compress))
    }
    if($script:realRegistry){
      if((Get-MscqrUninstallDigest (Get-MscqrUninstallSnapshot $live)) -cne $binding.uninstallRegistrationSha256){throw 'Source recovery did not restore the real registry.'}
      if((Get-Content (Join-Path $case 'maintenance-fence.json') -Raw|ConvertFrom-Json).state -cne 'FENCED'){throw 'Source recovery lost its fence.'}
      $script:injection='none';$script:consumed=$false
      $binding.attemptId=[guid]::NewGuid().ToString()
      [IO.File]::WriteAllText($auth,(@{endpoint='https://isolated.example.invalid/api/connector-upgrade/handoff';binding=$binding;token='synthetic-new-attempt'}|ConvertTo-Json -Depth 10))
      Invoke-MscqrUpgradeTransaction -Phase Prepare @args
      Invoke-MscqrUpgradeTransaction -Phase Activate @args
      # Model only Inno's version registration; the registry access and transaction remain real.
      Set-ItemProperty -LiteralPath $registryFixture -Name DisplayVersion -Value $script:targetVersion
      $script:backendReleased=$true
      Invoke-MscqrUpgradeTransaction -Phase Commit @args
      if((Get-Content $journal -Raw|ConvertFrom-Json).phase -cne 'COMMITTED' -or
        (Get-FileHash $runtime).Hash -cne $binding.targetSha256 -or
        (Get-FileHash $state).Hash -cne $binding.stateSha256 -or
        (Get-FileHash "$live\agent.env").Hash -cne $binding.configurationSha256 -or
        (Get-FileHash $startup).Hash -cne $binding.startupSha256 -or (Test-Path $auth)){throw 'Source subsequent upgrade did not commit preserved state.'}
      Assert-MscqrDispatchJournalLive (Get-Content $journal -Raw|ConvertFrom-Json).dispatchJournal
      Write-Host 'PASS source sequential ACTIVATED -> RESTORATION_VERIFIED -> new attempt -> COMMITTED (real filesystem/registry; signatures/backend/processes simulated; NOT signed qualification)'
    }
    Write-Host "PASS transaction $scenario (external boundaries simulated)"
  }
  if($nativePair) {return}
  # Execute the actual pinned HTTPS client contract with only its transport
  # mocked. Never permit a local header to redirect the authenticated authority,
  # or truthy JSON strings to stand in for verified Boolean results.
  $malformed=Join-Path $fixture 'malformed-private.json'
  [IO.File]::WriteAllText($malformed,'{"token":"synthetic-sensitive-token-fragment')
  $failed=$false
  try {Read-MscqrJson $malformed | Out-Null}catch{
    $failed=$true
    if($_.Exception.Message.Contains('synthetic-sensitive-token-fragment')){throw 'Private JSON leaked into diagnostics'}
  }
  if(-not $failed){throw 'Malformed private JSON was accepted'}
  $parseErrors=$null
  $ast=[Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot\..\local-print-agent\install\windows\connector-upgrade-transaction.ps1",[ref]$null,[ref]$parseErrors)
  if($parseErrors){throw 'Production transaction script did not parse.'}
  $wire=$ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-MscqrMaintenance'},$true)
  Invoke-Expression $wire.Extent.Text.Replace('function Invoke-MscqrMaintenance','function Invoke-MscqrMaintenanceWireFixture').Replace('__MSCQR_MAINTENANCE_API_ORIGIN__','https://isolated.example.invalid')
  function Invoke-RestMethod {param($Uri,$Method,$Headers,$ContentType,$Body,$TimeoutSec,$MaximumRedirection) $script:wireCalls++;return $script:wireReply}
  $wireBinding=[pscustomobject]@{printerId='synthetic';tenantId='synthetic-tenant'}
  $wireAuth=[pscustomobject]@{endpoint='https://isolated.example.invalid/api/connector-upgrade/handoff';token='synthetic'}
  $script:wireCalls=0
  $script:wireReply=[pscustomobject]@{success=$true;data=[pscustomobject]@{authorized=$true;dispatchFenced=$true;binding=$wireBinding}}
  Invoke-MscqrMaintenanceWireFixture $wireAuth 'verify' $wireBinding
  foreach($attack in @('browser-credentials','wrong-origin','legacy-endpoint','string-authorization','unfenced','wrong-tenant')) {
    $callsBefore=$script:wireCalls
    $wireAuth.PSObject.Properties.Remove('headers')
    $wireAuth.endpoint='https://isolated.example.invalid/api/connector-upgrade/handoff'
    $script:wireReply.data.authorized=$true;$script:wireReply.data.dispatchFenced=$true;$script:wireReply.data.binding=$wireBinding
    switch($attack) {
      'browser-credentials' {$wireAuth | Add-Member headers ([pscustomobject]@{Authorization='Bearer synthetic'})}
      'wrong-origin' {$wireAuth.endpoint='https://attacker.example.invalid/api/connector-upgrade/handoff'}
      'legacy-endpoint' {$wireAuth.endpoint='https://isolated.example.invalid/api/manufacturer/printers/synthetic/maintenance'}
      'string-authorization' {$script:wireReply.data.authorized='true'}
      'unfenced' {$script:wireReply.data.dispatchFenced=$false}
      'wrong-tenant' {$script:wireReply.data.binding=[pscustomobject]@{printerId='synthetic';tenantId='wrong'}}
    }
    $failed=$false
    try {Invoke-MscqrMaintenanceWireFixture $wireAuth 'verify' $wireBinding}catch{$failed=$true}
    if(-not $failed){throw "Maintenance wire attack accepted: $attack"}
    if($attack -in @('browser-credentials','wrong-origin','legacy-endpoint') -and $script:wireCalls -ne $callsBefore){throw 'Invalid authority reached the transport'}
    Write-Host "PASS maintenance client $attack rejection (transport simulated)"
  }
  # The actual-installer runner uses loopback TLS for the unchanged production-pinned authority.
  Invoke-Expression $wire.Extent.Text.Replace('function Invoke-MscqrMaintenance','function Invoke-MscqrProductionMaintenanceFixture').Replace('__MSCQR_MAINTENANCE_API_ORIGIN__','https://mscqr.com')
  $wireAuth=[pscustomobject]@{endpoint='https://mscqr.com/api/connector-upgrade/handoff';token='synthetic'}
  $script:wireReply=[pscustomobject]@{success=$true;data=[pscustomobject]@{authorized=$true;dispatchFenced=$true;binding=$wireBinding}}
  Invoke-MscqrProductionMaintenanceFixture $wireAuth 'verify' $wireBinding
  $callsBefore=$script:wireCalls
  $wireAuth.endpoint='https://isolated.example.invalid/api/connector-upgrade/handoff'
  try {Invoke-MscqrProductionMaintenanceFixture $wireAuth 'verify' $wireBinding;throw 'Production origin accepted isolated authority'}
  catch {if($_.Exception.Message -cne 'Invalid authenticated maintenance endpoint.'){throw}}
  if($script:wireCalls -ne $callsBefore){throw 'Wrong production authority reached the transport'}
  Write-Host 'PASS production-pinned maintenance authority (transport simulated)'
} finally {
  $cleanupClock=[Diagnostics.Stopwatch]::StartNew()
  if($nativePair){[Console]::WriteLine("MSCQR START remove-transaction-fixtures 45s $([DateTime]::UtcNow.ToString('o'))")}
  $env:USERPROFILE=$nativeOriginalUserProfile
  if($script:sourceRegistryOwned){Microsoft.PowerShell.Management\Remove-Item -LiteralPath $registryFixture -Recurse -Force}
  $resolved=[IO.Path]::GetFullPath($fixture)
  if(-not $resolved.StartsWith([IO.Path]::GetTempPath(),[StringComparison]::OrdinalIgnoreCase)){throw 'unsafe fixture cleanup'}
  try {
    Remove-Item -LiteralPath $resolved -Recurse -Force
    if($nativePair){[Console]::WriteLine("MSCQR PASS remove-transaction-fixtures $($cleanupClock.ElapsedMilliseconds)ms $([DateTime]::UtcNow.ToString('o'))")}
  } catch {
    if($nativePair){[Console]::WriteLine("MSCQR FAIL remove-transaction-fixtures $($cleanupClock.ElapsedMilliseconds)ms $($_.Exception.GetType().Name) $([DateTime]::UtcNow.ToString('o'))")}
    throw
  }
}
