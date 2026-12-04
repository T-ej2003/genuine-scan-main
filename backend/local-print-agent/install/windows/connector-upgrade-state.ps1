# Discovery is read-only. Matching duplicates are retained, not deleted or
# silently migrated. The selected source and the complete snapshot are bound
# to authenticated maintenance before any installation file is changed.
function Assert-MscqrStateOwnership([string]$Path) {
  Assert-MscqrPlainPath $Path
  $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
  if($item.PSIsContainer){throw 'Connector state must be a regular file.'}
  $owner=(Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
  if($owner -notin @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value,'S-1-5-18')) {throw 'Connector state has unexpected ownership; preserve it for reconciliation.'}
}
function Get-MscqrStateSnapshot([string[]]$Paths) {
  return @(foreach($p in $Paths | Sort-Object -Unique) {
    $full=[IO.Path]::GetFullPath($p)
    Assert-MscqrPlainPath $full
    $exists=Test-Path -LiteralPath $full
    $hash='MISSING';$ownerSid=''
    if($exists){Assert-MscqrStateOwnership $full;$hash=(Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant();$ownerSid=(Get-Acl -LiteralPath $full).GetOwner([Security.Principal.SecurityIdentifier]).Value}
    [pscustomobject]@{path=$full;exists=[bool]$exists;sha256=$hash;ownerSid=$ownerSid}
  })
}
function Get-MscqrStateDiscoveryDigest($Snapshot) {
  $text=(@($Snapshot | Sort-Object path | ForEach-Object {"$($_.path.ToLowerInvariant())|$($_.sha256)|$($_.ownerSid)`n"}) -join '')
  $sha=[Security.Cryptography.SHA256]::Create()
  try {return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text)))).Replace('-','').ToLowerInvariant()} finally {$sha.Dispose()}
}
function Assert-MscqrStateDiscovery($Discovery) {
  $current=Get-MscqrStateSnapshot @($Discovery.candidates.path)
  if((Get-MscqrStateDiscoveryDigest $current) -cne $Discovery.sha256){throw 'Connector identity locations changed during upgrade. Preserve all evidence and remain fenced.'}
}
function Get-MscqrIdentityEvidence([string]$Candidate,[string]$StateFile) {
  $previous=$env:PRINT_AGENT_STATE_FILE
  try {
    $env:PRINT_AGENT_STATE_FILE=$StateFile
    $result=(& $Candidate --validate-state | Out-String) | ConvertFrom-Json -ErrorAction Stop
    if($LASTEXITCODE -ne 0 -or $result.ok -isnot [bool] -or -not $result.ok -or $result.stateSemanticSha256 -notmatch '^[a-f0-9]{64}$') {throw 'Invalid state evidence.'}
    return $result
  } catch {throw 'Connector identity validation failed. Preserve the original state; do not re-pair or regenerate keys.'}
  finally {$env:PRINT_AGENT_STATE_FILE=$previous}
}
function Resolve-MscqrUpgradeState([string]$UserProfile,[string]$LiveDirectory,[string]$Candidate) {
  $modern=Join-Path $UserProfile '.mscqr\local-print-agent-state.json'
  $legacy=Join-Path $UserProfile '.authenticqr\local-print-agent-state.json'
  $paths=@($modern,$legacy);$configured=$null
  $environmentFile=Join-Path $LiveDirectory 'agent.env'
  if(Test-Path -LiteralPath $environmentFile) {
    Assert-MscqrPlainPath $environmentFile
    # The installed CMD wrapper uses %%~A, which also accepts a quoted key.
    $settings=@([IO.File]::ReadAllLines($environmentFile) | Where-Object {$_ -match '(?i)^(?:PRINT_AGENT_STATE_FILE|"PRINT_AGENT_STATE_FILE")='})
    if($settings.Count -gt 1){throw 'Multiple configured connector state locations require reconciliation.'}
    if($settings.Count -eq 1) {
      $configured=$settings[0].Substring($settings[0].IndexOf('=')+1).Trim('"')
      if([string]::IsNullOrWhiteSpace($configured)){throw 'Configured connector state location is empty.'}
      if(-not [IO.Path]::IsPathRooted($configured)){$configured=Join-Path (Join-Path $LiveDirectory 'bin') $configured}
      $configured=[IO.Path]::GetFullPath($configured);$paths+=@($configured)
    }
  }
  if($env:PRINT_AGENT_STATE_FILE -and -not $configured){throw 'An ambient connector state override requires a verified persistent startup configuration before upgrade.'}
  $snapshot=Get-MscqrStateSnapshot $paths
  $existing=@($snapshot | Where-Object exists)
  if(-not $existing.Count){throw 'Existing installation has no connector identity. Do not initialize a new identity during upgrade.'}
  if($configured -and -not (Test-Path -LiteralPath $configured -PathType Leaf)){throw 'Configured connector identity is missing; fallback is not authorized.'}
  $evidence=@($existing | ForEach-Object {Get-MscqrIdentityEvidence $Candidate $_.path})
  if(@($evidence.stateSemanticSha256 | Select-Object -Unique).Count -ne 1){throw 'Connector state locations conflict in identity, registration, settings or recovery data. Preserve and reconcile all copies.'}
  $selected=if($configured){$configured}elseif(Test-Path -LiteralPath $modern -PathType Leaf){$modern}else{$legacy}
  return [pscustomobject]@{selectedPath=[IO.Path]::GetFullPath($selected);candidates=$snapshot;sha256=(Get-MscqrStateDiscoveryDigest $snapshot);policy='PRESERVE_SOURCE_MATCHING_DUPLICATES_PREFER_MODERN'}
}

# Classify only the installation owned by this AppId. A retained identity is
# deliberately distinct from a complete installation and is never initialized
# again by the reinstall path.
function Assert-MscqrOwnedStartupLauncher([string]$Startup,[string]$Wrapper) {
  Assert-MscqrPlainPath $Startup
  if(-not (Test-Path -LiteralPath $Startup)) {return}
  $expected=@("Set WshShell = CreateObject(`"WScript.Shell`")", "WshShell.Run chr(34) & `"$Wrapper`" & chr(34), 0, False") -join "`n"
  if(-not (Test-Path -LiteralPath $Startup -PathType Leaf) -or
      (Get-Content -LiteralPath $Startup -Raw).Replace("`r`n","`n").TrimEnd() -cne $expected) {
    throw 'Startup registration does not match the generated connector launcher.'
  }
}

function Get-MscqrInstallationClassification([string]$UserProfile,[string]$LiveDirectory,[string]$Candidate,[string]$TargetVersion,[switch]$Repair) {
  $live=[IO.Path]::GetFullPath($LiveDirectory).TrimEnd('\')
  $startup=Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\MSCQR Connector.vbs'
  $registry='HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{D9B7502F-CB24-4A65-B84F-A5D9390C0D8A}_is1'
  $required=@((Join-Path $live 'bin\mscqr-local-print-agent.exe'),
    (Join-Path $live 'bin\start-local-print-agent.cmd'),
    (Join-Path $live 'unins000.exe'),(Join-Path $live 'unins000.dat'),
    (Join-Path $live 'Install Connector.cmd'),(Join-Path $live 'connector-upgrade-transaction.ps1'),$startup)
  foreach($item in $required) {Assert-MscqrPlainPath $item}
  $present=@($required | Where-Object {Test-Path -LiteralPath $_ -PathType Leaf})
  $registered=Test-Path -LiteralPath $registry
  if($registered -and $TargetVersion) {
    $version=(Get-MscqrUninstallSnapshot $live | Where-Object name -eq 'DisplayVersion').value
    if($version -cnotmatch '^\d+\.\d+\.\d+(?:\.\d+)?$') {throw 'Connector setup requires a verified installed version.'}
    if([version]$version -gt [version]$TargetVersion) {throw 'Connector setup cannot install an older version.'}
  }
  $modern=Join-Path $UserProfile '.mscqr\local-print-agent-state.json'
  $legacy=Join-Path $UserProfile '.authenticqr\local-print-agent-state.json'
  $environment=Join-Path $live 'agent.env'
  # A configured custom state path is validated by the existing discovery
  # function; the configuration file is sufficient to enter that path.
  $identityCandidatePresent=(Test-Path -LiteralPath $modern) -or (Test-Path -LiteralPath $legacy) -or
    (Test-Path -LiteralPath $environment)
  $journal=Join-Path $UserProfile '.mscqr\dispatch-journal'
  $outbox="$journal.completion-receipts-v1"
  Assert-MscqrPlainPath $outbox
  if($present.Count -eq $required.Count -and $registered) {
    if(-not $identityCandidatePresent) {throw 'INCONSISTENT_INSTALLATION: installed connector identity is missing.'}
    Get-MscqrUninstallSnapshot $live | Out-Null
    $discovery=Resolve-MscqrUpgradeState $UserProfile $live $Candidate
    Get-MscqrDispatchJournalFiles $journal | Out-Null
    return 'EXISTING_INSTALL_UPGRADE'
  }
  if($present.Count -gt 0 -or $registered) {
    $runtime=$required[0];$wrapper=$required[1];$uninstaller=$required[2]
    if(-not $TargetVersion -or (Test-Path -LiteralPath $runtime)) {
      throw 'INCONSISTENT_INSTALLATION: installed executable, startup or AppId registration is incomplete. Preserve all files for review.'
    }
    Assert-MscqrStoppedInstallation
    if(Test-Path -LiteralPath $uninstaller -PathType Leaf) {
      Assert-MscqrSignedFile $uninstaller (Get-FileHash -LiteralPath $uninstaller -Algorithm SHA256).Hash
    } elseif(-not $registered -and -not (Test-Path -LiteralPath $startup -PathType Leaf)) {
      throw 'Partial application files have no verified connector registration.'
    }
    Assert-MscqrOwnedStartupLauncher $startup $wrapper
    $upgradeRecord=Join-Path (Split-Path $live) 'connector-upgrade\transaction.json'
    Assert-MscqrPlainPath $upgradeRecord
    if((Test-Path -LiteralPath $upgradeRecord) -and (Read-MscqrJson $upgradeRecord).phase -cne 'COMMITTED') {
      throw 'Interrupted upgrade must use the existing authenticated recovery path.'
    }
    $retain=$identityCandidatePresent
    if($retain) {Resolve-MscqrUpgradeState $UserProfile $live $Candidate | Out-Null}
    if((Test-Path -LiteralPath $journal) -or (Test-Path -LiteralPath $outbox)) {
      if(-not $retain) {throw 'Retained dispatch journal has no verified connector identity.'}
      Get-MscqrDispatchJournalFiles $journal | Out-Null
    }
    if(-not $Repair) {return 'PARTIAL_INSTALL_REPAIR'}
    if(Test-Path -LiteralPath $startup) {Remove-Item -LiteralPath $startup -Force}
    # Inno reuses the canonical AppId and rewrites its installation registration.
    if($retain) {return 'RETAINED_STATE_REINSTALL'}
    return 'CLEAN_INSTALL'
  }
  if(Test-Path -LiteralPath $live -PathType Container) {
    foreach($entry in @(Get-ChildItem -LiteralPath $live -Force)) {
      if($entry.Name -eq 'bin' -and $entry.PSIsContainer -and
         -not ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
         -not @(Get-ChildItem -LiteralPath $entry.FullName -Force).Count) {continue}
      if($entry.Name -notin @('agent.env','install-result.json','logs') -or
         ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'INCONSISTENT_INSTALLATION: unexpected files remain in the connector application directory.'
      }
    }
  }
  Assert-MscqrStoppedInstallation
  if($identityCandidatePresent) {
    $discovery=Resolve-MscqrUpgradeState $UserProfile $live $Candidate
    if(Test-Path -LiteralPath $environment) {Assert-MscqrPlainPath $environment}
    Get-MscqrDispatchJournalFiles $journal | Out-Null
    return 'RETAINED_STATE_REINSTALL'
  }
  if((Test-Path -LiteralPath $journal) -or (Test-Path -LiteralPath $outbox)) {
    throw 'INCONSISTENT_INSTALLATION: retained configuration or journal exists without a valid identity.'
  }
  return 'CLEAN_INSTALL'
}
