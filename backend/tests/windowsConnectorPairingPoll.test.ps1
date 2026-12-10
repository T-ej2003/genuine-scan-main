$ErrorActionPreference = 'Stop'
$installer = Join-Path $PSScriptRoot '../local-print-agent/install/windows'
$source = Join-Path $installer 'connector-upgrade-transaction.ps1'
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$null, [ref]$errors)
if ($errors.Count) { throw $errors[0].Message }
$acquire = $ast.Find({ param($node)
  $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Acquire-MscqrUpgradeAuthorization'
}, $true)
$loop = $acquire.Find({ param($node)
  $node -is [Management.Automation.Language.ForStatementAst] -and $node.Extent.Text.Contains('/api/connector-upgrade/pairing/poll')
}, $true)
$validation = $acquire.Find({ param($node)
  $node -is [Management.Automation.Language.IfStatementAst] -and $node.Extent.Text.Contains("throw 'Upgrade authorization was not received.'")
}, $true)
if (-not $loop -or -not $validation) { throw 'Expected installer polling and response validation.' }
$poll = [scriptblock]::Create("$($loop.Extent.Text)`n$($validation.Extent.Text)`n`$reply")

$base = 'https://mscqr.example.invalid'
$pairingId = [guid]::NewGuid().ToString()
$secret = 'a' * 64
$token = 'b' * 64
function Start-Sleep { param($Seconds) if ($Seconds -ne 30) { throw 'Polling interval changed.' } }
function Invoke-WebRequest {
  [CmdletBinding()]
  param($Uri, [switch]$UseBasicParsing, $Method, $Body, $ContentType, $TimeoutSec, $MaximumRedirection)
  if (-not $UseBasicParsing) { throw 'Windows PowerShell 5.1 pairing requires basic parsing.' }
  if ($Uri -cne "$base/api/connector-upgrade/pairing/poll" -or $Method -ne 'Post' -or
      $ContentType -ne 'application/json' -or $TimeoutSec -ne 20 -or $MaximumRedirection -ne 0) {
    throw 'Pairing poll request protections changed.'
  }
  $request = ConvertFrom-Json $Body
  if ($request.pairingId -cne $pairingId -or $request.secret -cne $secret) { throw 'Pairing request binding changed.' }
  $script:calls++
  $code = $case.responses[$script:calls - 1]
  if ($code -eq 403) { throw 'Fixture HTTP 403' }
  $content = if ($code -eq 200) { @{success=$true;token=$token} | ConvertTo-Json -Compress } else { '{"success":false,"pending":true}' }
  return [pscustomobject]@{StatusCode=$code; Content=$content}
}
foreach ($case in @(
  @{name='pending then complete';responses=@(202,200);error=$null},
  @{name='complete immediately';responses=@(200);error=$null},
  @{name='rejected';responses=@(403);error='Fixture HTTP 403'},
  @{name='expired after pending';responses=@(202,403);error='Fixture HTTP 403'},
  @{name='pending through polling deadline';responses=@(202) * 30;error='Upgrade authorization was not received.'},
  @{name='unexpected HTTP status';responses=@(201);error='Upgrade authorization pairing was rejected.'}
)) {
  $script:calls = 0
  $errorMessage = $null
  $reply = $null
  try { $reply = & $poll } catch { $errorMessage = $_.Exception.Message }
  if ($errorMessage -ne $case.error -or $script:calls -ne $case.responses.Count -or
      (-not $case.error -and $reply.token -cne $token) -or ($case.error -and $null -ne $reply)) {
    throw "Pairing poll fixture failed: $($case.name), error: $errorMessage"
  }
  Write-Host "PASS pairing poll: $($case.name)"
}
