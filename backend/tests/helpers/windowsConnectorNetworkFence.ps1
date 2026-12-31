# Test-only isolation shared by disposable native qualification and Windows PR validation.
function Assert-MscqrQualificationNetworkFence($Name,$Program) {
  $rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -Name $Name -ErrorAction Stop)
  if($rules.Count -ne 1 -or $rules[0].Enabled -ne 'True' -or $rules[0].Direction -ne 'Outbound' -or
      $rules[0].Action -ne 'Block' -or $rules[0].Profile -ne 'Any') {throw 'Qualification firewall rule is not effective.'}
  $application=$rules[0]|Get-NetFirewallApplicationFilter
  $addresses=$rules[0]|Get-NetFirewallAddressFilter
  if($application.Program -ine [IO.Path]::GetFullPath($Program) -or
      @($addresses.RemoteAddress).Count -ne 1 -or $addresses.RemoteAddress -ne 'Any') {throw 'Qualification firewall filters differ.'}
  if(@(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object Enabled -ne 'True').Count) {throw 'Windows Firewall must remain enabled.'}
}
function Remove-MscqrQualificationNetworkFence($Name,$Program) {
  if($Name -cnotmatch '^mscqr-native-pair-[a-f0-9]{32}$') {throw 'Unrelated firewall rule refused.'}
  $rules=@(Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue)
  foreach($rule in $rules) {
    if(($rule|Get-NetFirewallApplicationFilter).Program -ine [IO.Path]::GetFullPath($Program)) {throw 'Unrelated firewall program refused.'}
    $rule|Remove-NetFirewallRule -ErrorAction Stop
  }
  if(@(Get-NetFirewallRule -PolicyStore ActiveStore -Name $Name -ErrorAction SilentlyContinue).Count) {throw 'Qualification firewall cleanup failed.'}
}
function Add-MscqrQualificationNetworkFence($Name,$Program) {
  if($Name -cnotmatch '^mscqr-native-pair-[a-f0-9]{32}$' -or
      @(Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue).Count) {throw 'Unrelated or existing firewall rule refused.'}
  try {
    New-NetFirewallRule -Name $Name -DisplayName $Name -Direction Outbound -Program ([IO.Path]::GetFullPath($Program)) `
      -RemoteAddress Any -Profile Any -Enabled True -Action Block -ErrorAction Stop | Out-Null
    Assert-MscqrQualificationNetworkFence $Name $Program
  } catch {
    Remove-MscqrQualificationNetworkFence $Name $Program
    throw
  }
}
