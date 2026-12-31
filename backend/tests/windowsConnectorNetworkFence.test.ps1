$ErrorActionPreference='Stop'
if($env:OS -cne 'Windows_NT' -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
  throw 'Firewall enforcement requires a disposable GitHub-hosted Windows runner.'
}
. "$PSScriptRoot\helpers\windowsConnectorNetworkFence.ps1"
$directory=Join-Path ([IO.Path]::GetTempPath()) ('mscqr-network-test-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $directory | Out-Null
$program=Join-Path $directory 'network-probe.exe'
$name='mscqr-native-pair-'+[guid]::NewGuid().ToString('N')
$listeners=@()
try {
  Add-Type -OutputAssembly $program -OutputType ConsoleApplication -TypeDefinition @'
using System;
using System.Net;
using System.Net.Sockets;
public class NetworkProbe {
  public static int Main(string[] args) {
    try {
      IPAddress address=IPAddress.Parse(args[0]);
      using(var client=new TcpClient(address.AddressFamily)) {
        if(address.IsIPv4MappedToIPv6) client.Client.DualMode=true;
        var connected=client.ConnectAsync(address,int.Parse(args[1]));
        return connected.Wait(4000) && client.Connected ? 0 : 1;
      }
    } catch { return 1; }
  }
}
'@
  # Ask the real Windows provider about every address from the failed invocation.
  foreach($address in @('0.0.0.0-126.255.255.255','128.0.0.0-255.255.255.255','::/0')) {
    $probe='mscqr-native-address-'+[guid]::NewGuid().ToString('N')
    try {
      New-NetFirewallRule -Name $probe -DisplayName $probe -Program $program -Direction Outbound -Action Block -Enabled False -RemoteAddress $address -ErrorAction Stop | Out-Null
      Write-Host "ADDRESS_ACCEPTED $address"
    } catch {Write-Host "ADDRESS_REJECTED $address : $($_.Exception.Message)"}
    finally {Get-NetFirewallRule -Name $probe -ErrorAction SilentlyContinue|Remove-NetFirewallRule}
  }
  foreach($address in @('127.0.0.1','::1')) {
    $listener=New-Object Net.Sockets.TcpListener([Net.IPAddress]::Parse($address),0)
    $listener.Start();$listeners+=,$listener
  }
  $external=@([Net.Dns]::GetHostAddresses('api.github.com')|Where-Object AddressFamily -eq InterNetwork)[0].IPAddressToString
  & $program $external 443
  if($LASTEXITCODE -ne 0){throw 'External IPv4 positive control unavailable.'}
  $mapped='::ffff:'+$external
  & $program $mapped 443
  if($LASTEXITCODE -ne 0){throw 'IPv6 socket positive control unavailable.'}
  $ipv6=@([Net.Dns]::GetHostAddresses('www.cloudflare.com')|Where-Object AddressFamily -eq InterNetworkV6)[0].IPAddressToString
  & $program $ipv6 443
  $ipv6Routed=$LASTEXITCODE -eq 0
  Write-Host "NATIVE_EXTERNAL_IPV6_POSITIVE_CONTROL=$ipv6Routed"
  # Real rule creation must be undone even when setup fails after creation.
  & {
    function Assert-MscqrQualificationNetworkFence {throw 'injected setup verification failure'}
    try {Add-MscqrQualificationNetworkFence $name $program;throw 'Setup failure was not exercised'}
    catch {if($_.Exception.Message -cne 'injected setup verification failure'){throw}}
  }
  if(@(Get-NetFirewallRule -PolicyStore ActiveStore -Name $name -ErrorAction SilentlyContinue).Count) {throw 'Partial setup left a firewall rule behind.'}
  & $program $external 443
  if($LASTEXITCODE -ne 0){throw 'Partial setup cleanup did not restore connectivity.'}
  foreach($phase in @('fenced','restored')) {
    try {
      Add-MscqrQualificationNetworkFence $name $program
      try {Remove-MscqrQualificationNetworkFence $name (Join-Path $directory 'unrelated.exe');throw 'Unrelated program cleanup was accepted'}
      catch {if($_.Exception.Message -cne 'Unrelated firewall program refused.'){throw}}
      Assert-MscqrQualificationNetworkFence $name $program
      foreach($target in @($external,$mapped,$ipv6)) {
        & $program $target 443
        if($LASTEXITCODE -eq 0){throw "External connection escaped the program fence: $target"}
      }
      foreach($listener in $listeners) {
        & $program $listener.LocalEndpoint.Address.IPAddressToString $listener.LocalEndpoint.Port
        if($LASTEXITCODE -ne 0){throw 'Required loopback communication was blocked.'}
        $listener.AcceptTcpClient().Dispose()
      }
      # A different executable must retain connectivity: the fence is program-specific.
      $control=New-Object Net.Sockets.TcpClient
      try {if(-not $control.ConnectAsync($external,443).Wait(4000) -or -not $control.Connected){throw 'Unrelated program was blocked.'}} finally {$control.Dispose()}
      if($phase -eq 'fenced'){throw 'injected qualification interruption'}
    } catch {if($_.Exception.Message -cne 'injected qualification interruption'){throw}}
    finally {Remove-MscqrQualificationNetworkFence $name $program}
    & $program $external 443
    if($LASTEXITCODE -ne 0){throw 'Connectivity was not restored after cleanup.'}
  }
  Write-Host 'PASS real Windows firewall filters, external blocking, IPv4/IPv6 loopback, program scope and interrupted cleanup'
} finally {
  try {Remove-MscqrQualificationNetworkFence $name $program} finally {
    foreach($listener in $listeners){$listener.Stop()}
    Remove-Item -LiteralPath $directory -Recurse -Force
  }
}
