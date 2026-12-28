# Runs the real programs on Windows itself: a server, and this computer as a
# device, first from a terminal and then as a service, with a real network
# adapter. It changes the computer it runs on (an adapter, firewall rules, a
# service, C:\ProgramData\knock-knock), so it is for a machine made for tests,
# and it stops before changing anything on a computer that is a device already.
# Run it as an administrator: $env:KNOCK_TEST_ADAPTER = 1; test\e2e\windows.ps1
$ErrorActionPreference = 'Stop'
if ($env:KNOCK_TEST_ADAPTER -ne '1') { throw 'this changes the computer it runs on; set KNOCK_TEST_ADAPTER=1 on a machine made for tests' }
$state = Join-Path $env:ProgramData 'knock-knock'
if (Test-Path $state) { throw "$state is there already: this computer is a device, and this test would take its place" }
if (Get-Service knock -ErrorAction SilentlyContinue) { throw 'a knock service is installed here already' }

Set-Location (Join-Path $PSScriptRoot '..\..')
$work = Join-Path ([IO.Path]::GetTempPath()) "knock-e2e-$PID"
New-Item -ItemType Directory $work | Out-Null
$env:KNOCK_ADMIN_DIR = Join-Path $work 'admin'
$knock = Join-Path $work 'knock.exe'
$server = $null
$up = $null

function Check($what) { if ($LASTEXITCODE -ne 0) { throw "FAILED: $what" } }
function WaitFor($what, [scriptblock]$test) {
  foreach ($i in 1..150) {
    try { if (& $test) { return } } catch { }
    Start-Sleep -Milliseconds 200
  }
  throw "FAILED: $what"
}
function Status { (& $knock status 2>$null | Out-String) }
function Rules { @(Get-NetFirewallRule -Group 'knock-knock' -ErrorAction SilentlyContinue).Count }

try {
  go build -o "$work/" ./cmd/...
  Check 'building'

  $server = Start-Process (Join-Path $work 'knock-server.exe') -PassThru -NoNewWindow `
    -ArgumentList '--data', (Join-Path $work 'server'), '--listen', '127.0.0.1:8443', '--advertise', '127.0.0.1:8443' `
    -RedirectStandardOutput (Join-Path $work 'server.out') -RedirectStandardError (Join-Path $work 'server.err')
  WaitFor 'claim link' { Select-String -Path (Join-Path $work 'server.out') -Pattern 'knock://' -Quiet }
  $claim = (Select-String -Path (Join-Path $work 'server.out') -Pattern 'knock://\S+').Matches[0].Value
  $claim | & $knock create -
  Check 'creating the network'
  'allow * -> *: any' | & $knock policy apply - --yes
  Check 'applying the rules'

  Write-Host '== join'
  $link = (& $knock invite | Select-String -Pattern 'knock://\S+').Matches[0].Value
  $link | & $knock join - --name win
  Check 'joining'
  $acl = Get-Acl $state
  $others = @($acl.Access | Where-Object { $_.IdentityReference -notin 'NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators' })
  if (-not $acl.AreAccessRulesProtected -or $others.Count -gt 0) { throw "FAILED: the folder with the device's keys lets in $($others.IdentityReference)" }

  Write-Host '== up, from a terminal'
  $up = Start-Process $knock -ArgumentList 'up' -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $work 'up.out') -RedirectStandardError (Join-Path $work 'up.err')
  WaitFor 'the device to reach its server' { (Status) -match 'Server: connected' }
  Status
  $ip = (Get-NetIPAddress -InterfaceAlias knock -AddressFamily IPv4).IPAddress
  if ($ip -ne '100.80.0.1') { throw "FAILED: the adapter has $ip" }
  if (-not (Test-Connection 100.80.0.1 -Count 1 -Quiet)) { throw 'FAILED: this computer does not answer at its own address' }
  if ((Rules) -ne 2) { throw "FAILED: $(Rules) firewall rules, want 2" }
  & $knock doctor
  Stop-Process -Id $up.Id -Force
  $up.WaitForExit()
  $up = $null

  Write-Host '== as a service'
  & $knock service install --port 41999
  Check 'installing the service'
  WaitFor 'the service to reach its server' { (Status) -match 'Server: connected' }
  $service = Get-Service knock
  if ($service.Status -ne 'Running' -or $service.StartType -ne 'Automatic') { throw "FAILED: the service is $($service.Status), $($service.StartType)" }
  $command = (Get-CimInstance Win32_Service -Filter "Name='knock'").PathName
  if ($command -ne "`"$env:ProgramFiles\knock-knock\knock.exe`" up --port 41999") { throw "FAILED: the service runs $command" }

  Write-Host '== the service starts again by itself'
  Stop-Process -Id (Get-CimInstance Win32_Service -Filter "Name='knock'").ProcessId -Force
  WaitFor 'the service to come back' { (Get-Service knock).Status -eq 'Running' -and (Status) -match 'Server: connected' }

  Write-Host '== remove the service'
  & $knock service remove
  Check 'removing the service'
  WaitFor 'the service to be gone' { -not (Get-Service knock -ErrorAction SilentlyContinue) }
  if ((Rules) -ne 0) { throw "FAILED: $(Rules) firewall rules left behind" }
  if (Get-NetAdapter -Name knock -ErrorAction SilentlyContinue) { throw 'FAILED: the adapter is still there' }
  Write-Host 'PASSED'
}
catch {
  foreach ($f in (Join-Path $work 'server.err'), (Join-Path $work 'up.err'), (Join-Path $state 'knock.log')) {
    if (Test-Path $f) { Write-Host "--- $f"; Get-Content $f -Tail 40 }
  }
  throw
}
finally {
  # Only what this script started and made.
  if ($up) { Stop-Process -Id $up.Id -Force -ErrorAction SilentlyContinue }
  if (Get-Service knock -ErrorAction SilentlyContinue) { & $knock service remove }
  if ($server) { Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue }
  Get-NetFirewallRule -Group 'knock-knock' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  Remove-Item -Recurse -Force $state, (Join-Path $env:ProgramFiles 'knock-knock'), $work -ErrorAction SilentlyContinue
}
