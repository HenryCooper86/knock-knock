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
$knk = Join-Path $work 'knk.exe'
$server = $null
$up = $null
$hub = $null

function Check($what) { if ($LASTEXITCODE -ne 0) { throw "FAILED: $what" } }
function WaitFor($what, [scriptblock]$test) {
  foreach ($i in 1..150) {
    try { if (& $test) { return } } catch { }
    Start-Sleep -Milliseconds 200
  }
  throw "FAILED: $what"
}
function Status { (& $knk status 2>$null | Out-String) }
function Rules { @(Get-NetFirewallRule -Group 'knock-knock' -ErrorAction SilentlyContinue).Count }

try {
  go build -o "$work/" ./cmd/...
  Check 'building'

  $server = Start-Process (Join-Path $work 'knock-server.exe') -PassThru -NoNewWindow `
    -ArgumentList '--data', (Join-Path $work 'server'), '--listen', '127.0.0.1:8443', '--advertise', '127.0.0.1:8443' `
    -RedirectStandardOutput (Join-Path $work 'server.out') -RedirectStandardError (Join-Path $work 'server.err')
  WaitFor 'claim link' { Select-String -Path (Join-Path $work 'server.out') -Pattern 'knock://' -Quiet }
  $claim = (Select-String -Path (Join-Path $work 'server.out') -Pattern 'knock://\S+').Matches[0].Value
  $claim | & $knk create -
  Check 'creating the network'
  'allow * -> *: any' | & $knk policy apply - --yes
  Check 'applying the rules'

  Write-Host '== join'
  $link = (& $knk invite | Select-String -Pattern 'knock://\S+').Matches[0].Value
  $link | & $knk join - --name win
  Check 'joining'
  $acl = Get-Acl $state
  $others = @($acl.Access | Where-Object { $_.IdentityReference -notin 'NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators' })
  if (-not $acl.AreAccessRulesProtected -or $others.Count -gt 0) { throw "FAILED: the folder with the device's keys lets in $($others.IdentityReference)" }

  Write-Host '== up, from a terminal'
  $up = Start-Process $knk -ArgumentList 'up' -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $work 'up.out') -RedirectStandardError (Join-Path $work 'up.err')
  WaitFor 'the device to reach its server' { (Status) -match 'Server: connected' }
  Status
  $ip = (Get-NetIPAddress -InterfaceAlias knock -AddressFamily IPv4).IPAddress
  if ($ip -ne '100.80.0.1') { throw "FAILED: the adapter has $ip" }
  if (-not (Test-Connection 100.80.0.1 -Count 1 -Quiet)) { throw 'FAILED: this computer does not answer at its own address' }
  if ((Rules) -ne 2) { throw "FAILED: $(Rules) firewall rules, want 2" }
  & $knk doctor
  Stop-Process -Id $up.Id -Force
  $up.WaitForExit()
  $up = $null

  Write-Host '== as a service'
  & $knk service install --port 41999
  Check 'installing the service'
  WaitFor 'the service to reach its server' { (Status) -match 'Server: connected' }
  $service = Get-Service knock
  if ($service.Status -ne 'Running' -or $service.StartType -ne 'Automatic') { throw "FAILED: the service is $($service.Status), $($service.StartType)" }
  $command = (Get-CimInstance Win32_Service -Filter "Name='knock'").PathName
  if ($command -ne "`"$env:ProgramFiles\knock-knock\knock.exe`" up --port 41999") { throw "FAILED: the service runs $command" }

  Write-Host '== the service starts again by itself'
  Stop-Process -Id (Get-CimInstance Win32_Service -Filter "Name='knock'").ProcessId -Force
  WaitFor 'the service to come back' { (Get-Service knock).Status -eq 'Running' -and (Status) -match 'Server: connected' }

  Write-Host '== a newer knk'
  $installed = Join-Path $env:ProgramFiles 'knock-knock\knock.exe'
  $variable = 'github.com/HenryCooper86/knock-knock/internal/version.Knock'
  function Runs($version) { (& $knk status --json | ConvertFrom-Json).report.knock -eq $version -and (Status) -match 'Server: connected' }
  function Same {
    $now = Get-CimInstance Win32_Service -Filter "Name='knock'"
    if ($now.PathName -ne $command -or $now.StartMode -ne 'Auto') { throw "FAILED: the service runs $($now.PathName), $($now.StartMode)" }
    if (Test-Path "$installed.before") { throw 'FAILED: the program from before was left behind' }
  }
  $newer = Join-Path $work 'newer.exe'
  go build -ldflags "-X $variable=9.9.1" -o $newer ./cmd/knk
  Check 'building a newer one'
  & $newer service update
  Check 'updating the service'
  if (-not (Runs '9.9.1')) { throw 'FAILED: the service does not run the newer one' }
  Same

  Write-Host '== one that does not start'
  $source = Join-Path $work 'broken.go'
  Set-Content $source "package main`n`nimport `"os`"`n`nfunc init() {`n`tif len(os.Args) > 1 && os.Args[1] == `"up`" {`n`t`tos.Exit(1)`n`t}`n}`n"
  @{ Replace = @{ (Join-Path $PWD 'cmd\knk\broken.go') = $source } } | ConvertTo-Json | Set-Content (Join-Path $work 'overlay.json')
  $broken = Join-Path $work 'broken.exe'
  go build -overlay (Join-Path $work 'overlay.json') -ldflags "-X $variable=9.9.3" -o $broken ./cmd/knk
  Check 'building a broken one'
  & $broken service update
  if ($LASTEXITCODE -eq 0) { throw 'FAILED: said that a broken one works' }
  if (-not (Runs '9.9.1')) { throw 'FAILED: the one before does not run again' }
  Same

  Write-Host '== the window is gone as soon as the newer one is in place'
  $newest = Join-Path $work 'newest.exe'
  go build -ldflags "-X $variable=9.9.2" -o $newest ./cmd/knk
  Check 'building the newest one'
  $hash = (Get-FileHash $newest).Hash
  $update = Start-Process $newest -ArgumentList 'service', 'update' -PassThru -NoNewWindow
  WaitFor 'the newest one to be in place' { (Get-FileHash $installed).Hash -eq $hash }
  Stop-Process -Id $update.Id -Force -ErrorAction SilentlyContinue
  WaitFor 'the newest one to run' { Runs '9.9.2' }

  Write-Host '== knk update'
  # A release as GitHub would have it, signed with a key made for this test.
  $key = Join-Path $work 'key'
  ssh-keygen -q -t ed25519 -N '' -C test -f $key
  Check 'making a key'
  $signers = Join-Path $work 'signers'
  [IO.File]::WriteAllText($signers, "release@knock-knock namespaces=`"knock-release`" $(Get-Content "$key.pub")`n")
  @{ Replace = @{ (Join-Path $PWD 'internal\update\signers') = $signers } } | ConvertTo-Json | Set-Content (Join-Path $work 'overlay.json')
  $place = 'github.com/HenryCooper86/knock-knock/internal/update.base=http://127.0.0.1:8099'
  $tool = New-Item -ItemType Directory (Join-Path $work 'tool')
  $own = Join-Path $tool 'knk.exe'
  go build -overlay (Join-Path $work 'overlay.json') -ldflags "-X $variable=9.9.2 -X $place" -o $own ./cmd/knk
  Check 'building one that knows the key'
  $fresh = Join-Path $work 'fresh.exe'
  go build -overlay (Join-Path $work 'overlay.json') -ldflags "-X $variable=9.9.4 -X $place" -o $fresh ./cmd/knk
  Check 'building the one to update to'
  $name = "knk_9.9.4_windows_$(go env GOARCH)"
  $files = New-Item -ItemType Directory (Join-Path $work 'hub\download\v9.9.4')
  $latest = New-Item -ItemType Directory (Join-Path $work 'hub\latest\download')
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip = [IO.Compression.ZipFile]::Open((Join-Path $files "$name.zip"), 'Create')
  [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $fresh, "$name/knk.exe") | Out-Null
  $zip.Dispose()
  [IO.File]::WriteAllText((Join-Path $files 'knk_9.9.4_source.tar.gz'), 'source')
  $sums = Join-Path $latest 'SHA256SUMS'
  [IO.File]::WriteAllText($sums, -join (Get-ChildItem $files | ForEach-Object { "$((Get-FileHash $_).Hash.ToLower())  $($_.Name)`n" }))
  ssh-keygen -q -Y sign -n knock-release -f $key $sums
  Check 'signing the release'
  $hub = Start-Process python -ArgumentList '-m', 'http.server', '8099', '--bind', '127.0.0.1', '--directory', (Join-Path $work 'hub') -PassThru -NoNewWindow -RedirectStandardError (Join-Path $work 'hub.err')
  WaitFor 'the place with the release' { try { (Invoke-WebRequest http://127.0.0.1:8099/latest/download/SHA256SUMS).StatusCode -eq 200 } catch { $false } }
  & $own update --yes
  Check 'updating'
  if ((& $own version) -ne 'knk 9.9.4') { throw "FAILED: the command is $(& $own version)" }
  if (-not (Runs '9.9.4')) { throw 'FAILED: the service does not run it' }
  Same

  Write-Host '== remove the service'
  & $knk service remove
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
  if (Get-Service knock -ErrorAction SilentlyContinue) { & $knk service remove }
  if ($server) { Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue }
  if ($hub) { Stop-Process -Id $hub.Id -Force -ErrorAction SilentlyContinue }
  Get-NetFirewallRule -Group 'knock-knock' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  Remove-Item -Recurse -Force $state, (Join-Path $env:ProgramFiles 'knock-knock'), $work -ErrorAction SilentlyContinue
}
