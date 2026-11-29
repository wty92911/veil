#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Real-interface smoke test for Windows (run as Administrator).
  1. `veil probe`: Wintun adapter + ping round trip.
  2. `veil service install` for server and client: SCM start, mTLS handshake,
     address assignment, keepalive, dashboard API (live session, rename
     persisted to server.toml), then `service uninstall`: graceful stop,
     adapters removed.
.EXAMPLE
  ./scripts/smoke.ps1 -Wintun C:\wintun\bin\amd64\wintun.dll
#>
param(
    [Parameter(Mandatory = $true)] [string] $Wintun,
    [string] $Veil = "target\debug\veil.exe"
)
$ErrorActionPreference = 'Stop'

$Veil = (Resolve-Path $Veil).Path
$dll = Join-Path (Split-Path $Veil) 'wintun.dll'
if ((Resolve-Path $Wintun).Path -ne $dll) { Copy-Item $Wintun $dll -Force }
$work = Join-Path ([IO.Path]::GetTempPath()) ("veil-smoke-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory $work | Out-Null
$global:probe = $null

function Show-Logs {
    Get-ChildItem $work -Filter *.log -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Host "--- $($_.FullName)"; Get-Content $_.FullName
    }
}
function Fail([string] $msg) {
    Write-Host "SMOKE FAIL: $msg"
    Show-Logs
    if ($global:probe -and -not $global:probe.HasExited) { Stop-Process -Id $global:probe.Id -Force }
    foreach ($role in 'client', 'server') { & $Veil service uninstall --role $role 2>$null }
    exit 1
}
function Wait-Log([string] $file, [string] $pattern, [int] $seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        if ((Test-Path $file) -and (Select-String -Path $file -Pattern $pattern -SimpleMatch -Quiet)) { return }
        Start-Sleep -Milliseconds 200
    }
    Fail "timed out waiting for '$pattern' in $file"
}
function Get-TunnelAddrs {
    @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -like '10.10.0.*' })
}
function Wait-NoTunnel([int] $seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        if ((Get-TunnelAddrs).Count -eq 0) { return $true }
        Start-Sleep -Milliseconds 250
    }
    return $false
}
function Invoke-Veil {
    & $Veil @args
    if ($LASTEXITCODE -ne 0) { Fail "veil $args exited with $LASTEXITCODE" }
}
function Q([string] $s) { '"' + $s + '"' }

if ((Get-TunnelAddrs).Count -ne 0) { Fail "10.10.0.0/24 already in use" }

Write-Host "== probe"
$probeLog = Join-Path $work 'probe.log'
$global:probe = Start-Process -FilePath $Veil -PassThru -NoNewWindow -ArgumentList @(
    '--log', 'debug', '--log-file', (Q $probeLog), 'probe', '--addr', '10.10.0.1/24', '--peer', '10.10.0.2')
Wait-Log $probeLog 'probe ready' 30
$replied = $false
for ($i = 0; $i -lt 15 -and -not $replied; $i++) {
    $out = ping -n 1 -w 1000 10.10.0.2 | Out-String
    $replied = $out -match 'TTL='
    if (-not $replied) { Start-Sleep -Seconds 1 }
}
if (-not $replied) { Fail "no echo reply through the Wintun adapter" }
ping -n 3 -w 1000 10.10.0.2
Stop-Process -Id $global:probe.Id -Force
$global:probe = $null
if (-not (Select-String -Path $probeLog -Pattern 'echo reply sent' -SimpleMatch -Quiet)) { Fail "probe sent no replies" }
if (-not (Wait-NoTunnel 15)) { Fail "probe adapter not removed after process exit" }

Write-Host "== services: server + client"
Invoke-Veil keygen --out "$work\pki" --clients laptop-01
$pki = "$work\pki"
@"
listen = "127.0.0.1:47443"
[tls]
ca_cert = '$pki\ca.crt'
cert = '$pki\server.crt'
key = '$pki\server.key'
[tunnel]
address = "10.10.0.1"
prefix_len = 24
keepalive_secs = 2
[[peers]]
device_id = "laptop-01"
address = "10.10.0.2"
[admin]
listen = "127.0.0.1:47480"
"@ | Set-Content -Encoding utf8NoBOM "$work\server.toml"
@"
server = "127.0.0.1:47443"
server_name = "veil-server"
device_id = "laptop-01"
[tls]
ca_cert = '$pki\ca.crt'
cert = '$pki\laptop-01.crt'
key = '$pki\laptop-01.key'
"@ | Set-Content -Encoding utf8NoBOM "$work\client.toml"

Invoke-Veil check --role server -c "$work\server.toml"
Invoke-Veil check --role client -c "$work\client.toml"

$srvLog = "$work\server.log"; $cliLog = "$work\client.log"
Invoke-Veil service install --role server -c "$work\server.toml" --service-log $srvLog
Wait-Log $srvLog 'server listening' 30
Invoke-Veil service install --role client -c "$work\client.toml" --service-log $cliLog
Wait-Log $srvLog 'session established' 30
Wait-Log $cliLog 'interface ready' 30
Start-Sleep -Seconds 4   # several keepalive rounds
if (Select-String -Path $srvLog, $cliLog -Pattern 'keepalive timeout' -SimpleMatch -Quiet) { Fail "keepalive failed" }
if ((Get-TunnelAddrs).Count -lt 2) { Fail "expected two tunnel adapters, got: $((Get-TunnelAddrs).IPAddress)" }

Write-Host "== dashboard"
$api = 'http://127.0.0.1:47480/api'
$hdr = @{ 'X-Veil-Request' = '1' }
$page = Invoke-WebRequest -UseBasicParsing 'http://127.0.0.1:47480/'
if ($page.Content -notmatch '<title>veil</title>') { Fail "dashboard page not served" }
$net = Invoke-RestMethod -Headers $hdr "$api/network"
if (-not $net.devices[0].online) { Fail "dashboard does not show the session" }
try { Invoke-RestMethod "$api/network" | Out-Null; Fail "API without X-Veil-Request was allowed" }
catch { if ($_.Exception.Response.StatusCode.value__ -ne 403) { Fail "expected 403, got $($_.Exception.Message)" } }
$dev = Invoke-RestMethod -Method Patch -Headers $hdr -ContentType 'application/json' `
    -Body '{"name":"Smoke laptop"}' "$api/devices/laptop-01"
if ($dev.name -ne 'Smoke laptop') { Fail "rename via API failed" }
if (-not (Select-String -Path "$work\server.toml" -Pattern 'name = "Smoke laptop"' -SimpleMatch -Quiet)) { Fail "rename not persisted" }
Invoke-Veil check --role server -c "$work\server.toml"

Invoke-Veil service uninstall --role client
Wait-Log $srvLog 'session closed' 15
Invoke-Veil service uninstall --role server
Wait-Log $srvLog 'server stopped' 15
Wait-Log $srvLog 'tun down' 15
if (-not (Wait-NoTunnel 15)) { Fail "adapters left behind: $((Get-TunnelAddrs).IPAddress)" }

Show-Logs
Write-Host "smoke: all checks passed"
