# Start, stop or check the MIRAGE research testbed (Windows host, targets in WSL).
# Usage: .\lab.ps1 up | down | status
# Every target listens on 127.0.0.1 only. The LLM decoy starts only when
# MIRAGE_LLM_API_KEY is set (optionally MIRAGE_LLM_MODEL and MIRAGE_LLM_HOST).
param([Parameter(Mandatory = $true)][ValidateSet('up', 'down', 'status')][string]$Action)

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$wslHere = '/mnt/' + $here.Substring(0, 1).ToLower() + ($here.Substring(2) -replace '\\', '/')
$targets = (Get-Content (Join-Path $here 'targets.json') -Raw | ConvertFrom-Json).targets

# Lab key: kept outside the repository, used to log in to the real hosts.
$keyDir = Join-Path $env:USERPROFILE '.mirage-lab'
$key = Join-Path $keyDir 'labkey'
if ($Action -eq 'up' -and -not (Test-Path $key)) {
    New-Item -ItemType Directory -Force $keyDir | Out-Null
    ssh-keygen -q -t ed25519 -N '""' -C 'mirage-testbed' -f $key | Out-Null
}
$wslPub = '/mnt/' + $key.Substring(0, 1).ToLower() + ($key.Substring(2) -replace '\\', '/') + '.pub'

$env:WSLENV = 'MIRAGE_LLM_API_KEY/u:MIRAGE_LLM_MODEL/u:MIRAGE_LLM_HOST/u'

function Get-Banner([int]$Port, [string]$HostName = '127.0.0.1') {
    if (-not $HostName) { return '-' }
    $c = New-Object Net.Sockets.TcpClient
    try {
        if (-not $c.ConnectAsync($HostName, $Port).Wait(1500)) { return '-' }
        $s = $c.GetStream(); $s.ReadTimeout = 1500
        $buf = New-Object byte[] 256; $n = $s.Read($buf, 0, 256)
        return ([Text.Encoding]::ASCII.GetString($buf, 0, $n)).Trim()
    } catch { return '-' } finally { $c.Close() }
}

# Hyper-V VM targets: reached on their Default Switch address (host-only NAT), port 22.
function Get-VmIp([string]$Vm) {
    (Get-VMNetworkAdapter -VMName $Vm -ErrorAction SilentlyContinue).IPAddresses |
        Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
}

foreach ($t in $targets) {
    if ($t.kind -eq 'vm') {
        if ($Action -eq 'status') {
            $ip = Get-VmIp $t.vm
            [pscustomobject]@{ name = $t.name; label = $t.label; port = "$ip`:$($t.port)"; banner = (Get-Banner $t.port $ip) }
        } elseif ($Action -eq 'up') {
            if ((Get-VM $t.vm).State -ne 'Running') { Start-VM $t.vm }
            $ip = $null
            foreach ($i in 1..60) { $ip = Get-VmIp $t.vm; if ($ip) { break }; Start-Sleep 2 }
            "$($t.name) up on $ip"
        } else {
            if ((Get-VM $t.vm).State -eq 'Running') { Stop-VM $t.vm }
            "$($t.name) down"
        }
        continue
    }
    if ($Action -eq 'status') {
        [pscustomobject]@{ name = $t.name; label = $t.label; port = $t.port; banner = (Get-Banner $t.port) }
        continue
    }
    $script = "$wslHere/wsl/$($t.kind).sh"
    $cmdArgs = @($Action, $t.name)
    if ($Action -eq 'up') {
        if ($t.kind -eq 'sshd') { $cmdArgs += @("$($t.port)", $wslPub) }
        else {
            $cmdArgs += $t.config
            if ($t.honeyfs) { $cmdArgs += $t.honeyfs }
            if ($t.twin) { $cmdArgs += $t.twin }
        }
    }
    $ErrorActionPreference = 'Continue'
    wsl.exe -d $t.distro -- bash $script @cmdArgs 2>&1 | Where-Object { $_ -notmatch 'systemd user session' } | ForEach-Object { "$_" }
    $ErrorActionPreference = 'Stop'
}
