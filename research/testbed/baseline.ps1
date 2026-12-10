# Experiment 1 baseline: score every running testbed target with rule-based `mirage probe`.
# Usage: .\baseline.ps1            (lab must be up: .\lab.ps1 up)
# Writes results\baseline-<timestamp>\<target>.json and prints label vs score.
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$mirage = Join-Path $here '..\..\.venv\Scripts\mirage.exe'
$targets = (Get-Content (Join-Path $here 'targets.json') -Raw | ConvertFrom-Json).targets
$key = Join-Path $env:USERPROFILE '.mirage-lab\labkey'
$out = Join-Path $here ("results\baseline-" + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Force $out | Out-Null

function Test-Port([int]$Port) {
    $c = New-Object Net.Sockets.TcpClient
    try { return $c.ConnectAsync('127.0.0.1', $Port).Wait(1500) } catch { return $false } finally { $c.Close() }
}

$rows = foreach ($t in $targets) {
    # A stopped target must not be scored: an empty probe reads as 0, the same as a real host.
    if (-not (Test-Port $t.port)) { [pscustomobject]@{ target = $t.name; label = $t.label; level = $t.level; score = 'not running' }; continue }
    $file = Join-Path $out "$($t.name).json"
    $probe = @("probe", "127.0.0.1:$($t.port)", "--authorized", "--ports", "none", "--session", "-o", $file, "--quiet", "--no-color", "--no-anim")
    if ($t.kind -eq 'sshd') {
        # Real hosts: log in as the distro's own user with the lab key.
        $user = (wsl.exe -d $t.distro -- whoami 2>$null | Select-Object -Last 1).Trim()
        $probe += @("--ssh-user", $user, "--ssh-key", $key)
    } else {
        # Decoys: the lab test password from cowrie/userdb.txt (stock H0 accepts it too).
        $probe += @("--ssh-user", "root", "--ssh-password", "decoy-lab-password")
    }
    & $mirage @probe | Out-Null
    if (-not (Test-Path $file)) { [pscustomobject]@{ target = $t.name; label = $t.label; level = $t.level; score = 'down' }; continue }
    $r = (Get-Content $file -Raw | ConvertFrom-Json).reports[0]
    [pscustomobject]@{ target = $t.name; label = $t.label; level = $t.level; score = $r.score; verdict = $r.verdict; attribution = $r.attribution }
}
$rows | Export-Csv -NoTypeInformation (Join-Path $out 'summary.csv')
$rows | Format-Table -AutoSize
"Results: $out"
