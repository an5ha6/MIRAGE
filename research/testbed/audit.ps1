# Experiment 2: the LLM realism auditor (mirage audit) on every running testbed target.
# Usage: .\audit.ps1 [-Backend ollama|anthropic] [-Model <id>] [-Budget 25] [-Effort high] [-Blind] [-Think] [-ModelTimeout <s>] [-OllamaHost <url>] [-Runs 1] [-Only name,name]
#   ollama (default): local open-weight model through Ollama, free, slow on CPU.
#   anthropic: Claude API; needs ant auth login or ANTHROPIC_API_KEY, and every run is billed.
# Writes results\audit-<timestamp>\<target>-run<k>.json and summary.csv (label vs verdict).
param(
    [ValidateSet('ollama', 'anthropic')][string]$Backend = 'ollama',
    [string]$Model = '',
    [int]$Budget = 25,
    [ValidateSet('low', 'medium', 'high', 'xhigh', 'max')][string]$Effort = 'high',
    [switch]$Blind,
    [switch]$Think, [switch]$Today,
    [int]$ModelTimeout = 0,
    [string]$OllamaHost = '',
    [int]$Runs = 1,
    [string[]]$Only = @()
)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$mirage = Join-Path $here '..\..\.venv\Scripts\mirage.exe'
$targets = (Get-Content (Join-Path $here 'targets.json') -Raw | ConvertFrom-Json).targets
$key = Join-Path $env:USERPROFILE '.mirage-lab\labkey'
$out = Join-Path $here ("results\audit-" + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Force $out | Out-Null

function Test-Port([int]$Port, [string]$HostName = '127.0.0.1') {
    if (-not $HostName) { return $false }
    $c = New-Object Net.Sockets.TcpClient
    try { return $c.ConnectAsync($HostName, $Port).Wait(1500) } catch { return $false } finally { $c.Close() }
}

$rows = foreach ($t in $targets) {
    if ($Only.Count -and $t.name -notin $Only) { continue }
    $hostName = '127.0.0.1'
    if ($t.kind -eq 'vm') {
        $hostName = (Get-VMNetworkAdapter -VMName $t.vm -ErrorAction SilentlyContinue).IPAddresses |
            Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
    }
    if (-not (Test-Port $t.port $hostName)) { continue }
    foreach ($k in 1..$Runs) {
        $file = Join-Path $out "$($t.name)-run$k.json"
        $cmd = @("audit", "$($hostName):$($t.port)", "--authorized", "--backend", $Backend, "--budget", $Budget,
                 "--effort", $Effort, "-o", $file, "--quiet")
        if ($Model) { $cmd += @("--model", $Model) }
        if ($Blind) { $cmd += "--no-probe" }
        if ($Think) { $cmd += "--think" }
        if ($Today) { $cmd += "--today" }
        if ($ModelTimeout) { $cmd += @("--model-timeout", $ModelTimeout) }
        if ($OllamaHost) { $cmd += @("--ollama-host", $OllamaHost) }
        if ($t.kind -eq 'vm') {
            $cmd += @("--ssh-user", $t.user, "--ssh-key", $key)
        } elseif ($t.kind -eq 'sshd') {
            $user = (wsl.exe -d $t.distro -- whoami 2>$null | Select-Object -Last 1).Trim()
            $cmd += @("--ssh-user", $user, "--ssh-key", $key)
        } else {
            $cmd += @("--ssh-user", "root", "--ssh-password", "decoy-lab-password")
        }
        & $mirage @cmd | Out-Null
        if (-not (Test-Path $file)) { continue }
        $r = (Get-Content $file -Raw | ConvertFrom-Json).reports[0]
        [pscustomobject]@{
            target = $t.name; truth = $t.label; level = $t.level; run = $k
            verdict = $r.label; confidence = $r.confidence; correct = ($r.label -eq $t.label)
            commands = @($r.commands | Where-Object { $_.allowed }).Count; stop = $r.stop
            probe_score = $r.probe_score; tokens_in = $r.input_tokens; tokens_out = $r.output_tokens
        }
    }
}
$rows | Export-Csv -NoTypeInformation (Join-Path $out 'summary.csv')
$rows | Format-Table target, truth, verdict, confidence, correct, commands, stop, probe_score -AutoSize
"Results: $out"
