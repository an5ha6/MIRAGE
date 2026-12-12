# Build the Hyper-V VMs that serve as real hosts with a normal Linux kernel.
# Usage: .\build.ps1            (builds every VM below that does not exist yet)
#        .\build.ps1 -Name mirage-u24 -Force   (deletes and rebuilds one VM)
# Needs: Hyper-V, membership in "Hyper-V Administrators", and qemu-utils plus
# cloud-image-utils in the Ubuntu-22.04 WSL distro. Images are expected in $Store\images.
param([string[]]$Name, [switch]$Force, [string]$Store = (Join-Path $env:USERPROFILE 'mirage-vms'))

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$pub = (Get-Content (Join-Path $env:USERPROFILE '.mirage-lab\labkey.pub') -Raw).Trim()

$vms = @(
    @{ name = 'mirage-u24';  image = 'noble-server-cloudimg-amd64.img'; config = 'ubuntu-24.04.yaml' },
    @{ name = 'mirage-deb12'; image = 'debian-12-generic-amd64.qcow2';   config = 'debian-12-livedin.yaml' }
)

function ConvertTo-WslPath([string]$p) { '/mnt/' + $p.Substring(0, 1).ToLower() + ($p.Substring(2) -replace '\\', '/') }

foreach ($v in $vms) {
    if ($Name -and $v.name -notin $Name) { continue }
    $existing = Get-VM -Name $v.name -ErrorAction SilentlyContinue
    if ($existing -and -not $Force) { "$($v.name): exists, skipped"; continue }
    if ($existing) { Stop-VM $v.name -TurnOff -Force -ErrorAction SilentlyContinue; Remove-VM $v.name -Force }

    $dir = Join-Path $Store $v.name
    if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
    New-Item -ItemType Directory -Force $dir | Out-Null
    $vhd = Join-Path $dir 'disk.vhdx'
    $seed = Join-Path $dir 'seed.iso'

    # Disk: qcow2 cloud image -> dynamic VHDX, grown to 16 GB.
    wsl.exe -d Ubuntu-22.04 -- qemu-img convert -O vhdx -o subformat=dynamic `
        (ConvertTo-WslPath (Join-Path $Store "images\$($v.image)")) (ConvertTo-WslPath $vhd)
    if ($LASTEXITCODE) { throw "qemu-img failed for $($v.name)" }
    Resize-VHD -Path $vhd -SizeBytes 16GB

    # First-boot config (cloud-init NoCloud seed), with the lab key filled in.
    $ud = Join-Path $dir 'user-data'
    $md = Join-Path $dir 'meta-data'
    [IO.File]::WriteAllText($ud, ((Get-Content (Join-Path $here $v.config) -Raw) -replace '@PUBKEY@', $pub))
    [IO.File]::WriteAllText($md, "instance-id: $($v.name)-$(Get-Date -Format yyyyMMddHHmmss)`nlocal-hostname: $($v.name)`n")
    wsl.exe -d Ubuntu-22.04 -- cloud-localds (ConvertTo-WslPath $seed) (ConvertTo-WslPath $ud) (ConvertTo-WslPath $md)
    if ($LASTEXITCODE) { throw "cloud-localds failed for $($v.name)" }

    New-VM -Name $v.name -Generation 2 -MemoryStartupBytes 2GB -VHDPath $vhd -SwitchName 'Default Switch' -Path $dir | Out-Null
    Set-VM -Name $v.name -ProcessorCount 2 -AutomaticCheckpointsEnabled $false -AutomaticStopAction ShutDown
    Set-VMFirmware -VMName $v.name -SecureBootTemplate MicrosoftUEFICertificateAuthority
    Add-VMDvdDrive -VMName $v.name -Path $seed
    Start-VM -Name $v.name
    "$($v.name): started; cloud-init installs packages on first boot (a few minutes)"
}
