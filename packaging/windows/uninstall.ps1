#Requires -Version 5.1
<#
.SYNOPSIS
    Uninstalls MeshVPN from Windows and cleans up service, routes, DNS, and WFP filters.

.DESCRIPTION
    Idempotently stops and removes the MeshVPN Windows service, invokes
    `meshvpn.exe down` to delete recorded routes, flush DNS, and remove the
    persistent WFP kill switch provider/sublayer/filters, and removes the
    installation directory under Program Files.

    State under ProgramData is kept by default so reinstalls preserve
    enrollment; pass -Purge to delete StateDir as well.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'MeshVPN'),
    [string]$StateDir = (Join-Path $env:ProgramData 'MeshVPN'),
    [string]$Tun = 'mvtun0',
    [string]$RoutesFile = '',
    [switch]$Purge
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ServiceName = 'MeshVPN'
$WfpProviderGuid = '1c2d152e-7342-429d-a123-dc05a934df44'
$DefaultDataDir = Join-Path $env:ProgramData 'MeshVPN'
$PackageFiles = @(
    'meshvpn.exe',
    'meshctl.exe',
    'install.ps1',
    'uninstall.ps1',
    'fetch-wintun.ps1',
    'README.md',
    'wintun.dll',
    'wintun-LICENSE.txt'
)

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator privileges are required. Re-run uninstall.ps1 from an elevated PowerShell.'
    }
}

function Test-SameWindowsPath {
    param(
        [Parameter(Mandatory = $true)][string]$A,
        [Parameter(Mandatory = $true)][string]$B
    )
    $fullA = [System.IO.Path]::GetFullPath($A).TrimEnd('\', '/')
    $fullB = [System.IO.Path]::GetFullPath($B).TrimEnd('\', '/')
    return [string]::Equals($fullA, $fullB, [System.StringComparison]::OrdinalIgnoreCase)
}

function Assert-SafeRemoveDirName {
    param([Parameter(Mandatory = $true)][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw "Refusing to remove empty path."
    }
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    $root = [System.IO.Path]::GetPathRoot($full).TrimEnd('\', '/')
    if ($full -eq '' -or [string]::Equals($full, $root, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to remove root path '$Path'."
    }
    foreach ($protected in @(
        $env:ProgramFiles,
        ${env:ProgramFiles(x86)},
        $env:ProgramW6432,
        $env:ProgramData,
        $env:ALLUSERSPROFILE,
        $env:SystemRoot,
        $env:WINDIR,
        $env:USERPROFILE,
        $env:PUBLIC,
        $env:APPDATA,
        $env:LOCALAPPDATA,
        $env:OneDrive,
        $env:TEMP,
        $env:TMP
    )) {
        if (-not [string]::IsNullOrWhiteSpace($protected)) {
            if (Test-SameWindowsPath -A $full -B $protected) {
                throw "Refusing to remove system or user directory '$Path'."
            }
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($env:SystemDrive)) {
        $usersDir = Join-Path ($env:SystemDrive.TrimEnd('\', '/') + '\') 'Users'
        if (Test-SameWindowsPath -A $full -B $usersDir) {
            throw "Refusing to remove system directory '$Path'."
        }
    }
    $leaf = [System.IO.Path]::GetFileName($full)
    if (-not [string]::Equals($leaf, 'meshvpn', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to remove directory '$Path': leaf directory name must be 'MeshVPN' (got '$leaf')."
    }
}

function Assert-SafeRemoveDir {
    param([Parameter(Mandatory = $true)][string]$Path)
    Assert-SafeRemoveDirName -Path $Path
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    $item = Get-Item -LiteralPath $full -Force
    if (-not $item.PSIsContainer) {
        throw "Path '$Path' exists and is not a directory."
    }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to recursively remove symlink or reparse point '$Path'."
    }
}

function Wait-ServiceAbsent {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [int]$TimeoutSeconds = 30
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ($null -ne (Get-Service -Name $Name -ErrorAction SilentlyContinue)) {
        if ((Get-Date) -gt $deadline) {
            throw "Timed out waiting for service '$Name' to be deleted."
        }
        Start-Sleep -Milliseconds 300
    }
}

function Wait-ServiceStopped {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [int]$TimeoutSeconds = 60
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ($true) {
        $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if ($null -eq $svc -or $svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            return
        }
        if ((Get-Date) -gt $deadline) {
            throw "Timed out waiting for service '$Name' to stop (state: $($svc.Status))."
        }
        Start-Sleep -Milliseconds 300
    }
}

function Remove-DirWithRetry {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [int]$Attempts = 5,
        [int]$DelayMs = 500
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }
    Assert-SafeRemoveDir -Path $Path
    for ($i = 1; $i -le $Attempts; $i++) {
        try {
            Remove-Item -LiteralPath $Path -Recurse -Force
            return
        } catch {
            if ($i -eq $Attempts) {
                throw
            }
            Start-Sleep -Milliseconds $DelayMs
        }
    }
}

function Remove-InstalledFilesAndEmptyDir {
    param(
        [Parameter(Mandatory = $true)][string]$Dir,
        [Parameter(Mandatory = $true)][string[]]$Files,
        [int]$Attempts = 5,
        [int]$DelayMs = 500
    )
    if (-not (Test-Path -LiteralPath $Dir)) {
        return
    }
    Assert-SafeRemoveDir -Path $Dir
    foreach ($name in $Files) {
        $target = Join-Path $Dir $name
        $item = Get-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
        if ($null -eq $item) {
            continue
        }
        if ($item.PSIsContainer) {
            Write-Warning "Skipping unexpected directory '$target' inside install directory."
            continue
        }
        for ($i = 1; $i -le $Attempts; $i++) {
            try {
                Remove-Item -LiteralPath $target -Force
                break
            } catch {
                if ($i -eq $Attempts) {
                    throw
                }
                Start-Sleep -Milliseconds $DelayMs
            }
        }
    }
    $remaining = @(Get-ChildItem -LiteralPath $Dir -Force)
    if ($remaining.Count -eq 0) {
        for ($i = 1; $i -le $Attempts; $i++) {
            try {
                [System.IO.Directory]::Delete($Dir, $false)
                return
            } catch {
                if (-not (Test-Path -LiteralPath $Dir)) {
                    return
                }
                if (@(Get-ChildItem -LiteralPath $Dir -Force).Count -gt 0) {
                    Write-Host "Keeping non-empty install directory '$Dir'."
                    return
                }
                if ($i -eq $Attempts) {
                    throw
                }
                Start-Sleep -Milliseconds $DelayMs
            }
        }
    } else {
        Write-Host "Keeping non-empty install directory '$Dir' ($($remaining.Count) unrelated item(s) remain)."
    }
}

Assert-Administrator

$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)
$StateDir = [System.IO.Path]::GetFullPath($StateDir)
$DefaultDataDir = [System.IO.Path]::GetFullPath($DefaultDataDir)
if ($RoutesFile -eq '') {
    $RoutesFile = Join-Path $StateDir 'routes.json'
} else {
    $RoutesFile = [System.IO.Path]::GetFullPath($RoutesFile)
}
$defaultRoutesFile = Join-Path $DefaultDataDir 'routes.json'

# Validate target directory names before stopping the service or removing anything.
Assert-SafeRemoveDirName -Path $InstallDir
if ($Purge) {
    Assert-SafeRemoveDirName -Path $StateDir
}

$installedExe = Join-Path $InstallDir 'meshvpn.exe'
$scriptExe = Join-Path $PSScriptRoot 'meshvpn.exe'
$helperExe = ''
if (Test-Path -LiteralPath $installedExe -PathType Leaf) {
    $helperExe = $installedExe
} elseif (Test-Path -LiteralPath $scriptExe -PathType Leaf) {
    $helperExe = $scriptExe
}

$cleanupErrors = New-Object System.Collections.Generic.List[string]

# 1. Stop and delete the Windows service if registered.
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $svc) {
    Write-Host "Removing Windows service '$ServiceName'..."
    $removedByCli = $false
    if ($helperExe -ne '') {
        & $helperExe service uninstall
        if ($LASTEXITCODE -eq 0) {
            $removedByCli = $true
        } else {
            Write-Warning "meshvpn.exe service uninstall exited with $LASTEXITCODE; falling back to SCM stop/delete."
        }
    }
    if (-not $removedByCli) {
        if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            try {
                Wait-ServiceStopped -Name $ServiceName -TimeoutSeconds 60
            } catch {
                $cleanupErrors.Add($_.Exception.Message)
            }
        }
        & sc.exe delete $ServiceName | Out-Null
        if ($LASTEXITCODE -ne 0 -and $null -ne (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
            $cleanupErrors.Add("sc.exe delete '$ServiceName' failed with exit code $LASTEXITCODE.")
        }
    }
    try {
        Wait-ServiceAbsent -Name $ServiceName -TimeoutSeconds 30
    } catch {
        $cleanupErrors.Add($_.Exception.Message)
    }
}

# 2. Idempotently clean up routes, DNS cache, and persistent WFP kill switch filters.
$routeFiles = New-Object System.Collections.Generic.List[string]
$routeFiles.Add($RoutesFile)
if (-not (Test-SameWindowsPath -A $defaultRoutesFile -B $RoutesFile)) {
    $routeFiles.Add($defaultRoutesFile)
}

if ($helperExe -ne '') {
    foreach ($rf in $routeFiles) {
        $downArgs = @('down', '--state', $rf)
        if ($Tun -ne '') {
            $downArgs += @('--tun', $Tun)
        }
        Write-Host "Running meshvpn.exe down (state: '$rf')..."
        & $helperExe @downArgs
        if ($LASTEXITCODE -ne 0) {
            $cleanupErrors.Add("meshvpn.exe down --state '$rf' failed with exit code $LASTEXITCODE.")
        }
    }
} else {
    Write-Warning "meshvpn.exe not found; flushing DNS cache only. WFP provider {$WfpProviderGuid} and routes in '$RoutesFile' must be removed using meshvpn.exe down if still present."
    & ipconfig.exe /flushdns | Out-Null
    if ($LASTEXITCODE -ne 0) {
        $cleanupErrors.Add("ipconfig.exe /flushdns failed with exit code $LASTEXITCODE.")
    }
}

# Abort BEFORE deleting meshvpn.exe, package files, or state if service
# removal or kill switch/route cleanup failed, so recovery remains possible.
if ($cleanupErrors.Count -gt 0) {
    throw ("Aborting uninstall before removing binaries, installed files, or state because service/kill switch cleanup failed:`n  - " + ($cleanupErrors -join "`n  - "))
}

# 3. Remove installed package files, and InstallDir only if empty.
if (Test-Path -LiteralPath $InstallDir) {
    Write-Host "Removing installed files from '$InstallDir'..."
    try {
        Remove-InstalledFilesAndEmptyDir -Dir $InstallDir -Files $PackageFiles
    } catch {
        $cleanupErrors.Add("Failed to clean '$InstallDir': $($_.Exception.Message)")
    }
}

# 4. Optionally purge state directory (keys, enrollment, logs, status).
if ($Purge) {
    if (Test-Path -LiteralPath $StateDir) {
        Write-Host "Purging state directory '$StateDir'..."
        try {
            Remove-DirWithRetry -Path $StateDir
        } catch {
            $cleanupErrors.Add("Failed to remove '$StateDir': $($_.Exception.Message)")
        }
    }
    if (-not (Test-SameWindowsPath -A $StateDir -B $DefaultDataDir) -and (Test-Path -LiteralPath $DefaultDataDir)) {
        Write-Host "Note: default data directory '$DefaultDataDir' was not purged because -StateDir differs."
    }
}

if ($cleanupErrors.Count -gt 0) {
    throw ("Uninstall completed with errors:`n  - " + ($cleanupErrors -join "`n  - "))
}

Write-Host 'MeshVPN uninstall complete.'
