#Requires -Version 5.1
<#
.SYNOPSIS
    Installs MeshVPN on Windows and registers the MeshVPN service.

.DESCRIPTION
    Copies meshvpn.exe (and companion package files) into Program Files,
    creates or tightens the private state directory ACL to SYSTEM and
    Administrators only (matching client/platform/windows/service StateDirSDDL),
    and registers the MeshVPN Windows service (automatic start, failure
    recovery) using real `meshvpn.exe service install` flags.

    Safe to re-run (idempotent): an existing MeshVPN service is stopped and
    uninstalled before binaries are replaced and the service is re-registered.

    If neither an active enrolled bundle (bundle.cbor) nor a legacy paths.json
    exists (and neither -Bundle nor -Paths is passed), the service is installed
    but not started unless -Start is given.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'MeshVPN'),
    [string]$StateDir = (Join-Path $env:ProgramData 'MeshVPN'),
    [string]$Tun = 'mvtun0',
    [string]$Lan = 'auto',
    [string]$Dns = '1.1.1.1',
    [string]$Paths = '',
    [string]$Bundle = '',
    [string]$LogLevel = 'warn',
    [switch]$DisableInboundReplies,
    [string]$ExplainLog = '',
    [string]$MonitorApp = '',
    [string[]]$ExtraArgs = @(),
    [switch]$NoStart,
    [switch]$Start
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ServiceName = 'MeshVPN'
$StateDirSDDL = 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$DefaultDataDir = Join-Path $env:ProgramData 'MeshVPN'

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator privileges are required. Re-run install.ps1 from an elevated PowerShell.'
    }
}

function Assert-NotReparseOrFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -ne $item) {
        if (-not $item.PSIsContainer) {
            throw "Path '$Path' exists and is not a directory."
        }
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Path '$Path' must not be a symlink or reparse point."
        }
    }
}

function Test-IsUnderDirectory {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Parent
    )
    $fullPath = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    $fullParent = [System.IO.Path]::GetFullPath($Parent).TrimEnd('\', '/')
    if ($fullPath -eq '' -or $fullParent -eq '') {
        return $false
    }
    if ([string]::Equals($fullPath, $fullParent, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $false
    }
    $prefix = $fullParent + [System.IO.Path]::DirectorySeparatorChar
    return $fullPath.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)
}

function Assert-PathChainNoReparse {
    param([Parameter(Mandatory = $true)][string]$Path)
    $current = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    $root = [System.IO.Path]::GetPathRoot($current)
    while ($current -ne '') {
        Assert-NotReparseOrFile -Path $current
        $parent = [System.IO.Path]::GetDirectoryName($current)
        if ($null -eq $parent -or $parent -eq '' -or [string]::Equals($parent, $current, [System.StringComparison]::OrdinalIgnoreCase)) {
            break
        }
        $current = $parent.TrimEnd('\', '/')
        if ([string]::Equals($current + '\', $root, [System.StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($current, $root.TrimEnd('\', '/'), [System.StringComparison]::OrdinalIgnoreCase)) {
            break
        }
    }
}

function Assert-SafeInstallDir {
    param([Parameter(Mandatory = $true)][string]$Path)
    $full = [System.IO.Path]::GetFullPath($Path)
    $allowedRoots = New-Object System.Collections.Generic.List[string]
    foreach ($candidate in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432)) {
        if (-not [string]::IsNullOrWhiteSpace($candidate)) {
            $fullRoot = [System.IO.Path]::GetFullPath($candidate)
            if ($allowedRoots -notcontains $fullRoot) {
                $allowedRoots.Add($fullRoot)
            }
        }
    }
    $isUnderProgramFiles = $false
    foreach ($root in $allowedRoots) {
        if (Test-IsUnderDirectory -Path $full -Parent $root) {
            $isUnderProgramFiles = $true
            break
        }
    }
    if (-not $isUnderProgramFiles) {
        throw "InstallDir '$full' must be a subdirectory under Program Files ($($allowedRoots -join ', ')) because the MeshVPN service runs as SYSTEM."
    }
    Assert-PathChainNoReparse -Path $full
}

function Set-PrivateStateDirAcl {
    param([Parameter(Mandatory = $true)][string]$Path)
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorSddlForm($StateDirSDDL)
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Ensure-PrivateStateDir {
    param([Parameter(Mandatory = $true)][string]$Path)
    Assert-NotReparseOrFile -Path $Path
    if (-not (Test-Path -LiteralPath $Path)) {
        [void][System.IO.Directory]::CreateDirectory($Path)
    }
    Assert-NotReparseOrFile -Path $Path
    Set-PrivateStateDirAcl -Path $Path
}

function Wait-ServiceAbsent {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [int]$TimeoutSeconds = 30
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ($null -ne (Get-Service -Name $Name -ErrorAction SilentlyContinue)) {
        if ((Get-Date) -gt $deadline) {
            throw "Timed out waiting for service '$Name' to be removed from SCM."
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

function Test-SameWindowsPath {
    param(
        [Parameter(Mandatory = $true)][string]$A,
        [Parameter(Mandatory = $true)][string]$B
    )
    $fullA = [System.IO.Path]::GetFullPath($A).TrimEnd('\', '/')
    $fullB = [System.IO.Path]::GetFullPath($B).TrimEnd('\', '/')
    return [string]::Equals($fullA, $fullB, [System.StringComparison]::OrdinalIgnoreCase)
}

Assert-Administrator

if ($Paths -ne '' -and $Bundle -ne '') {
    throw '-Paths and -Bundle are mutually exclusive.'
}
if ($NoStart -and $Start) {
    throw '-NoStart and -Start are mutually exclusive.'
}
if ($MonitorApp -ne '' -and -not [System.IO.Path]::IsPathRooted($MonitorApp)) {
    throw "-MonitorApp '$MonitorApp' must be an absolute path."
}

$sourceDir = [System.IO.Path]::GetFullPath($PSScriptRoot)
$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)
$StateDir = [System.IO.Path]::GetFullPath($StateDir)
$DefaultDataDir = [System.IO.Path]::GetFullPath($DefaultDataDir)

$sourceExe = Join-Path $sourceDir 'meshvpn.exe'
$installedExe = Join-Path $InstallDir 'meshvpn.exe'
if (-not (Test-Path -LiteralPath $sourceExe -PathType Leaf)) {
    throw "meshvpn.exe not found next to install.ps1 ($sourceExe)."
}

# Validate directories before making changes.
Assert-SafeInstallDir -Path $InstallDir
Ensure-PrivateStateDir -Path $DefaultDataDir
if (-not (Test-SameWindowsPath -A $StateDir -B $DefaultDataDir)) {
    Ensure-PrivateStateDir -Path $StateDir
}

# Stop and remove any existing service registration so reinstall/upgrade is idempotent.
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $existing) {
    $helperExe = if (Test-Path -LiteralPath $installedExe -PathType Leaf) { $installedExe } else { $sourceExe }
    Write-Host "Existing service '$ServiceName' found (status: $($existing.Status)); replacing registration..."
    if ($existing.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        & $helperExe service stop
        if ($LASTEXITCODE -ne 0) {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        }
        Wait-ServiceStopped -Name $ServiceName -TimeoutSeconds 60
    }
    & $helperExe service uninstall
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to uninstall existing service '$ServiceName' (exit code $LASTEXITCODE)."
    }
    Wait-ServiceAbsent -Name $ServiceName -TimeoutSeconds 30
}

# Copy binaries and package scripts into InstallDir.
if (-not (Test-Path -LiteralPath $InstallDir)) {
    [void][System.IO.Directory]::CreateDirectory($InstallDir)
}
Assert-SafeInstallDir -Path $InstallDir

$packageFiles = @(
    'meshvpn.exe',
    'meshctl.exe',
    'install.ps1',
    'uninstall.ps1',
    'fetch-wintun.ps1',
    'README.md',
    'wintun.dll',
    'wintun-LICENSE.txt'
)

foreach ($name in $packageFiles) {
    $src = Join-Path $sourceDir $name
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
        continue
    }
    $dst = Join-Path $InstallDir $name
    if (-not (Test-SameWindowsPath -A $src -B $dst)) {
        Copy-Item -LiteralPath $src -Destination $dst -Force
    }
    Unblock-File -LiteralPath $dst -ErrorAction SilentlyContinue
}

# Build real `meshvpn up` flags to pass to `meshvpn service install`.
$upArgs = New-Object System.Collections.Generic.List[string]
if (-not (Test-SameWindowsPath -A $StateDir -B $DefaultDataDir)) {
    $upArgs.Add('--state-dir')
    $upArgs.Add($StateDir)
    $upArgs.Add('--state')
    $upArgs.Add((Join-Path $StateDir 'routes.json'))
}
if ($Bundle -ne '') {
    $upArgs.Add('--bundle')
    $upArgs.Add($Bundle)
}
if ($Paths -ne '') {
    $upArgs.Add('--paths')
    $upArgs.Add($Paths)
}
if ($Tun -ne '' -and $Tun -ne 'mvtun0') {
    $upArgs.Add('--tun')
    $upArgs.Add($Tun)
}
if ($Lan -ne '' -and $Lan -ne 'auto') {
    $upArgs.Add('--lan')
    $upArgs.Add($Lan)
}
if ($Dns -ne '' -and $Dns -ne '1.1.1.1') {
    $upArgs.Add('--dns')
    $upArgs.Add($Dns)
}
if ($DisableInboundReplies) {
    $upArgs.Add('--inbound-replies=false')
}
if ($LogLevel -ne '' -and $LogLevel -ne 'warn') {
    $upArgs.Add('--log-level')
    $upArgs.Add($LogLevel)
}
if ($ExplainLog -ne '') {
    $upArgs.Add('--explain-log')
    $upArgs.Add($ExplainLog)
}
if ($MonitorApp -ne '') {
    $upArgs.Add('--monitor-app')
    $upArgs.Add($MonitorApp)
}
if ($null -ne $ExtraArgs -and $ExtraArgs.Count -gt 0) {
    foreach ($arg in $ExtraArgs) {
        if ($null -ne $arg -and $arg -ne '') {
            $upArgs.Add($arg)
        }
    }
}

Write-Host "Installing Windows service '$ServiceName'..."
$upArgsArray = $upArgs.ToArray()
& $installedExe service install @upArgsArray
if ($LASTEXITCODE -ne 0) {
    throw "meshvpn.exe service install failed (exit code $LASTEXITCODE)."
}

# Re-assert strict state dir ACLs after service install.
Ensure-PrivateStateDir -Path $DefaultDataDir
if (-not (Test-SameWindowsPath -A $StateDir -B $DefaultDataDir)) {
    Ensure-PrivateStateDir -Path $StateDir
}

$hasBundle = Test-Path -LiteralPath (Join-Path $StateDir 'bundle.cbor') -PathType Leaf
$hasPaths = Test-Path -LiteralPath (Join-Path $StateDir 'paths.json') -PathType Leaf
$hasConfig = $hasBundle -or $hasPaths -or ($Paths -ne '') -or ($Bundle -ne '')

if ($NoStart) {
    Write-Host "Installed to '$InstallDir' (state dir: '$StateDir'). Service '$ServiceName' was not started (-NoStart)."
} elseif ($Start -or $hasConfig) {
    Write-Host "Starting Windows service '$ServiceName'..."
    & $installedExe service start
    if ($LASTEXITCODE -ne 0) {
        throw "meshvpn.exe service start failed (exit code $LASTEXITCODE). Check '$DefaultDataDir\meshvpn.log'."
    }
    Write-Host "Installed and started '$ServiceName'."
} else {
    Write-Host "Installed to '$InstallDir' (state dir: '$StateDir')."
    Write-Host "Service '$ServiceName' is registered (automatic start) but not started because no enrollment or config was found."
    Write-Host "Next steps:"
    Write-Host "  1. & '$installedExe' keygen"
    Write-Host "  2. Send box_public_key to the operator and obtain invite.json"
    Write-Host "  3. & '$installedExe' enroll <invite.json>"
    Write-Host "  4. & '$installedExe' service start"
}
