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

function Assert-SafeStateDir {
    param([Parameter(Mandatory = $true)][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw 'StateDir must not be empty.'
    }
    if ($Path.StartsWith('\\')) {
        throw "StateDir '$Path' must not be a UNC or device path."
    }
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    $root = [System.IO.Path]::GetPathRoot($full).TrimEnd('\', '/')
    if ($full -eq '' -or [string]::Equals($full, $root, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "StateDir '$Path' must not be a drive root."
    }
    $leaf = [System.IO.Path]::GetFileName($full)
    if (-not [string]::Equals($leaf, 'meshvpn', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "StateDir '$full' must have leaf directory name 'MeshVPN' (got '$leaf') so a user directory's ACL is never replaced."
    }
    foreach ($exact in @($env:ProgramData, $env:ALLUSERSPROFILE)) {
        if (-not [string]::IsNullOrWhiteSpace($exact) -and (Test-SameWindowsPath -A $full -B $exact)) {
            throw "StateDir '$full' must not be protected directory '$exact'."
        }
    }
    $protectedRoots = New-Object System.Collections.Generic.List[string]
    foreach ($candidate in @(
        $env:SystemRoot,
        $env:WINDIR,
        $env:ProgramFiles,
        ${env:ProgramFiles(x86)},
        $env:ProgramW6432,
        $env:USERPROFILE,
        $env:PUBLIC,
        $env:APPDATA,
        $env:LOCALAPPDATA,
        $env:OneDrive,
        $env:TEMP,
        $env:TMP
    )) {
        if (-not [string]::IsNullOrWhiteSpace($candidate)) {
            $protectedRoots.Add($candidate)
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($env:SystemDrive)) {
        $protectedRoots.Add((Join-Path ($env:SystemDrive.TrimEnd('\', '/') + '\') 'Users'))
    }
    foreach ($pRoot in $protectedRoots) {
        if ((Test-SameWindowsPath -A $full -B $pRoot) -or (Test-IsUnderDirectory -Path $full -Parent $pRoot)) {
            throw "StateDir '$full' must not be inside protected or user directory '$pRoot'."
        }
    }
    Assert-PathChainNoReparse -Path $full
}

if (-not ('MeshVpn.StateDirAcl' -as [type])) {
    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace MeshVpn {
    public static class StateDirAcl {
        private const uint SDDL_REVISION_1 = 1;
        private const uint READ_CONTROL = 0x00020000;
        private const uint WRITE_DAC = 0x00040000;
        private const uint WRITE_OWNER = 0x00080000;
        private const uint FILE_READ_ATTRIBUTES = 0x00000080;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint FILE_SHARE_DELETE = 0x00000004;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
        private const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;
        private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const int SE_FILE_OBJECT = 1;
        private const uint OWNER_SECURITY_INFORMATION = 0x00000001;
        private const uint DACL_SECURITY_INFORMATION = 0x00000004;
        private const uint PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000;
        private const ushort SE_DACL_PROTECTED = 0x1000;
        private const int ERROR_FILE_NOT_FOUND = 2;
        private const int ERROR_PATH_NOT_FOUND = 3;
        private const int ERROR_ALREADY_EXISTS = 183;
        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        [StructLayout(LayoutKind.Sequential)]
        private struct SECURITY_ATTRIBUTES {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            [MarshalAs(UnmanagedType.Bool)]
            public bool bInheritHandle;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME {
            public uint dwLowDateTime;
            public uint dwHighDateTime;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BY_HANDLE_FILE_INFORMATION {
            public uint dwFileAttributes;
            public FILETIME ftCreationTime;
            public FILETIME ftLastAccessTime;
            public FILETIME ftLastWriteTime;
            public uint dwVolumeSerialNumber;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint nNumberOfLinks;
            public uint nFileIndexHigh;
            public uint nFileIndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateDirectoryW(string lpPathName, ref SECURITY_ATTRIBUTES lpSecurityAttributes);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(IntPtr hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LocalFree(IntPtr hMem);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string StringSecurityDescriptor,
            uint StringSDRevision,
            out IntPtr SecurityDescriptor,
            out uint SecurityDescriptorSize);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetSecurityDescriptorOwner(
            IntPtr pSecurityDescriptor,
            out IntPtr pOwner,
            [MarshalAs(UnmanagedType.Bool)] out bool lpbOwnerDefaulted);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetSecurityDescriptorDacl(
            IntPtr pSecurityDescriptor,
            [MarshalAs(UnmanagedType.Bool)] out bool lpbDaclPresent,
            out IntPtr pDacl,
            [MarshalAs(UnmanagedType.Bool)] out bool lpbDaclDefaulted);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetSecurityDescriptorControl(
            IntPtr pSecurityDescriptor,
            out ushort pControl,
            out uint lpdwRevision);

        [DllImport("advapi32.dll", SetLastError = false)]
        private static extern uint SetSecurityInfo(
            IntPtr handle,
            int ObjectType,
            uint SecurityInfo,
            IntPtr psidOwner,
            IntPtr psidGroup,
            IntPtr pDacl,
            IntPtr pSacl);

        [DllImport("advapi32.dll", SetLastError = false)]
        private static extern uint GetSecurityInfo(
            IntPtr handle,
            int ObjectType,
            uint SecurityInfo,
            out IntPtr ppsidOwner,
            out IntPtr ppsidGroup,
            out IntPtr ppDacl,
            out IntPtr ppSacl,
            out IntPtr ppSecurityDescriptor);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ConvertStringSidToSidW(string StringSid, out IntPtr Sid);

        [DllImport("advapi32.dll", SetLastError = false)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool EqualSid(IntPtr pSid1, IntPtr pSid2);

        private static void VerifyNoReparseAncestors(string dir) {
            string cur = Path.GetFullPath(dir).TrimEnd('\\', '/');
            string root = (Path.GetPathRoot(cur) ?? string.Empty).TrimEnd('\\', '/');
            while (!string.IsNullOrEmpty(cur) && !string.Equals(cur, root, StringComparison.OrdinalIgnoreCase)) {
                IntPtr h = CreateFileW(
                    cur,
                    FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    IntPtr.Zero,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    IntPtr.Zero);
                if (h == INVALID_HANDLE_VALUE) {
                    int err = Marshal.GetLastWin32Error();
                    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
                        string parentMissing = Path.GetDirectoryName(cur);
                        if (string.IsNullOrEmpty(parentMissing) || string.Equals(parentMissing, cur, StringComparison.OrdinalIgnoreCase)) {
                            break;
                        }
                        cur = parentMissing.TrimEnd('\\', '/');
                        continue;
                    }
                    throw new Win32Exception(err, "Failed to open ancestor directory '" + cur + "'.");
                }
                try {
                    BY_HANDLE_FILE_INFORMATION info;
                    if (!GetFileInformationByHandle(h, out info)) {
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to inspect ancestor directory '" + cur + "'.");
                    }
                    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                        throw new InvalidOperationException("Ancestor directory '" + cur + "' must not be a symlink or reparse point.");
                    }
                    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                        throw new InvalidOperationException("Ancestor path '" + cur + "' is not a directory.");
                    }
                } finally {
                    CloseHandle(h);
                }
                string parent = Path.GetDirectoryName(cur);
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, cur, StringComparison.OrdinalIgnoreCase)) {
                    break;
                }
                cur = parent.TrimEnd('\\', '/');
            }
        }

        public static void EnsureDirectory(string path, string daclSddl) {
            if (string.IsNullOrWhiteSpace(path)) {
                throw new ArgumentException("State directory path is empty.", "path");
            }
            string full = Path.GetFullPath(path).TrimEnd('\\', '/');
            string parent = Path.GetDirectoryName(full);
            bool isSystem = false;
            using (WindowsIdentity id = WindowsIdentity.GetCurrent()) {
                if (id.User != null && string.Equals(id.User.Value, "S-1-5-18", StringComparison.OrdinalIgnoreCase)) {
                    isSystem = true;
                }
            }
            string fullSddl = (isSystem ? "O:SY" : "O:BA") + daclSddl;
            IntPtr sdPtr = IntPtr.Zero;
            IntPtr sysSid = IntPtr.Zero;
            IntPtr admSid = IntPtr.Zero;
            try {
                uint sdSize;
                if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(fullSddl, SDDL_REVISION_1, out sdPtr, out sdSize)) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to parse state dir SDDL.");
                }
                IntPtr ownerPtr;
                bool ownerDefaulted;
                if (!GetSecurityDescriptorOwner(sdPtr, out ownerPtr, out ownerDefaulted) || ownerPtr == IntPtr.Zero) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "State dir SDDL produced an empty owner.");
                }
                bool daclPresent;
                IntPtr daclPtr;
                bool daclDefaulted;
                if (!GetSecurityDescriptorDacl(sdPtr, out daclPresent, out daclPtr, out daclDefaulted) || !daclPresent || daclPtr == IntPtr.Zero) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "State dir SDDL produced an empty DACL.");
                }

                if (!string.IsNullOrEmpty(parent)) {
                    VerifyNoReparseAncestors(parent);
                }

                SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES {
                    nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)),
                    lpSecurityDescriptor = sdPtr,
                    bInheritHandle = false
                };
                if (!CreateDirectoryW(full, ref sa)) {
                    int createErr = Marshal.GetLastWin32Error();
                    if (createErr == ERROR_PATH_NOT_FOUND && !string.IsNullOrEmpty(parent)) {
                        VerifyNoReparseAncestors(parent);
                        Directory.CreateDirectory(parent);
                        if (!CreateDirectoryW(full, ref sa)) {
                            createErr = Marshal.GetLastWin32Error();
                        } else {
                            createErr = 0;
                        }
                    }
                    if (createErr != 0 && createErr != ERROR_ALREADY_EXISTS) {
                        throw new Win32Exception(createErr, "Failed to create state directory '" + full + "'.");
                    }
                }

                // Open by handle without following reparse points and without FILE_SHARE_DELETE
                // so the directory cannot be swapped while owner and protected DACL are applied.
                IntPtr h = CreateFileW(
                    full,
                    READ_CONTROL | WRITE_DAC | WRITE_OWNER,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    IntPtr.Zero,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    IntPtr.Zero);
                if (h == INVALID_HANDLE_VALUE) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to open state directory '" + full + "' by handle.");
                }
                try {
                    BY_HANDLE_FILE_INFORMATION info;
                    if (!GetFileInformationByHandle(h, out info)) {
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to inspect state directory '" + full + "'.");
                    }
                    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                        throw new InvalidOperationException("Path '" + full + "' must not be a symlink or reparse point.");
                    }
                    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                        throw new InvalidOperationException("Path '" + full + "' exists and is not a directory.");
                    }
                    if (!string.IsNullOrEmpty(parent)) {
                        VerifyNoReparseAncestors(parent);
                    }

                    uint secErr = SetSecurityInfo(
                        h,
                        SE_FILE_OBJECT,
                        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        ownerPtr,
                        IntPtr.Zero,
                        daclPtr,
                        IntPtr.Zero);
                    if (secErr != 0) {
                        throw new Win32Exception((int)secErr, "Failed to set owner and protected DACL on '" + full + "'.");
                    }

                    IntPtr curOwner;
                    IntPtr curGroup;
                    IntPtr curDacl;
                    IntPtr curSacl;
                    IntPtr curSd = IntPtr.Zero;
                    uint getErr = GetSecurityInfo(
                        h,
                        SE_FILE_OBJECT,
                        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        out curOwner,
                        out curGroup,
                        out curDacl,
                        out curSacl,
                        out curSd);
                    if (getErr != 0) {
                        throw new Win32Exception((int)getErr, "Failed to verify owner and DACL on '" + full + "'.");
                    }
                    try {
                        if (!ConvertStringSidToSidW("S-1-5-18", out sysSid)) {
                            throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to construct SYSTEM SID.");
                        }
                        if (!ConvertStringSidToSidW("S-1-5-32-544", out admSid)) {
                            throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to construct Administrators SID.");
                        }
                        if (curOwner == IntPtr.Zero || (!EqualSid(curOwner, sysSid) && !EqualSid(curOwner, admSid))) {
                            throw new InvalidOperationException("State directory '" + full + "' owner is not SYSTEM or Administrators.");
                        }
                        ushort control;
                        uint rev;
                        if (!GetSecurityDescriptorControl(curSd, out control, out rev) || (control & SE_DACL_PROTECTED) == 0) {
                            throw new InvalidOperationException("State directory '" + full + "' DACL is not protected.");
                        }
                    } finally {
                        if (curSd != IntPtr.Zero) {
                            LocalFree(curSd);
                        }
                    }
                } finally {
                    CloseHandle(h);
                }
            } finally {
                if (sysSid != IntPtr.Zero) {
                    LocalFree(sysSid);
                }
                if (admSid != IntPtr.Zero) {
                    LocalFree(admSid);
                }
                if (sdPtr != IntPtr.Zero) {
                    LocalFree(sdPtr);
                }
            }
        }
    }
}
'@
}

function Ensure-PrivateStateDir {
    param([Parameter(Mandatory = $true)][string]$Path)
    [MeshVpn.StateDirAcl]::EnsureDirectory($Path, $StateDirSDDL)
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
Assert-SafeStateDir -Path $DefaultDataDir
if (-not (Test-SameWindowsPath -A $StateDir -B $DefaultDataDir)) {
    Assert-SafeStateDir -Path $StateDir
}
Ensure-PrivateStateDir -Path $DefaultDataDir
if (-not (Test-SameWindowsPath -A $StateDir -B $DefaultDataDir)) {
    Ensure-PrivateStateDir -Path $StateDir
}

# A meshvpn.exe built before --keep-kill-switch ignores the argument: its stop
# removes the kill switch and its uninstall also runs `down`. The binary is
# only read, never run; an unreadable one counts as old.
function Test-SupportsKeepKillSwitch {
    param([string]$Exe)
    if ([string]::IsNullOrWhiteSpace($Exe) -or -not (Test-Path -LiteralPath $Exe -PathType Leaf)) {
        return $false
    }
    $text = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($Exe))
    return $text.Contains('keep-kill-switch')
}

# The executable the service is registered with (it may differ from InstallDir).
function Get-ServiceExe {
    param([string]$Name)
    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    if ($null -eq $svc -or $svc.PathName -notmatch '^\s*(?:"([^"]+)"|(\S+))') {
        return ''
    }
    if ($Matches.ContainsKey(1)) { return $Matches[1] }
    return $Matches[2]
}

# Removes an old service without letting its own code open the network: kill
# the process (the persistent WFP filters stay) and delete the registration.
# Disabled first, so the recovery actions cannot restart it.
function Stop-LegacyService {
    param([string]$Name)
    Set-Service -Name $Name -StartupType Disabled
    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"
    if ($svc.ProcessId -gt 0) {
        Stop-Process -Id $svc.ProcessId -Force
    }
    Wait-ServiceStopped -Name $Name -TimeoutSeconds 60
    & sc.exe delete $Name | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe delete $Name failed (exit code $LASTEXITCODE)."
    }
}

# The service reports Running before `up` has done anything, so ask `up`
# itself: true once this service process stays connected.
function Wait-VpnUp {
    param([string]$Name, [string]$Exe, [string]$StateDir, [int]$TimeoutSeconds)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $good = 0
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 3
        $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"
        if ($null -eq $svc -or $svc.ProcessId -eq 0) {
            return $false
        }
        $json = & $Exe status --state-dir $StateDir --json
        if ($LASTEXITCODE -ne 0) { continue }
        $st = ($json -join "`n") | ConvertFrom-Json
        # A status left by an earlier run has another pid.
        if ($null -eq $st.PSObject.Properties['pid'] -or $st.pid -ne $svc.ProcessId) { continue }
        if ($st.state -eq 'error') { return $false }
        if ($st.state -eq 'connected' -or $st.state -eq 'degraded') { $good++ } else { $good = 0 }
        if ($good -ge 2) { return $true }
    }
    return $false
}

# Stop and remove any existing service registration so reinstall/upgrade is idempotent.
# The replacement keeps the kill switch armed (--keep-kill-switch): a plain
# stop or uninstall would remove it and open the network until the new service
# starts. $script:keptKillSwitch tracks the armed state for the recovery paths
# below; `meshvpn down` removes the kill switch by hand.
$script:keptKillSwitch = $false
trap {
    if ($script:keptKillSwitch) {
        Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "The kill switch may still be armed. To restore network access run: & '$installedExe' down" -ForegroundColor Yellow
    }
    break
}
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $existing) {
    $oldExe = Get-ServiceExe -Name $ServiceName
    Write-Host "Existing service '$ServiceName' found (status: $($existing.Status)); replacing registration (kill switch stays armed)..."
    Write-Host "If this installation is interrupted and the machine stays offline, run: & '$sourceExe' down" -ForegroundColor Yellow
    if (-not (Test-SupportsKeepKillSwitch -Exe $oldExe)) {
        Write-Warning "The installed service is an older build that cannot hand the kill switch over; stopping its process instead."
        $script:keptKillSwitch = $true
        Stop-LegacyService -Name $ServiceName
        Wait-ServiceAbsent -Name $ServiceName -TimeoutSeconds 30
    } else {
        $helperExe = $oldExe
        if ($existing.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            & $helperExe service stop --keep-kill-switch
            if ($LASTEXITCODE -ne 0) {
                # Nothing changed yet: the old service keeps running.
                throw "Failed to stop existing service '$ServiceName' (exit code $LASTEXITCODE); it was left running and nothing was replaced."
            }
            $script:keptKillSwitch = $true
            Wait-ServiceStopped -Name $ServiceName -TimeoutSeconds 60
        }
        $script:keptKillSwitch = $true
        & $helperExe service uninstall --keep-kill-switch
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to uninstall existing service '$ServiceName' (exit code $LASTEXITCODE)."
        }
        Wait-ServiceAbsent -Name $ServiceName -TimeoutSeconds 30
    }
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

# Re-assert strict state dir owner and protected DACL after service install.
Assert-SafeStateDir -Path $DefaultDataDir
Ensure-PrivateStateDir -Path $DefaultDataDir
if (-not (Test-SameWindowsPath -A $StateDir -B $DefaultDataDir)) {
    Assert-SafeStateDir -Path $StateDir
    Ensure-PrivateStateDir -Path $StateDir
}

$hasBundle = Test-Path -LiteralPath (Join-Path $StateDir 'bundle.cbor') -PathType Leaf
$hasPaths = Test-Path -LiteralPath (Join-Path $StateDir 'paths.json') -PathType Leaf
$hasConfig = $hasBundle -or $hasPaths -or ($Paths -ne '') -or ($Bundle -ne '')

$startRequested = (-not $NoStart) -and ($Start -or $hasConfig)
if ($NoStart) {
    Write-Host "Installed to '$InstallDir' (state dir: '$StateDir'). Service '$ServiceName' was not started (-NoStart)."
} elseif ($startRequested) {
    Write-Host "Starting Windows service '$ServiceName'..."
    & $installedExe service start
    if ($LASTEXITCODE -ne 0) {
        throw "meshvpn.exe service start failed (exit code $LASTEXITCODE). Check '$DefaultDataDir\meshvpn.log'."
    }
    # The new service took the kill switch over when it locked the network.
    $script:keptKillSwitch = $false
    Write-Host "To open the network if the VPN does not work: & '$installedExe' service stop; & '$installedExe' down"
    if (-not (Wait-VpnUp -Name $ServiceName -Exe $installedExe -StateDir $StateDir -TimeoutSeconds 90)) {
        Write-Warning "Installed, but the VPN did not come up. The kill switch may be blocking the network. Log: $DefaultDataDir\meshvpn.log"
        Write-Warning "To restore network access run: & '$installedExe' service stop; & '$installedExe' down"
        exit 1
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

# No service was started, so nothing will take the kill switch over: remove it
# now, as the user asked for no VPN, instead of leaving the host offline.
if ($script:keptKillSwitch) {
    Write-Host "No VPN service is running; restoring network access (meshvpn down)..."
    $downArgs = @('down')
    if (-not (Test-SameWindowsPath -A $StateDir -B $DefaultDataDir)) {
        $downArgs += @('--state', (Join-Path $StateDir 'routes.json'))
    }
    & $installedExe @downArgs
    if ($LASTEXITCODE -ne 0) {
        throw "meshvpn.exe down failed (exit code $LASTEXITCODE). The kill switch may still be armed; run it again."
    }
    $script:keptKillSwitch = $false
}
