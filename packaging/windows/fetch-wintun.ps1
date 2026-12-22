#Requires -Version 5.1
<#
.SYNOPSIS
    Downloads and SHA-256-verifies the official signed Wintun 0.14.1 amd64 DLL.

.DESCRIPTION
    Note: meshvpn.exe already embeds Wintun 0.14.1 (amd64/wintun.dll) inside
    sing-tun via go:embed and loads it from memory (memmod). Placing wintun.dll
    on disk is NOT required for normal operation.

    Use this script only if you need the standalone official signed wintun.dll
    (for example, to inspect or verify it side-by-side). Both the release
    archive and the extracted amd64 DLL are checked against pinned SHA-256
    digests before anything is written to OutDir.

    License: Wintun source code is GPL-2.0. Official prebuilt signed binaries
    from wintun.net are redistributed under WireGuard LLC's separate prebuilt
    binaries license (see LICENSE.txt inside the downloaded archive).
#>
[CmdletBinding()]
param(
    [string]$OutDir = $PSScriptRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$WintunVersion = '0.14.1'
$WintunUrl = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
$ExpectedZipSha256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
$ExpectedDllSha256 = 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
$DllRelPath = 'wintun\bin\amd64\wintun.dll'
$LicenseRelPath = 'wintun\LICENSE.txt'

function Assert-Sha256 {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Expected
    )
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $Expected.ToLowerInvariant()) {
        throw "SHA-256 mismatch for '$Path': expected $Expected, got $actual."
    }
}

$OutDir = [System.IO.Path]::GetFullPath($OutDir)
if (-not (Test-Path -LiteralPath $OutDir)) {
    [void][System.IO.Directory]::CreateDirectory($OutDir)
}

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('meshvpn-wintun-' + [guid]::NewGuid().ToString('N'))
$zipPath = Join-Path $tempRoot "wintun-$WintunVersion.zip"
$extractDir = Join-Path $tempRoot 'extract'

try {
    [void][System.IO.Directory]::CreateDirectory($tempRoot)
    Write-Host "Downloading $WintunUrl ..."
    Invoke-WebRequest -UseBasicParsing -Uri $WintunUrl -OutFile $zipPath

    Assert-Sha256 -Path $zipPath -Expected $ExpectedZipSha256
    Write-Host "Archive SHA-256 verified: $ExpectedZipSha256"

    Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force

    $dllSrc = Join-Path $extractDir $DllRelPath
    if (-not (Test-Path -LiteralPath $dllSrc -PathType Leaf)) {
        throw "Expected DLL not found in archive: $DllRelPath"
    }
    Assert-Sha256 -Path $dllSrc -Expected $ExpectedDllSha256
    Write-Host "DLL SHA-256 verified: $ExpectedDllSha256"

    $dllDst = Join-Path $OutDir 'wintun.dll'
    Copy-Item -LiteralPath $dllSrc -Destination $dllDst -Force

    $licSrc = Join-Path $extractDir $LicenseRelPath
    if (Test-Path -LiteralPath $licSrc -PathType Leaf) {
        Copy-Item -LiteralPath $licSrc -Destination (Join-Path $OutDir 'wintun-LICENSE.txt') -Force
    }

    Write-Host "Saved verified wintun.dll ($WintunVersion amd64) to '$dllDst'."
    Write-Host 'Note: meshvpn.exe already embeds this exact Wintun 0.14.1 DLL via sing-tun.'
} finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
