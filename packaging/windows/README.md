# MeshVPN Windows Client Package

> **Status: pre-alpha.** Windows support is actively tested in CI for packaging,
> install, and uninstall, but end-to-end tunnel testing on real networks is
> ongoing.

## Contents

- `meshvpn.exe` — native client CLI and Windows service (`enroll`, `up`, `down`, `status`, `service`)
- `meshctl.exe` — owner/admin CLI (only needed by network operators)
- `install.ps1` — installs binaries to `Program Files`, restricts state directory ACLs, and registers the `MeshVPN` service
- `uninstall.ps1` — stops/removes the service, cleans up routes, DNS cache, and persistent WFP filters, and deletes the install directory
- `fetch-wintun.ps1` — optional SHA-256-pinned downloader for the official signed `wintun.dll` 0.14.1 (`amd64`)
- `README.md` — this guide

## Quick Start

1. Extract the zip archive to a temporary folder.
2. Open an **elevated (Administrator) PowerShell** in that folder.
3. Run the installer (idempotent; safe to re-run to upgrade or repair):

   ```powershell
   .\install.ps1
   ```

   This copies the package to `%ProgramFiles%\MeshVPN`, creates or tightens
   `%ProgramData%\MeshVPN` with the protected DACL
   `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` (SYSTEM and Administrators only), and
   registers the `MeshVPN` Windows service (automatic start, 5 s restart on
   failure). Because no enrollment exists yet, the service is not started.

   Upgrading a running service keeps the kill switch armed: the old service
   is stopped with `service stop --keep-kill-switch` and removed without
   `down`, and the new service takes the kill switch over when it starts.
   If the upgrade stops midway, or no service is started afterwards, the
   installer prints the recovery step; it is always `meshvpn.exe down`.

   A service installed by an older build ignores `--keep-kill-switch`. The
   installer detects it, disables the service, kills its process (the
   persistent WFP filters stay) and deletes the registration instead.

   After starting the service the installer waits up to 90 s for `status` to
   report a connected tunnel. Otherwise it prints the recovery commands and
   exits with code 1; the service stays installed and running.

4. Generate a device key and enroll with the invite sent by the operator:

   ```powershell
   & "$env:ProgramFiles\MeshVPN\meshvpn.exe" keygen
   # Send the printed box_public_key to the operator and receive invite.json.
   & "$env:ProgramFiles\MeshVPN\meshvpn.exe" enroll invite.json
   & "$env:ProgramFiles\MeshVPN\meshvpn.exe" service start
   ```

   Alternatively, re-running `.\install.ps1` after enrolling starts the service
   automatically.

5. Check status and logs:

   ```powershell
   & "$env:ProgramFiles\MeshVPN\meshvpn.exe" status --json
   Get-Content "$env:ProgramData\MeshVPN\meshvpn.log" -Tail 50
   ```

6. Stop or uninstall:

   ```powershell
   & "$env:ProgramFiles\MeshVPN\meshvpn.exe" service stop
   .\uninstall.ps1          # preserves enrollment/state in %ProgramData%\MeshVPN
   .\uninstall.ps1 -Purge   # also deletes %ProgramData%\MeshVPN
   ```

## Script Parameters

`install.ps1` passes only real `meshvpn.exe up` flags to `meshvpn.exe service install`:

- `-InstallDir` (default: `%ProgramFiles%\MeshVPN`)
- `-StateDir` (default: `%ProgramData%\MeshVPN`; passes `--state-dir` and `--state <StateDir>\routes.json` when customized)
- `-Tun` (default: `mvtun0`; passes `--tun`)
- `-Lan` (default: `auto`; passes `--lan auto|off|CIDR,...`; `auto` may be part
  of the list, e.g. `auto,10.20.0.0/16`)
- `-Dns` (default: `1.1.1.1`; passes `--dns HOST[:PORT]`)
- `-Paths` (optional legacy config; passes `--paths`)
- `-Bundle` (optional signed bundle file; passes `--bundle`)
- `-LogLevel` (default: `warn`; passes `--log-level`)
- `-DisableInboundReplies` (passes `--inbound-replies=false`)
- `-ExplainLog` (passes `--explain-log`)
- `-MonitorApp` (optional absolute path; passes `--monitor-app`)
- `-ExtraArgs` (additional flags forwarded to `meshvpn.exe service install`)
- `-NoStart` (register service without starting it)
- `-Start` (force starting the service even if no state file is detected)

`uninstall.ps1` is idempotent and removes the `MeshVPN` service, runs
`meshvpn.exe down` to delete routes listed in `routes.json`, flush DNS, and
remove the persistent WFP provider (`{1c2d152e-7342-429d-a123-dc05a934df44}`),
sublayer (`{bb2141b0-0f53-4848-80de-f1d4adc393eb}`), and filters, then deletes
`InstallDir`:

- `-InstallDir` (default: `%ProgramFiles%\MeshVPN`)
- `-StateDir` (default: `%ProgramData%\MeshVPN`)
- `-Tun` (default: `mvtun0`)
- `-RoutesFile` (default: `<StateDir>\routes.json`)
- `-Purge` (also delete `StateDir`)

## Wintun Driver and License Terms

**`wintun.dll` is not required on disk.** The engine's `sing-tun` package embeds
the official signed Wintun 0.14.1 `amd64/wintun.dll` via `go:embed` and loads
it from memory (`memmod`). No binary DLL is committed to this repository.

If you need a standalone verified copy of `wintun.dll` (for inspection or
side-by-side testing), run the pinned fetch script:

```powershell
.\fetch-wintun.ps1
```

Pinned artifacts:

- Archive: `https://www.wintun.net/builds/wintun-0.14.1.zip`
- Archive SHA-256: `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`
- Extracted `wintun/bin/amd64/wintun.dll` SHA-256: `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`

### Wintun License Terms for Redistribution

- **Source code:** Wintun source code is licensed under **GPL-2.0**.
- **Prebuilt signed binaries (`wintun.dll`):** Official Microsoft-signed
  binaries from `wintun.net` are distributed under WireGuard LLC's separate
  **Prebuilt Binaries License** (`LICENSE.txt` / `prebuilt-binaries-license.txt`
  inside the official zip):
  - Redistribution is permitted unmodified alongside software that uses the
    driver strictly through the permitted API (`wintun.h`).
  - Standalone redistribution, resale/sublicensing, modification, reverse
    engineering, decompilation, disassembly, or extraction is prohibited.
  - Proprietary notices and copyrights must be preserved, and WireGuard LLC /
    Wintun names must not be used for endorsement without written consent.
  - Provided "AS IS" without warranty.
- **Official guidance:** Distributing the official prebuilt, signed binaries
  from `wintun.net` is the only officially supported way to distribute Wintun.

## Known Limitations

- The WFP kill switch is **persistent**: if `meshvpn.exe` crashes, the host
  stays blocked until the service restarts or you run `meshvpn.exe down` (or
  `.\uninstall.ps1`).
- Once `install.ps1` or `service install` tightens `%ProgramData%\MeshVPN`,
  non-elevated CLI calls cannot read or write that directory; run `meshvpn.exe`
  elevated or pass a separate `--state-dir`.
- `--geo-split` is not supported on Windows and returns an error.
- IPv6 entry endpoints are not supported on Windows yet.
- The desktop GUI is read-only and cannot connect or disconnect.
