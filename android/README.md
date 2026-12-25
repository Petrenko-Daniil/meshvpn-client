# MeshVPN Android App

> **Status: COMPILED & UNIT-TESTED (NOT YET DEVICE-TESTED).** The `gomobile bind`
> AAR (`android/arm64`), JVM unit tests, Android Lint (`lintDebug`), and debug
> APK have been built and verified with Android SDK 35, NDK 27.2.12479018,
> Gradle 8.11.1, and Go 1.27.5. Runtime behavior on real Android devices
> (VpnService, Always-on / Lockdown, IPv6 capture, OEM ROMs) remains unverified.

Minimal Android `VpnService` client for MeshVPN wrapping the gomobile-bindable
Go package [`client/androidvpn`](../androidvpn/vpn.go).

See umbrella [`docs/CLIENT.md` §11.7](../../docs/CLIENT.md) for the Go-side
architecture and preparation.

## Layout

- `app/src/main/java/org/meshvpn/android/`
  - `MeshVpnService.kt` — `VpnService` lifecycle, TUN establishment, DNS on `VpnService.Builder`, `Protector` callback via `VpnService.protect(fd)`, foreground notification, fail-closed TUN hold on error, Always-on VPN / lockdown status reporting.
  - `EngineBridge.kt` — thin wrapper around the exact `gomobile bind` output for `androidvpn.Runner`, `Config`, `Protector`, and `Status`.
  - `NetworkChangeMonitor.kt` — `ConnectivityManager.NetworkCallback` feeding ordered non-VPN physical networks to `VpnService.setUnderlyingNetworks`.
  - `ConfigStorage.kt` — app-private storage under `noBackupFilesDir/meshvpn/` (excluded from cloud backup and device transfers), atomic writes, bounded SAF document reading.
  - `ServiceNotifier.kt` — low-importance foreground notification channel and actions (Disconnect / Retry).
  - `RuntimeStateStore.kt` — in-process `StateFlow<UiStatus>` shared between service and UI.
  - `MainActivity.kt` — minimal Russian-first UI (English strings in `res/values-en/`) with status display, VPN consent via `VpnService.prepare`, connect/disconnect, VPN settings shortcut, and file/invite import.
- `app/src/main/java/org/meshvpn/android/logic/` — pure Kotlin (no Android framework deps):
  - `TunConfigValidator.kt` — validates TUN name/CIDR/MTU/upstream DNS and derives the in-subnet TUN DNS address (`198.18.0.3` for default `198.18.0.1/29`).
  - `ImportValidator.kt` — strict invite URI/JSON parser & validator mirroring `client/enroll/invite.go` and `spec/proto/authority/README.md` §5.6, bundle/paths validation, and secret redaction.
  - `StatusMapper.kt` — maps `androidvpn.Status` fields to typed UI state, clamps counters, sanitizes errors, formats uptime.
  - `KillSwitchState.kt` — fail-closed TUN hold state machine and API 29+ lockdown evaluator.
  - `UnderlyingNetworkTracker.kt` — orders non-VPN physical networks (validated + unmetered first) and returns an empty list (never `null`) when offline.
- `app/src/test/java/org/meshvpn/android/logic/` — JUnit 4 unit tests for all 5 pure Kotlin modules.
- `scripts/build.sh` — builds the AAR with `gomobile bind` and runs unit tests + APK assembly with Gradle.

## Go `androidvpn` API used

This app uses only the exact symbols currently exported by
`meshvpn.local/client/androidvpn` (no invented methods):

- `Androidvpn.newRunner()` -> `Runner`
- `Androidvpn.generateKey(String stateDir, boolean force)` -> `String` (hex public key; private key stays in `noBackupFilesDir/meshvpn/device.key`)
- `Androidvpn.enroll(String stateDir, String invite, boolean force, long timeoutSeconds)` -> `EnrollResult` (auto-generates `device.key` only when missing; reuses `client/enroll`; redacts tokens and server addresses from errors)
- `Androidvpn.installBundle(String stateDir, byte[] raw)` -> `long` (verified sequence number; reuses `enroll.Manager.ImportBytes` with full `core/bundle` verification and anti-rollback)
- `Runner.start(Config, Protector)` (throws `Exception` on Go `error`)
- `Runner.stop()` (throws `Exception` on Go `error`; safe to call concurrently during `start`)
- `Runner.status()` -> `Status`
- `Protector.protect(int fd)` (throws `Exception` when `VpnService.protect(fd)` returns `false`, failing closed)
- `Config`: `TunFD`, `TunName`, `TunAddress`, `MTU`, `DNSServer`, `IPv4Only`, `StateDir`, `CacheDir`, `PathsFile`, `LogLevel`
- `Status`: `State`, `Running`, `PathID`, `Server`, `Exit`, `Transport`, `PathState`, `LastError`, `BundleSeq`, `UptimeSeconds`, `DroppedEvents`
- `EnrollResult`: `Status`, `NetworkID`, `DeviceID`, `Seq`, `CreatedKey`

### Enrollment & offline bundle flow

- Importing an invite (`meshvpn-invite:...` URI or JSON) validates and stores it in `noBackupFilesDir/meshvpn/pending_invite.json` with tokens and server addresses redacted from errors and UI text.
- Pressing **Connect** with a pending invite and no active bundle runs `Androidvpn.enroll` **before** `VpnService.Builder.establish()` so enrollment happens before the TUN is up; on success `pending_invite.json` is deleted and the service connects immediately. If a fail-closed TUN blackhole is already open (`ERROR_LOCKED`), enrollment is refused until the user explicitly disconnects.
- Importing a `.cbor` bundle verifies and installs it atomically via `Androidvpn.installBundle` (never overwriting `bundle.cbor` with unverified bytes).

### Remaining `androidvpn` gaps

1. An in-Go network-change notification / socket reset callback (`engine/platform.go` uses a no-op interface monitor). `NetworkChangeMonitor` updates `VpnService.setUnderlyingNetworks` at the OS level, but Go-side socket resets and baseline reloads await a future `androidvpn` API addition.
2. Enrolling through `VpnService.protect(fd)` when Android Always-on Lockdown is already active before the first bundle exists.
3. Re-enrolling onto a different network/device from the UI when an active bundle already exists.

## Build instructions

### Prerequisites

1. Full umbrella checkout (`git clone --recursive`) with fetched engine sources:
   ```sh
   make engine-src
   ```
2. Go version matching `client/go.mod` (`1.27.5` or compatible toolchain).
3. `gomobile` and `gobind`:
   ```sh
   go install golang.org/x/mobile/cmd/gomobile@latest
   gomobile init
   ```
4. JDK 17, Android SDK (API 35 platform & build-tools), Android NDK (`ANDROID_NDK_HOME`), and Gradle 8.9+ (or generate a wrapper once via `gradle wrapper` in `client/android/`).

### One-shot build

```sh
export ANDROID_HOME=/path/to/android-sdk
export ANDROID_NDK_HOME=/path/to/android-ndk
./client/android/scripts/build.sh
```

Common options:

```sh
# Build only the gomobile AAR (default target: android/arm64, javapkg: org.meshvpn.core)
./client/android/scripts/build.sh --aar-only

# Build AAR for both arm64 and arm32
GO_TARGETS=android/arm64,android/arm ./client/android/scripts/build.sh

# Build only APK + JVM unit tests after AAR exists
./client/android/scripts/build.sh --apk-only --debug

# Build unsigned release APK
./client/android/scripts/build.sh --apk-only --release
```

Manual `gomobile bind` command executed by the script (from `client/`):

```sh
gomobile bind \
  -target=android/arm64 \
  -androidapi=24 \
  -javapkg=org.meshvpn.core \
  -tags=with_utls,with_quic,with_xhttp,with_wireguard,with_awg,with_gvisor \
  -ldflags="-s -w" \
  -o android/app/libs/meshvpn-core.aar \
  ./androidvpn
```

## Kill switch behaviour (fail-closed)

Unlike Linux (`nftables` table `inet meshvpn_client`) or Windows (persistent
WFP filters), an unprivileged Android app **cannot** install persistent kernel
firewall rules. The app therefore combines in-app fail-closed `VpnService`
behaviour with guidance toward Android's system lockdown.

### What this app enforces while running

- **No bypass:** `VpnService.Builder.allowBypass()` is never called.
- **No self-exclusion:** `addDisallowedApplication(packageName)` is never called; only outbound engine sockets passed to `VpnService.protect(fd)` bypass the TUN. If `protect(fd)` returns `false`, `Protector.protect` throws an exception so Go aborts dialing instead of using an unprotected socket.
- **Full capture:** routes `0.0.0.0/0` and `::/0` into the TUN; `allowFamily(OsConstants.AF_INET6)` is never called while `IPv4Only` is enabled.
- **DNS inside the tunnel:** sets `Builder.addDnsServer("198.18.0.3")` (within the default `198.18.0.1/29` TUN subnet), which `sing-box` hijacks on port 53 and forwards over TCP through `mesh`.
- **Fail-closed error hold:** if `Runner.start()` fails or `Runner.status()` enters `"error"` after the TUN fd has been established, `MeshVpnService` **keeps the established TUN fd open** (`ERROR_LOCKED`) with a persistent notification offering Retry / Disconnect. Traffic remains routed into the closed TUN instead of leaking to cleartext until the user explicitly disconnects.
- **Explicit offline underlying network:** when no non-VPN internet network is available, `NetworkChangeMonitor` calls `setUnderlyingNetworks(emptyArray())` rather than `null`.

### What Android **does** guarantee (only with system settings enabled)

When the user enables **Settings → Network & internet → VPN → MeshVPN →
Always-on VPN** AND **Block connections without VPN** (Lockdown mode):

- Android starts `MeshVpnService` on boot/restart using the `android.net.VpnService` action (handled by `MeshVpnService.onStartCommand`).
- Android's `netd` / kernel routing rules drop non-VPN traffic while the tunnel is disconnected, starting, crashed (`SIGKILL`), or revoked.
- `VpnService.protect(fd)` continues to exempt the app's own protected outbound engine sockets under Lockdown mode so the tunnel can still connect.
- On Android 10+ (API 29+), the app reads `isAlwaysOn` and `isLockdownEnabled` to display the real lockdown state in the UI.

### What Android **does NOT** guarantee

- **Without "Block connections without VPN":** there is **no** persistent kill switch. If the process is killed (`SIGKILL` / OOM), crashes, is force-stopped, or consent is revoked, all traffic immediately flows over the physical network in cleartext.
- **Apps cannot enable Always-on VPN or Lockdown programmatically** on normal (non-Device-Owner / non-MDM) devices; the user must turn both switches on in Android Settings.
- **Before First Unlock (Direct Boot):** app config lives in credential-encrypted `noBackupFilesDir`, not device-protected storage. After a reboot and before the user unlocks the device, the service cannot read `device.key`/`bundle.cbor` and cannot connect (if Lockdown is enabled, traffic stays blocked until unlock; otherwise traffic is unprotected).
- **`onRevoke()`:** if the user revokes VPN permission or starts another VPN, Android immediately tears down the TUN. The service cannot keep the TUN blackhole open after `onRevoke()`.
- **Force-stop:** Android terminates the service and suppresses restarts until the user opens the app manually. With Lockdown enabled, the device stays offline until the app is reopened or Lockdown is disabled.
- **Platform exemptions:** emergency calls and certain privileged carrier/system UIDs (e.g. IMS/VoLTE on some OEM builds) may bypass VPN lockdown outside app control. Lockdown also blocks local LAN connections.
- **Pre-API 29 devices:** `isAlwaysOn` and `isLockdownEnabled` are unavailable, so the UI shows an unknown status and directs the user to check system settings.
- **Unestablished TUN failure:** if `VpnService.Builder.establish()` itself returns `null` (or fails before a TUN fd exists), the app cannot hold a TUN blackhole; only OS Lockdown prevents leaks.

## Build verification status & remaining device checks

Verified on SDK build (Go 1.27.5, NDK 27.2.12479018, SDK 35, Gradle 8.11.1):
1. **Gradle / AGP / Kotlin / AndroidX versions** (`AGP 8.7.3`, `Kotlin 2.0.21`, `compileSdk 35`, `core-ktx 1.15.0`, `appcompat 1.7.0`, `lifecycle-runtime-ktx 2.8.7`, `kotlinx-coroutines-android 1.9.0`, `junit 4.13.2`).
2. **`gomobile bind` generated Java names & package:** `-javapkg=org.meshvpn.core ./androidvpn` produces `org.meshvpn.core.androidvpn` matching `EngineBridge.kt` (`Androidvpn.newRunner()`, `Config` getters/setters, `Protector.protect(int) throws Exception`, `Runner`, `Status`).
3. **`gomobile bind` compatibility with `meshvpn.local/client/androidvpn`** (Go 1.27.5 + `sing-box-lx` + `CLIENT_TAGS` including `with_gvisor`, `with_awg`, `with_utls`, `with_quic`, `with_xhttp`) with `golang.org/x/mobile/cmd/gobind` recorded as a `tool` dependency in `client/go.mod`.

Still unverified without a real Android device:
4. **`VpnService.Builder.addRoute("::", 0)` without an IPv6 `addAddress`:** expected to capture/block IPv6 on modern Android; some OEM ROMs may reject `::/0` without an IPv6 address (e.g. ULA `fd00::/126`) and should be tested on real devices.
5. **Foreground service type `specialUse`:** avoids `SecurityException` if `startForeground()` runs before `establish()` during Always-on boot; verify Android 14/15 runtime behavior and Play Store policy (versus `systemExempted`).
6. **`VpnService` `android:exported="false"` with `BIND_VPN_SERVICE`:** verify Always-on VPN launch works on target Android versions and OEM skins.
7. **`data_extraction_rules.xml` & `allowBackup="false"`:** verify `noBackupFilesDir` excludes all keys/bundles across backup/restore and device transfer on Android 12+.
