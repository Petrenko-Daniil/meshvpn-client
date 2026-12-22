# MeshVPN Desktop UI

Pre-alpha Flutter desktop status client targeting Linux and Windows first (Android later).
This app uses only the Flutter SDK (`package:flutter/widgets.dart`) with zero extra pub
dependencies.

## Current scope

- Status screen with a dark theme and clear visual states (`connected`, `connecting`,
  `starting`, `degraded`, `no_path`, `stopping`, `stopped`, `error`, plus `stale` and missing
  status detection), key connection summary, last error, **Connect / Disconnect** control, and
  a collapsible **Details** section showing all 14 `meshvpn status --json` fields.
- English and Russian UI strings selected automatically from the system locale (pure Flutter
  SDK `LocalizationsDelegate`, no extra pub packages).
- Vector status glyphs drawn with `CustomPaint` (`uses-material-design: false`).
- Abstract [`VpnClient`](lib/vpn_client.dart) interface and immutable `VpnStatus` model whose
  JSON field names match `meshvpn status --json` in `client/cmd/meshvpn/status.go`:
  `state`, `mode`, `pid`, `running`, `started_at`, `updated_at`, `uptime_seconds`, `path_id`,
  `server`, `exit`, `transport`, `path_state`, `last_error`, `bundle_seq`.
- Default read-only [`CliVpnClient`](lib/cli_vpn_client.dart) that polls `meshvpn status --json`
  periodically without elevation (Connect/Disconnect disabled with a short explanation).
  Configure the binary path via `--meshvpn-bin <path>` or `--dart-define=MESHVPN_BIN=<path>`.
- In-memory [`FakeVpnClient`](lib/fake_vpn_client.dart) kept selectable for demos via `--fake`
  or `--dart-define=MESHVPN_USE_FAKE=true`, and used in widget tests.

## Development

With Flutter on your `PATH` (or using the workspace-local SDK at `.tools/flutter`):

```sh
cd client/ui

flutter pub get
flutter analyze
flutter test
flutter build linux
```

On Windows, build with `flutter build windows`.
