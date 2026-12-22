# MeshVPN Desktop UI

Pre-alpha Flutter desktop status client targeting Linux and Windows first (Android later).
This app uses only the Flutter SDK (`package:flutter/widgets.dart`) with zero extra pub
dependencies.

## Current scope

- Status screen showing lifecycle state, current path, transport/path metadata, uptime, last
  error, and a **Connect / Disconnect** control.
- Abstract [`VpnClient`](lib/vpn_client.dart) interface and immutable `VpnStatus` model whose
  JSON field names match `meshvpn status --json` in `client/cmd/meshvpn/status.go`:
  `state`, `mode`, `pid`, `running`, `started_at`, `updated_at`, `uptime_seconds`, `path_id`,
  `server`, `exit`, `transport`, `path_state`, `last_error`, `bundle_seq`.
- In-memory [`FakeVpnClient`](lib/fake_vpn_client.dart) for development and widget tests.
  There is no live daemon/IPC wiring yet.

## Development

Using the workspace-local Flutter SDK at `/nvme/projects/MeshVpn/.tools/flutter`:

```sh
FLUTTER=/nvme/projects/MeshVpn/.tools/flutter/bin/flutter
cd client/ui

"$FLUTTER" pub get
"$FLUTTER" analyze
"$FLUTTER" test
"$FLUTTER" build linux
```

On Windows, build with `flutter build windows`.
