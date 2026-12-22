# Running `meshvpn` with systemd (Linux)

`meshvpn.service` runs the headless Linux client (`meshvpn up`) as a `Type=notify`
service with hardening enabled and a fail-closed `nftables` kill switch.

- On crash, `SIGKILL`, or restart, table `inet meshvpn_client` stays active until the
  restarted service replaces it atomically or you run `meshvpn down`.
- On a clean stop (`systemctl stop meshvpn`), `meshvpn` removes routes, DNS rules, and
  the kill switch; `ExecStopPost` runs `meshvpn down` only when `SERVICE_RESULT=success`.

## Install

1. Install the built `meshvpn` binary and the unit file:

   ```sh
   sudo install -m 0755 meshvpn /usr/bin/meshvpn
   sudo install -m 0644 meshvpn.service /etc/systemd/system/meshvpn.service
   sudo systemctl daemon-reload
   ```

2. Place the path config (contains credentials, mode `0600`):

   ```sh
   sudo install -d -m 0700 /etc/meshvpn
   sudo install -m 0600 paths.json /etc/meshvpn/paths.json
   ```

   To use an enrolled bundle in `/var/lib/meshvpn` (or pass extra flags such as
   `--lan off` or `--geo-split=false`), override `ExecStart` with a drop-in:

   ```sh
   sudo systemctl edit meshvpn
   ```

   ```ini
   [Service]
   ExecStart=
   ExecStart=/usr/bin/meshvpn up
   ```

3. Enable and start the service:

   ```sh
   sudo systemctl enable --now meshvpn
   ```

## Status and reload

```sh
sudo systemctl status meshvpn
sudo meshvpn status --json
sudo systemctl reload meshvpn   # reloads /etc/meshvpn/geo/ without dropping the tunnel
```

`meshvpn status --json` reads `$STATE_DIRECTORY/status.json` (default
`/var/lib/meshvpn/status.json` as root) and reports connection state, selected logical
server/exit and transport, uptime, and last error without any secrets.

## Uninstall

```sh
sudo systemctl disable --now meshvpn
sudo rm -f /etc/systemd/system/meshvpn.service
sudo systemctl daemon-reload
```

If the service stopped abnormally and the kill switch is still active, open the network
with:

```sh
sudo meshvpn down
```

Optionally remove the binary and local data:

```sh
sudo rm -f /usr/bin/meshvpn
sudo rm -rf /etc/meshvpn /var/lib/meshvpn
```
