# MeshVPN Linux Client Package

This archive contains:

- `meshvpn` — MeshVPN client binary (`linux/amd64`)
- `meshvpn.service` — hardened `systemd` unit (`Type=notify`, `CAP_NET_ADMIN` + `CAP_NET_RAW`)
- `meshvpn-boot.service` — early-boot fail-closed kill switch unit (`Before=network-pre.target`)
- `install.sh` — idempotent installer (supports `DESTDIR` and `--dry-run`)
- `uninstall.sh` — idempotent uninstaller that removes routes, nftables, TUN, and DNS state
- `README.md` — this guide

The kill switch (`nftables` table `inet meshvpn_client`) is fail-closed: on a crash,
`SIGKILL`, or system shutdown/reboot, traffic stays blocked until `systemd` restarts
`meshvpn` or you run `sudo meshvpn down`. `meshvpn-boot.service` is ordered after
`nftables.service`, `firewalld.service`, `iptables.service`, and `ip6tables.service` so
boot-time `flush ruleset` runs first, and skips arming if the `meshvpn` binary is missing
or non-executable, `meshvpn.service` is disabled, or `/etc/meshvpn/no-boot-lock` exists.
`systemctl disable meshvpn` also disables `meshvpn-boot.service` (`Also=`). Note that a
manual runtime `systemctl restart nftables` whose ruleset starts with `flush ruleset`
will still remove `inet meshvpn_client`.

## No network after reboot (recovery)

If the machine comes up offline (for example after a broken or rejected config/bundle,
manual `meshvpn up` crash, or downgrade), this is intentional fail-closed behaviour:
`meshvpn up` never silently drops an armed early-boot kill switch on startup failure,
because doing so would leak traffic. Instead it logs an `ERROR` with the exact recovery
command (including `--state-dir` when non-default) and records it in `meshvpn status`:

```sh
# 1. Preferred: remove the kill switch, routes, DNS rules, and killswitch.nft
#    (add --state-dir DIR if the service uses a custom --state-dir)
sudo meshvpn down

# 2. If the meshvpn binary is unavailable or broken:
sudo nft delete table inet meshvpn_client && sudo rm -f /var/lib/meshvpn/killswitch.nft

# 3. Escape hatch from recovery/live boot (disables early-boot lock without nft):
sudo touch /etc/meshvpn/no-boot-lock
# Remove /etc/meshvpn/no-boot-lock once fixed to re-enable the early-boot lock.
```

## Install

```sh
sudo ./install.sh
```

By default `install.sh` installs `/usr/bin/meshvpn`, `/etc/systemd/system/meshvpn.service`,
and a drop-in `/etc/systemd/system/meshvpn.service.d/10-meshvpn.conf` running `meshvpn up`
(which uses an active enrolled bundle in `/var/lib/meshvpn` and falls back to
`/etc/meshvpn/paths.json`).

### Enroll (recommended)

```sh
sudo meshvpn keygen                 # prints box_public_key for `meshctl device add`
sudo meshvpn enroll invite.json     # or a `meshvpn-invite:...` URI
sudo systemctl start meshvpn
```

### Legacy `paths.json` or offline bundle

```sh
sudo ./install.sh --paths ./paths.json     # copies to /etc/meshvpn/paths.json (0600)
sudo ./install.sh --bundle ./device.bundle # copies to /etc/meshvpn/bundle.cbor (0600)
```

Useful `install.sh` flags (mapped to real `meshvpn up` flags): `--lan auto|off|CIDR,...`,
`--dns HOST[:PORT]`, `--no-geo-split`, `--geo-dir DIR`, `--geo-dns IP`, `--geo-mark VAL`,
`--no-inbound-replies`, `--tun NAME`, `--mark VAL`, `--log-level LEVEL`, `--no-start`,
`--no-enable`, `--dry-run`, `--destdir DIR`.

## Inbound SSH while `up` runs

The kill switch cuts existing SSH sessions that it does not allow:

- With `--lan auto` (default) only the private and link-local IPv4 subnets of
  this host's own interfaces keep their sessions. The addresses are re-read
  every 2 s, so a start before DHCP or a move to another network is picked up.
- A peer in another subnet (behind a second router, a public address on the
  local segment, CGNAT `100.64.0.0/10`) is cut. Add its subnet with
  `--lan auto,10.20.0.0/16`; the host needs a specific route to it, the default
  route leads into the tunnel.
- SSH over IPv6 is cut: the paths carry no IPv6, so all IPv6 is blocked, and
  `--lan` does not change that. Connect over IPv4.
- An explicit `--lan` list without `auto` is never rewritten; `off` allows none.

## Operate

```sh
sudo systemctl status meshvpn
sudo meshvpn status --json       # secret-free status
sudo meshvpn bundle update       # fetch newer signed bundle
sudo systemctl reload meshvpn    # reload /etc/meshvpn/geo/{ru-cidr,ru-domains}.txt
sudo systemctl stop meshvpn      # ends the service; clean stop: removes routes, DNS, kill switch
sudo meshvpn down                # manual fail-closed recovery
```

## Local API access

A running `up` serves the local API (ADR-0039) on `/run/meshvpn/agent.sock`, open
to root and to the `meshvpn` group. `install.sh` creates the group (also declared
in `/etc/sysusers.d/meshvpn.conf`) and adds the service to it; it never adds
users. To let a user's desktop app talk to the agent:

```sh
sudo usermod -aG meshvpn <user>   # takes effect at the user's next login
```

Members of this group are trusted to control the tunnel.

`disconnect` from the app removes the tunnel and the kill switch (the normal
internet is open) and leaves the service running; `connect` brings them back.
A reboot or a service restart connects again.

## Uninstall

```sh
sudo ./uninstall.sh              # keeps /etc/meshvpn and /var/lib/meshvpn
sudo ./uninstall.sh --purge      # also deletes config, keys, and enrollment
```

`uninstall.sh` stops and disables `meshvpn.service`, runs `meshvpn down` (with direct
`resolvectl` / `ip` / `nft` fallback), and verifies no TUN, policy routes, nftables table
`inet meshvpn_client`, or per-link DNS settings remain.

## Test without touching the host

```sh
DESTDIR=/tmp/meshvpn-root ./install.sh --no-start
DESTDIR=/tmp/meshvpn-root ./uninstall.sh --purge
```
