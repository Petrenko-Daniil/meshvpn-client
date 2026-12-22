# meshvpn-client

Native MeshVPN client (meshvpn) for Linux and Windows: agent loop, path selection integration, TUN, DNS, geo-split and the OS kill switch.

This repository is a component of [MeshVPN](https://github.com/Petrenko-Daniil/meshvpn) and is
checked out there as the `client/` submodule. It is built and tested from the umbrella
repository (Go workspace, shared Makefile and CI):

```sh
git clone --recursive https://github.com/Petrenko-Daniil/meshvpn.git
cd meshvpn && make check
```

Rules for contributors and coding agents, the decision process and the commit format are
defined in the umbrella repository: [AGENTS.md](https://github.com/Petrenko-Daniil/meshvpn/blob/main/AGENTS.md),
[CONTRIBUTING.md](https://github.com/Petrenko-Daniil/meshvpn/blob/main/CONTRIBUTING.md).
Issues and decisions are tracked in the umbrella repository.

## Headless Linux service

Install/uninstall instructions for the systemd unit live in
[packaging/systemd/README.md](packaging/systemd/README.md). Check runtime state without
secrets via `meshvpn status --json`.

Status: pre-alpha, under active development.
