> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5-net

This crate builds the `k5net` binary, which is the k5net daemon (`k5net run`) and its command line (`k5net status`, `ping`, `doctor`, `trace`, `up`, `down`, the same as `k5net-ctl`), and later the relay hub and the signer; and its library `k5net_daemon`.

**Status:** a daemon you can run. It reads a strict configuration file, opens the TUN or utun, sets its addresses, MTU and routes, runs the lanes, serves a root-only control socket (`status`, `ping`, `doctor`, `trace`, `connect`, `up`, `down`, each with `--json`), logs one structured line per event with no secrets, serves Prometheus metrics on localhost when asked, narrows its privileges after set-up, and stops cleanly on `SIGTERM`. Service units for systemd and launchd, with install and removal steps: `INSTALL.md`. The library has the data loop of one lane on Linux and macOS (TUN or utun to K5P to UDP and back, with K5P's real handshake, gate, timers and key update; the path manager validating every path before data, failing over and probing sizes; latency flows ahead of bulk, pacing on evidence and ECN; the network-change events and the mesh's routes), the machine's key file (its own key and the pair keys it shares with each peer), the handling of inner packets too big for their path, and, behind the development-only `dev-static-peers` feature, peers from a static file. See `FIRST-LIGHT.md` for the host tests.

## crates.io

Not planned for crates.io: it is part of the k5net daemon and stays `publish = false`.

## MSRV

Rust 1.99.

## Licence

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option (SPDX: `MIT OR Apache-2.0`).

## Issues

[Open an issue](https://github.com/AlakazamLabs/k5net/issues/new/choose).

## Security

Please report vulnerabilities privately; see [SECURITY.md](https://github.com/AlakazamLabs/k5net/blob/main/SECURITY.md). Never open a public issue for one.
