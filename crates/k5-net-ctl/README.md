> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5-net-ctl

This crate holds the k5net control plane. Today that is the **local** control: the protocol of the daemon's root-only Unix socket (`local`), the `k5net-ctl` command line that speaks it (`cli`; `k5net <command>` runs the same code), and the JSON writer behind `--json`. In phase 3 it gains the control plane proper: verifying the roster log, bindings, signatures, invites, and encoding and decoding control frames.

**Status:** the local control socket's protocol and command line (`up`, `down`, `restart`, `status`, `ping`, `doctor`, `trace`). The commands that need the control plane are refused with a message that says so.

## crates.io

Not in the first release: it depends on `k5-net-io`, which stays unpublished, for its hidden prompt and the process's user. Not published (`publish = false`).

## MSRV

Rust 1.99.

## Licence

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option (SPDX: `MIT OR Apache-2.0`).

## Issues

[Open an issue](https://github.com/AlakazamLabs/k5net/issues/new/choose).

## Security

Please report vulnerabilities privately; see [SECURITY.md](https://github.com/AlakazamLabs/k5net/blob/main/SECURITY.md). Never open a public issue for one.
