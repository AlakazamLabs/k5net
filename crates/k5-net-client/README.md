> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5-net-client

This crate will hold the library an application links to talk to the k5net daemon on the same machine: connecting to a peer by name and sending streams and messages. Its API is non-blocking so that synchronous hosts can use it.

**Status:** scaffolding only; no functionality yet.

## crates.io

Not published: the crate is an empty placeholder (`publish = false`).

## MSRV

Rust 1.99.

## Licence

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option (SPDX: `MIT OR Apache-2.0`).

## Issues

[Open an issue](https://github.com/AlakazamLabs/k5net/issues/new/choose).

## Security

Please report vulnerabilities privately; see [SECURITY.md](https://github.com/AlakazamLabs/k5net/blob/main/SECURITY.md). Never open a public issue for one.
