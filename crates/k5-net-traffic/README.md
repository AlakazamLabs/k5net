> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5-net-traffic

The send side's traffic logic for k5net, as plain code with no I/O: time goes in as a number, and decisions come out.

- **Flows:** each inner packet's flow (its 5-tuple, or its protocol and addresses), in a fixed-size table with a stated eviction rule, and the flow's class: latency or bulk.
- **Queues:** latency ahead of bulk, under a token bucket so it can't starve bulk; small bulk queues with drop-from-head for stale packets; nothing held for time alone.
- **Bursts:** at most 16 packets per send toward a relayed path.
- **Pacing on evidence only:** off by default; on while the far side's path reports show loss above 0.5% for a full second, at twice the delivery rate it measured.
- **ECN:** RFC 6040 normal-mode encapsulation and decapsulation over IP headers.

**Status:** built, tested on its own, and run by the data loop (`k5-net`): one sender per peer between the TUN read and the seal, fed by the path manager's reports.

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
