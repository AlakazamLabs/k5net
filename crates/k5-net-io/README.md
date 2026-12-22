> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5-net-io

Batched packet I/O for k5net: it moves bytes between a TUN device and UDP sockets, fast, and knows nothing of K5P's cryptography. Its API takes and gives byte buffers, with room before and after each packet for a caller's header and tag.

- **Linux TUN** with `IFF_VNET_HDR`, one queue per lane (`IFF_MULTI_QUEUE`), and the offloads negotiated once: CSUM, TSO4, TSO6, USO4 and USO6, then less, down to none. The crate follows what was accepted.
- **Split and coalesce, hand-written:** TSO and USO super-packets from the TUN are cut into wire-size packets as the kernel's GSO does; received packets are coalesced back into super-packets by the kernel's GRO rules, made stricter where there was doubt.
- **UDP** with `UDP_SEGMENT` sends and `UDP_GRO` receives, or `sendmmsg`/`recvmmsg`, chosen once per socket; "don't fragment" per packet, as `spec/k5p-paths-v1.md` §8 says.
- **macOS utun** made through the kernel control, one packet per system call (utun has no offloads), behind the same batch API: a zero virtio header in front of every packet read, and nothing coalesced. Addresses, MTU and link state by ioctl.
- **macOS UDP** with the private `sendmsg_x`/`recvmsg_x`, probed once per socket on loopback, or plain `sendmsg`/`recvmsg`; "don't fragment" as on Linux.
- **Fixed buffers per lane:** nothing is allocated per packet (a test counts, on both).
- **Routes and events:** routes through the tunnel by rtnetlink (Linux) and a `PF_ROUTE` socket (macOS), never by shelling out; the routing table read without privilege, for the clash rule; an event socket for the data loop's poll(2) that yields one fixed set of changes (addresses, links, the default route) per wake-up, with nothing allocated per message.

This is the one k5net crate where `unsafe` code is allowed; every block is in `src/linux/sys.rs` or `src/macos/sys.rs`, carries a justification, and has a test (the inventory is in `src/lib.rs`).

`HOST-TESTS.md` and `HOST-TESTS-MACOS.md` say how the tests that need a real TUN or utun are run;

**Status:** Linux and macOS data-path I/O, routes and events built and tested; the tests that need a real TUN or utun (the macOS utun tests, and the route tests on both) wait for runs on lent machines.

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
