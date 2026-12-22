# Spike: quinn-proto with keys from outside

**Question.** Can k5net carry application streams by driving `quinn-proto` as a library inside a K5P session: no sockets, no TLS, keys from K5P?

**Answer.** Yes, with no fork. The recommendation for §9.4 is at the end. In short: run quinn-proto with a null packet-protection provider inside K5P class-1 ("stream") transport packets. K5P's seal is then the only one, and a K5P re-handshake never reaches QUIC at all. The other design, with QUIC sealing under keys exported from K5P and re-keyed by QUIC key updates, also works. It is the fallback if per-packet bytes ever matter more than one packet format.

Everything below was measured from code that runs. Nothing is taken from documentation.

## What was built

- **`src/provider.rs`.** A crypto provider for `quinn-proto = "=0.11.19"` with `default-features = false`: no rustls, and neither of quinn's own ring or aws-lc-rs providers. It implements:
  - `crypto::Session`, `ClientConfig` and `ServerConfig`;
  - `PacketKey`, `HeaderKey`, `HmacKey` (the stateless-reset key), `HandshakeTokenKey` and `AeadKey`.

  There are two protections:
  - **`Aead`:** ChaCha20-Poly1305 packet keys and ChaCha20 header protection, all derived from secrets the harness installs.
  - **`Null`:** no tag and no header protection.

  The primitives come from `ring` 0.17.14, already approved for the cipher bench.
- **`src/main.rs`.** Two quinn-proto `Endpoint`s exchange datagrams in memory on a virtual clock: a 5 ms one-way delay, with optional loss and reordering.
  - The client opens one bidirectional stream and sends 1 MiB at 4 KiB per 10 ms, so the transfer lasts about 2.6 s of virtual time. The server echoes every byte back.
  - Both directions are compared byte for byte.
  - A "K5P re-handshake" runs every 200 ms of virtual time. That stands in for K5P's 120 s `REKEY_AFTER`, scaled down to the transfer.
  - The run asserts at least 8 completed re-handshakes. Design A must also show the new generations in the keys both sides actually sealed and opened with; design B must show packets opened under at least 9 K5P sessions. Any failed check exits non-zero.
- **`run.sh`.** Runs the unit tests and then the four scenarios, in a **debug** build so that quinn-proto's `debug_assert`s on packet-space order and key state stay on. It also runs the rustls and licence checks.

| Scenario | Protection | Conn. ID | Re-handshake reaches QUIC as | Link |
|---|---|---|---|---|
| A1 | Aead (QUIC seals with outside keys) | 8 B | a QUIC key update with new keys from outside | clean |
| A2 | Aead | 8 B | the same; the peer gets each key **after** the initiator has flipped (2 × one-way delay later) | 2% loss, 2% reordering |
| B1 | Null, inside a K5P-like transport packet (spec §6 layout, zero padding to 16) | 0 B | nothing: only the outer K5P key changes | clean |
| B2 | Null, inside K5P | 0 B | nothing | 2% loss, 2% reordering |

**Result:** `ALL 4 SCENARIOS PASS`. This was a locked build of an earlier commit on a Linux compute node. An earlier run of the same code on another commit printed identical scenario output. Raw output: `results/run.txt`.

| | A1 | A2 | B1 | B2 |
|---|---|---|---|---|
| 1 MiB each way, byte-exact | yes | yes | yes | yes |
| Re-handshakes completed | 12 | 12 | 12 | 12 |
| New QUIC generations supplied from outside mid-transfer | 11 (the 12th used the pre-supplied generation 1, see Q2) | 11 | 0 (QUIC keys never change) | 0 |
| Highest generation sealed / opened, client and server | 12 / 12, 12 / 12 | 12 / 12, 12 / 12 | 1 / 1 (quinn's own early update, see Q2) | 1 / 1 |
| Packets that arrived under a key not yet supplied (dropped, then recovered by retransmission) | 0 | 21 at the client, 17 at the server | 0 | 0 |
| Authentication failures | 0 | 0 | 0 | 0 |
| Datagrams before `Connected` (client, server) | 1, 1 | 1, 1 | 1, 1 | 1, 1 |

## Q1. External keys with no TLS: **yes**

quinn-proto's crypto traits accept a provider that has no TLS in it. The provider runs a three-message exchange in CRYPTO frames:

```
Initial    C→S  HELLO   client transport parameters
Initial    S→C  PARAMS  server transport parameters
Handshake  S→C  FIN_S   HMAC(psk, HELLO‖PARAMS)
Handshake  C→S  FIN_C   HMAC(psk, HELLO‖PARAMS)
```

All keys come from outside: a pre-shared secret for the Initial and Handshake spaces, and one secret per 1-RTT generation.

Every place where the trait design imposes a handshake shape, and what the spike did about it (code locations are in `quinn-proto-0.11.19/src`):

| Imposed by quinn-proto | Where | What the spike did |
|---|---|---|
| **Three packet spaces, in order.** The connection only moves Initial → Handshake → Data, one step each time `write_handshake` returns keys. Getting keys while already in Data is `unreachable!`. Its own first-flight 1-RTT data has to wait for the client's Handshake-space message. | `connection/mod.rs:2146-2170` (`write_crypto`), `:2094-2120` (`read_crypto` expected space), `:2552-2618` (`Connected` only after a Handshake packet) | **Satisfied.** The provider hands out Handshake keys (derived from the pre-shared secret) and sends a 35-byte Finished in that space. This costs one round trip when a QUIC connection is set up, not on a re-handshake. It can't be avoided without a fork. |
| **Initial keys** come from both `Session::initial_keys` and `ServerConfig::initial_keys`, keyed by the client's destination connection ID. | `crypto.rs:30, 126`; `endpoint.rs:467` | **Satisfied** by HKDF from the pre-shared secret and the connection ID, not from RFC 9001's public salt. In Null mode they are null keys. |
| **The client's first datagram is padded to 1200 bytes.** | `connection/mod.rs:865, 1063` (`MIN_INITIAL_SIZE`, `lib.rs:330`) | **Fixed.** It costs one 1200-byte datagram per QUIC connection and fits inside K5P's 1400 bytes. |
| **Transport parameters must come from the crypto layer.** The server reads them after the client's first Initial, the client after the server's Handshake flight. Both check `original_dst_cid` and `initial_src_cid` inside them. | `connection/mod.rs:2573-2581` (client), `:2643-2655` (server) | **Satisfied.** They are carried as bytes in HELLO and PARAMS through the public `TransportParameters::write` / `read` (`transport_parameters.rs:309, 407`). Hard-coding them on both ends isn't possible, because they carry per-connection IDs. |
| **Handshake data** (`handshake_data`, `peer_identity`, the `HandshakeDataReady` event) | `crypto.rs:35-38`; `connection/mod.rs:2139` | **Bypassed.** `handshake_data` returns a unit marker once the peer's parameters arrive. `peer_identity` is `None`: identity is K5P's job. |
| **Retry.** `ServerConfig::retry_tag` and `Session::is_valid_retry` are required. | `crypto.rs:80, 135` | **Satisfied but never used.** An HMAC-SHA256 tag under the pre-shared secret. The harness never calls `Endpoint::retry`; inside K5P the address is already proven. |
| **Stateless reset.** `EndpointConfig::new` needs an `HmacKey`. Without quinn's ring feature there is no default. Tokens travel in the server's transport parameters. | `config/mod.rs:55`; `endpoint.rs:324, 634` | **Satisfied** with ring HMAC-SHA256. Unchanged otherwise. |
| **Address-validation tokens.** `ServerConfig::new` needs a `HandshakeTokenKey`. | `config/mod.rs:233` | **Satisfied** with HKDF to a per-token ChaCha20-Poly1305 key. Without the `bloom` feature quinn sends no NEW_TOKEN (`sent = 0`, `config/mod.rs:525-535`), so it is never used. |
| **Version.** Both configs see the QUIC version. | `crypto.rs:115, 126` | Only QUIC v1 is accepted; any other version is refused. |
| **0-RTT** (`early_crypto`, `early_data_accepted`) | `crypto.rs:47-50`; `connection/mod.rs:2059` | **Bypassed** (`None`). See "Not tested". |
| **Addresses, path validation, migration** | `endpoint.rs:148` takes a `SocketAddr` | Fixed placeholder addresses, one per peer; nothing is bound. Migration is off (`ServerConfig::migration(false)`). K5P owns paths. |
| **MTU discovery** | `config/transport.rs:190-221` | Off. The MTU is fixed at 1360: the largest QUIC datagram that fits a 1400-byte K5P path with no padding (16-byte header + 16-byte tag). |
| **Connection IDs** | `EndpointConfig::cid_generator` | Zero-length IDs work (B1, B2): routing is by the placeholder address. The header shrinks by 8 bytes. |

Measured: one datagram each way before both ends are `Connected`. The client's Handshake Finished follows with its first 1-RTT data.

## Q2. A K5P re-handshake as a QUIC key update: **yes** (A1, A2), and in the recommended design it isn't needed (B1, B2)

**quinn-proto never derives the next keys itself.** It calls `Session::next_1rtt_keys()` (`crypto.rs:77`) in two places:
- once when the Data space opens, to precompute the next generation (`connection/mod.rs:2193-2197`);
- once in every key update, to precompute the one after (`update_keys`, `connection/mod.rs:3571-3598`).

The derivation is entirely the provider's. In A1 and A2, generations 2 to 12 came from secrets the harness installed at each re-handshake. A1 and A2 completed 12 re-handshakes mid-transfer, alternating which side initiated, and both streams arrived byte for byte.

Four constraints of the design, and how the spike met each one without a fork:

1. **quinn-proto asks one generation ahead.** It wants generation `g + 1` the moment `g` becomes current, long before K5P's next re-handshake has made it.
   - The provider returns a **lazy key**: a handle that looks its generation up in the `KeySource` the first time it seals or opens (`OneRttKey`).
   - Sealing with a generation that hasn't been supplied panics; it can't happen while the limits below hold.
   - Opening with one fails like a forged packet: the packet is dropped and later retransmitted. A2 does this on purpose, 38 times in all.
2. **quinn-proto starts updates on its own.**
   - **An early update.** Each side updates after a random 10 to 1000 packets, so that peers which mishandle updates fail early (`connection/mod.rs:302-308`, `packet_builder.rs:47-52`). This can't be turned off without a fork. The provider therefore has generation 1 at handshake time: K5P would export two secrets, not one. B1 and B2 show this update happening (generations 0 and then 1).
   - **A limit update.** After that, the next automatic update comes at `confidentiality_limit − 10 000` packets (`connection/mod.rs:3580`). The provider reports 2^62, so it never fires: K5P's 120 s re-handshake always comes first.
3. **`force_key_update()` returns nothing, and silently ignores the call** while the previous update's old keys are still held: until about 3 × PTO after the peer acknowledged the new phase (`connection/mod.rs:1309-1321`, `:1639`, `:1219`). It also ignores it before the connection is established.
   - The wrapper can only tell whether an update took by counting `next_1rtt_keys` calls. It must retry until it does.
   - At 120 s per re-handshake this never matters in practice.
   - It is the one API wart a small upstream patch would fix: a `bool` return.
4. **Header-protection keys never change.** A QUIC key update replaces only the packet keys (`connection/mod.rs:3584-3591`; RFC 9001 §6). In design A the header-protection key is derived once, from generation 0, and lives as long as the connection. It hides packet numbers, not data, but it is a key that K5P's re-handshake does not refresh.

**Ordering rule for design A.** The QUIC key phase may flip only after both ends hold the new secret: in K5P, after the initiator has had an authenticated packet on the new session (the responder only gets keys at CONF). Flipping early is safe but costs retransmissions (A2).

**In design B, QUIC keys never change.** QUIC packets carry no AEAD of their own; K5P's transport packet seals them. A K5P re-handshake swaps only the outer key: 12 times in B1 and B2, with packets opened under 13 K5P sessions. quinn-proto is never told, and the stream survives byte for byte. There is nothing to map, no lazy keys, and no `force_key_update`.

**What this means for §9.6 (`Resumed`).**
- Stream state survives a re-handshake in both designs.
- It survives a long sleep only if quinn's idle timeout is longer than the sleep. That is `TransportConfig::max_idle_timeout`, 30 s by default; set it to `None` or above K5P's limits.
- It also needs quinn's clock to keep counting through sleep. quinn-proto takes `now` from its caller (this spike ran on a virtual clock), so the wrapper can feed it from `CLOCK_BOOTTIME` / `mach_continuous_time`, as K5P's timers already are.

## Q3. How much of QUIC's packet format we keep

After the handshake every packet is a short-header packet. The long headers and the Initial and Handshake spaces appear only in the first three datagrams of a QUIC connection, which happens once per peer pair per process lifetime.

**Per 1-RTT packet, steady state**

| Field | A: QUIC seals with K5P-exported keys | B: null QUIC inside K5P class 1 (recommended) | Avoidable? |
|---|---|---|---|
| QUIC first byte (header form, fixed bit, spin, key phase, PN length) | 1 | 1 | fixed |
| Destination connection ID | 0 to 20 (8 measured in A, quinn's default) | 0 (measured) | yes, by configuration: zero-length IDs work |
| Packet number | 1 to 4 (1 in every packet measured) | 1 to 4 (1 measured) | fixed. Its length follows the distance to the largest acknowledged packet, so a large window gives 2 |
| Header protection | 0 bytes; one ChaCha20 block per packet; packets padded so that 4 + 16 bytes follow the packet number | none | **yes**: `HeaderKey` is a trait, and a no-op with `sample_size() = 0` works (B) |
| QUIC AEAD tag | 16 | 0 | yes in B (`tag_len() = 0`) |
| **QUIC fixed header, measured** | **26 B** (10 header + 16 tag) | **2 B** | |
| STREAM frame header (type, stream ID, offset varint, length) | about 4 to 8 | about 4 to 8 | fixed |
| ACK frames | about 5 to 10 B, about one per 4 packets here | the same | fixed |
| K5P transport packet (spec §6) | none: A's packets would be separate UDP packets beside K5P's | 16 header + 16 tag + 0 to 15 zero padding (mean 2.2 B measured; 0 for a full 1360-B datagram) | fixed by K5P |
| **Fixed bytes per packet** | **18** with zero-length IDs (26 as measured) | **34** + padding | |

**Measured efficiency, client to server, 1 MiB.** The packets average about 1030 B because the paced writer leaves many of them short.
- A1: 1.0334 QUIC bytes per application byte, or 34.1 B of QUIC overhead per packet including frames.
- B1: 1.0095 QUIC bytes per application byte (9.7 B per packet), plus 34.2 B of K5P per packet.

For full packets in a 1400-byte K5P path:
- B carries about 1352 application bytes per 1400: 96.6%.
- A could carry about 1376 (98.3%) if its packets went beside K5P's with zero-length connection IDs.

Design A saves 16 bytes a packet, about 1.7 points of goodput, because the data is sealed once by QUIC rather than once by K5P with 2 bytes of QUIC header inside.

**Zero padding.** K5P's zero padding (spec §6: "the inner IP header gives the true length") is harmless to QUIC:
- after a short-header packet the zeros parse as PADDING frames;
- after coalesced long-header handshake packets the remainder is discarded.

B1 and B2 completed their handshakes and transfers with every datagram padded this way. No length field is needed for class 1.

## Recommendation for 

**Use quinn-proto with an external-key provider. No fork.** Specifically design B:

- QUIC packets travel as K5P class-1 transport packets.
- quinn-proto runs with a **null** packet-protection provider: no tag, no header protection, zero-length connection IDs, MTU 1360, no MTU discovery, and no migration.
- K5P's seal is the only one ("sealed once" holds literally).
- K5P re-handshakes, lanes, the replay window, paths and relaying through the hub all apply to stream packets unchanged, because they *are* K5P packets.
- QUIC keys never change, so the 120 s re-handshake can't disturb a stream, and `Resumed` across a re-handshake comes for free.
- The provider shrinks to null keys plus the transport-parameter exchange (Q1's table).

Why not design A as the default. A works and was proven with 12 externally keyed updates under loss. But it:
- needs a second packet format on K5P's UDP flow, which the hub would have to relay and the path rules would have to cover;
- needs a lock-step re-key protocol between K5P and QUIC (lazy keys, retrying `force_key_update`, flip after the K5P ACK);
- leaves a header-protection key that never rotates.

All that to save about 1.7% on full packets. Keep A documented as the option if stream goodput ever outweighs that.

**F1 therefore keeps its score of 5.** The §9.3 option-1 fallback ("the sync layer runs its own QUIC/TCP over k5net addresses") is not needed.

**Costs that stay with the choice** (cost them in phase 7):
- One extra round trip when a stream connection is first set up between two machines (Q1: the Initial and Handshake spaces can't be skipped). The client's Initial can be sent together with K5P's CONF.
- One 1200-byte padded Initial per connection.
- Thereafter quinn's normal ACK and STREAM framing: about 10 to 15 B a packet on top of K5P.

**Upstream patches that would help, none required:**
- `force_key_update() -> bool` (design A only);
- a switch for the early random key update;
- a way to start a connection directly in the Data space with agreed parameters, which would remove the setup round trip and the padded Initial.

## Not tested, and what the numbers don't show

- **0-RTT with external keys** (`Session::early_crypto` returning keys from K5P, with the server's transport parameters known in advance). It might remove the setup round trip without a fork. Untested.
- **No performance figures.** Everything ran in a debug build on a virtual clock. Throughput and CPU cost were not measured, and the byte counts above are the only numbers to take from this spike.
- **The re-handshake interval was scaled** from 120 s to 200 ms of virtual time to fit 12 re-handshakes into one transfer.
- **No K5P code.** The re-handshake is a stand-in: the harness installs fresh random secrets on both ends. B's outer seal uses spec §6's header layout and padding rule but none of K5P's state machine, lanes or replay window.
- **Loss and reordering were stopped during the QUIC handshake** so that the runs stay comparable. QUIC's own recovery handles handshake loss as it would on any link, but that wasn't exercised here.
- **`noq`** (n0's multipath fork) was not tried.

## Dependencies and licences

- **New direct dependencies of the spike crate:**
  - `quinn-proto =0.11.19` (default features off; no features added);
  - `ring =0.17.14` (already approved, the same version as the bench);
  - `bytes 1` (1.12.2; quinn-proto's public API takes `BytesMut`, and it is already in quinn-proto's own graph).
- **New crates in the normal graph on our targets, through quinn-proto:** `bytes`, `lru-slab`, `rand 0.10.4`, `rand_core 0.10.1`, `rand_pcg`, `rustc-hash`, `slab`, `thiserror`/`thiserror-impl`, `tinyvec`, `tracing`, `tracing-core`, `pin-project-lite`, `once_cell`. `rand 0.10` brings `chacha20 0.10.2` (RustCrypto) and `getrandom 0.4`. Full tree: `results/cargo-tree-spike.txt`.
- **`Cargo.lock` also gained wasm32-only entries** from quinn-proto's `cfg(wasm32-unknown-unknown)` dependencies, which are never built for our targets: `rustls-pki-types` (types only, not rustls), `web-time`, `wasm-bindgen*`, `js-sys`, `futures-*`, `bumpalo`, `rustversion`.
- **rustls is absent:** `cargo tree -e normal -i rustls` reports `package ID specification 'rustls' did not match any packages` (`results/cargo-tree-rustls.txt`). `run.sh` also fails if `rustls`, `aws-lc-rs` or `aws-lc-sys` appears in the spike's own graph.
- **Licences:** `cargo deny --all-features check licenses` passes: `licenses ok`, exit 0 (`deny-licenses.txt`).

## Running it

```
<runner> run --os linux --sha <commit> --stall-timeout off --needs rust@1.99.1 \
  --artifact 'spikes/quinn-keys/results/*' --artifact spikes/quinn-keys/deny-licenses.txt \
  -- bash -c 'set -o pipefail; spikes/quinn-keys/run.sh 2>&1'
```

The scenarios are deterministic: seeded generators and a virtual clock. Two runs on different commits printed the same results.
