# Changelog

Changes to `k5-p`, newest first. Breaking changes are listed first in each version.

## 0.0.1

The first release. Experimental: K5P has not had an outside security review.

- K5P (`spec/k5p-v1.md`) as a state machine with no I/O, clock or random source of its
  own: the wire formats, the handshake's symmetric state and key derivations, the
  initiator, the responder with its fragment tables, duplicate filter, budgets and load
  rule, cookies, the join key, lanes with their replay window and key update, sessions,
  control frames, and the pair key and its exchange.
- `Endpoint`: one machine's whole K5P state, driven by datagrams, the time and an
  `Entropy` the caller supplies.
- Lane handles and counter blocks (`handle`), to seal and open a lane's packets on its
  own thread and on helper cores.
- The `test-hooks` feature, for tests only: it builds messages no correct implementation
  sends, and a release build refuses it.
