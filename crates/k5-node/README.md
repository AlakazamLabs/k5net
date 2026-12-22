> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5-node

One k5net machine's control plane as a pure function: `Node::handle` is given what
happened and answers with what to do. It has no socket, no clock, no disk, no thread, no
key and no randomness; the daemon has those and carries the effects out.

Every decision is one that `k5-roster` (and, for the signer, `k5-signer`) makes. This
crate carries frames to them, turns what they did into effects, and orders those effects
against the disk: nothing is acted on or passed on before it is saved.

## crates.io

Not planned for crates.io: it is part of the k5net daemon and stays `publish = false`.
