> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5-signer

The signer's decisions (`spec/k5p-control-v1.md` §5): what it co-signs and when. The
signer is a machine like any other (`k5-roster` keeps its log) that is also the log's
only writer; this crate is the rules of that. No I/O, no clock, and **no key in its
state**: each call that signs is handed the key and a source of fresh bytes.

**What is here:** a submission and its answer (§5.1, the `SUBMIT_RESULT` codes); the
record of signed positions, written before signing; a start with that record or without
it; the catch-up from the hubs after a start; held re-roots at the signer (§4.3); the
limit on one-token removals (three a key in 86,400 seconds of signer time); one binding
a machine in 3,600 seconds; signer time and the hubs' `TIME` reports (§5.2); heartbeats;
and co-signing an invite (§9.1).

## How it is tested, and what that shows

As `k5-roster` is: the twelve signer cases of `vectors/control/tier2/` (`t2-ks-*`), each
log equal to its case's trace line for line, and each passed by the model's monitor run
as an outside program (`scripts/check.sh`). The same caution holds: this code and that
monitor are by one author, and the independent leg is the reference implementation,
which passed the same cases.

Beside the cases: the reference's bytes and refusal codes for two of them, CV8's invite
co-signed to the reference's own 3,607 bytes, tests of what the cases do not reach, and
a fuzz target (`signer_submit`: never two bodies co-signed for one position).

The test harness signs with fixed TEST keys and a fixed ML-DSA `rnd`. A real signer's
fresh bytes come from the operating system.

## crates.io

Not planned for crates.io: it is part of the k5net daemon and stays `publish = false`.
