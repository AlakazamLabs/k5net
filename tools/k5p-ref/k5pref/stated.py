"""A vector's inputs are stated, values too (K5net, on the N93 replay): every value of 8 bytes or more that a record
makes by hand (wire.rep) appears in that record, as hex, under a name a replay can load, unless a spec fixes it.

wire.rep reports each value it makes to the innermost capture() open. handgiven.checked() refuses a record that made a
value its record does not hold; handgiven.guard() refuses any value made outside a checked record, so a value made at
import or by a record that is not checked is refused too. Values the specs fix are the sites in SPEC_FIXED, each with
the spec line that fixes it; fixtures.py is K5P §10's list itself. A value built some other way than rep (a hash, a
literal) is outside this check; the record's own check states those."""

import contextlib
import os

MIN_LEN = 8
KEY = "input: values made by hand"      # a record's field: {name a replay loads it by: hex}

# (file under k5pref, function or "<module>") -> what fixes the values made there
SPEC_FIXED = {
    ("fixtures.py", "*"): "K5P §10's fixed inputs (the fixture set)",
    ("scenarios.py", "hs_inputs"): "K5P §10: handshake k, for k >= 3: e_i (0x50 + k)..., ML-KEM seed (0x70 + k)..., "
                                   "e_r (0x60 + k)..., encapsulation randomness (0x80 + k)...",
    ("scenarios.py", "ex_inputs"): "K5P §10: pair-key exchange k, for k >= 2: xid (0xB0 + k)..., R's (0xC0 + k)..., O's (0xD0 + k)...",
    ("relay76.py", "_bare"): "relay §9: a hub fed fixed randomness draws 42..., 43..., 45..., 46..., 47..., 48..., then 60..., 61... and upward",
    ("relay77.py", "__init__"): "relay §9: the hub's ids, 60... and upward after 48...",
    ("relayclock.py", "world"): "relay §9: the hub's ids, 60... and upward after 48...",
    ("relayneg.py", "world"): "relay §9: the hub's ids, 60... and upward after 48...",
    ("relayvec.py", "_world"): "relay §9: the hub's ids 47... and 48... (after 42..., 43..., 45..., 46...)",
    ("relayclock.py", "en13"): "relay §9: C's keys in EN13 (static 3C..., ML-KEM seed 3D..., Ed25519 3F..., ML-DSA 3E...), its "
                               "INITs' e_i (C0... with the counter in bytes 4 to 7), and its lanes' ids 70... to 73...",
    ("relayclock.py", "en22"): "relay §9: C's ids toward B for its 4 lanes in EN22, 70... to 73...",
    ("relayneg.py", "en7"): "relay §9: the set A held before a refusal (EN7): set_no 40..., ids 3E... and 3F...",
    ("relayneg.py", "en12"): "relay §9: C's set at B (EN12): set_no 4A..., send_id 4B..., recv_id 4E...",
    ("relaystep4.py", "<module>"): "relay §9: C's set at B: set_no 4A..., send_id 4B..., recv_id 4E...",
    ("relayvec.py", "<module>"): "relay §9: EV4's other peer, peer_id 4D...",
    ("relayneg.py", "<module>"): "relay §9: the third member C, peer_id 4C...",
    ("pathsvec.py", "<module>"): "paths §11: tokens 31...",
    ("policy/maytalk.py", "<genexpr>"): "policy §8: each peer_id is one byte sixteen times, A1 for A, B2, C3, D4, E5, and 48 for H",
    ("cplane/tier2.py", "<lambda>"): "cases/control/README L150: the members w01 to w70, each seed the two bytes (K, i) "
                                     "repeated (K = 0xD1, 0xD2, 0xD3; i from 1 to 70)",
    ("relayvec.py", "ev4"): "relay §9: EV4's other peer's path, the id 47...",
    # the control case files' README (tools/k5p-ref/cases/control/README.md), the line of its table that fixes them
    ("cplane/logcase.py", "__init__"): "cases/control/README L418, L419, L149: the log cases' new members (device seed "
                                       "0x70 + n), the key names kd, kx, ky, kw (X25519 secrets 0x91 to 0x94, ML-KEM seeds "
                                       "0xA1 to 0xA4), and the rekeys' device seeds (2F for bravo2, 30 for alpha2)",
    ("cplane/logcase.py", "build"): "cases/control/README L374: the other signer key of a DEF entry's oldgen, seed 5E...",
    ("cplane/tier2.py", "__init__"): "cases/control/README L149, L152: the rekeys' device seeds (2F, 30) and the member "
                                     "spare (device seed 7A..., ML-KEM seed AA..., X25519 secret 9A...)",
    ("cplane/rerootcase.py", "__init__"): "cases/control/README L485, L486, L488: tokens t5 to t9 (0x15 to 0x19) and tx "
                                          "(0x3F), rk (0x3A), signer keys s3, s5, s6, n1, n2 (0x43, 0x45, 0x44, 0x4A, 0x4B)",
    ("cplane/rerootcase.py", "objection"): "cases/control/README L461: BADOBJ's signer key, seed 0x4F...",
    ("cplane/signer.py", "__init__"): "cases/control/README L345: the signer cases' world (members m01 to m08: device seed "
                                      "0xA0 + i, X25519 0xB0 + i, ML-KEM 0xC0 + i; hubs: device seeds 0xD2..., static "
                                      "secrets 0xE2..., ML-KEM seeds 0xF2...)",
    ("cplane/signer.py", "run_case"): "cases/control/README L308, L345: a bindhub line's keys (0x60 + k, 0x70 + k) and a "
                                      "member's device seed (0xA0 + i)",
    ("cplane/join.py", "__init__"): "cases/control/README L575, L578: n_J (2A...) and n_A (2B...), and the joiner's keys "
                                    "(device seed 71..., X25519 secret 91..., ML-KEM seed A1...)",
    ("cplane/negbytes.py", "neg_cn110"): "cases/control/README L588: NEG-CN110's bindings h1 and h2 (X25519 secret and "
                                         "ML-KEM seed of the byte D1, then D2)",
    ("cplane/cn179.py", "__init__"): "cases/control/README L345: hb is the signer cases' second hub (device seed 0xD2..., "
                                     "static secret 0xE2..., ML-KEM seed 0xF2...)",
    ("cplane/timecase.py", "<module>"): "cases/control/README L283: a heartbeat's head when off, 32 bytes of EE",
    ("cplane/timecase.py", "definitions"): "cases/control/README L286: a re-root RR's new standby, seed 2A...",
}


def made(value):
    """value, made by hand some other way than wire.rep (a pattern rep cannot make), noted as rep notes its own."""
    import sys
    note(bytes(value), sys._getframe(1))
    return value


def given(*pairs):
    """The field KEY's value: (name, bytes) pairs, each as hex, in order."""
    from collections import OrderedDict
    return OrderedDict((n, bytes(v).hex()) for n, v in pairs)


_stack = []          # the captures open, innermost last: each a list of (value, site)


def site_of(frame):
    path = frame.f_code.co_filename
    rel = path.rsplit("k5pref" + os.sep, 1)[-1]
    return rel, frame.f_code.co_name, frame.f_lineno


def spec_fixed(site):
    f, fn, _ln = site
    return (f, "*") in SPEC_FIXED or (f, fn) in SPEC_FIXED


def note(value, frame):
    """Called by wire.rep for every value it makes."""
    if len(value) < MIN_LEN or not _stack:
        return
    site = site_of(frame)
    site = (site[0], "<module>" if site[1] == "<module>" else site[1], site[2])
    if not spec_fixed(site):
        _stack[-1].append((value, site))


class Capture(list):
    """The values made by hand while it is open (value, site), and those named by state()."""

    def __init__(self):
        super().__init__()
        from collections import OrderedDict
        self.named = OrderedDict()


def state(name, value):
    """value, marked as stated under name: handgiven.checked() writes it in the record's KEY. For a value whose record
    holds it nowhere else; name says what a replay loads it as."""
    if _stack:
        named = _stack[-1].named
        n, k = name, 2
        while n in named and named[n] != bytes(value):
            n, k = "%s (%d)" % (name, k), k + 1
        named[n] = bytes(value)
    return value


def write_named(record, named):
    """record with the values state() named added to its KEY (after its input or what), as hex."""
    from collections import OrderedDict
    if not named or not isinstance(record, dict):
        return record
    if KEY in record:
        merged = OrderedDict(record[KEY])
        merged.update((n, v.hex()) for n, v in named.items() if n not in merged)
        record[KEY] = merged
        return record
    items = list(record.items())
    at = next((i + 1 for i, (k, _v) in enumerate(items) if k in ("input", "what")),
              next((i + 1 for i, (k, _v) in enumerate(items) if k in ("id", "record")), 0))
    out = OrderedDict(items[:at] + [(KEY, OrderedDict((n, v.hex()) for n, v in named.items()))] + items[at:])
    if type(record) is dict:
        out = dict(out)
    return out


def _drop(got):
    """got taken off the stack: by identity, as a capture is a list and two equal lists are not the same capture."""
    for i in range(len(_stack) - 1, -1, -1):
        if _stack[i] is got:
            del _stack[i]
            return
    raise AssertionError("a capture closed that is not open")


@contextlib.contextmanager
def capture():
    got = Capture()
    _stack.append(got)
    try:
        yield got
    finally:
        _drop(got)


@contextlib.contextmanager
def part():
    """A capture for one part of a file a generator writes itself: the values state() names while it is open are in
    its named, for the part's record (write_named). Nothing is checked here: the values made go on to the capture
    around it, and the file's check (handgiven.checked_call) asks for them in the file."""
    with capture() as got:
        yield got
    if _stack:
        _stack[-1].extend(got)


@contextlib.contextmanager
def built_again(where):
    """A world whose own generator states its values (where: its files), built again by another generator: the values
    made while it is open are where's inputs, which a replay loads from there, and are not asked for again. Only for a
    world whose own run is checked (tier 1's Gen: run.py control, by handgiven.checked_call)."""
    got = Capture()
    _stack.append(got)
    try:
        yield got
    finally:
        _drop(got)


def row(fn):
    """fn's record (one row of a file a generator writes itself) with the values state() named while it ran written in
    its KEY (part)."""
    with part() as got:
        rec = fn()
    return write_named(rec, got.named)


def unstated(record_text, made):
    """The values made that the record's text (its JSON, lower case) does not hold, one entry per value, its sites."""
    out = {}
    for v, site in made:
        if v.hex() not in record_text:
            out.setdefault(v, set()).add("%s:%d (%s)" % (site[0], site[2], site[1]))
    return out


def show(v, sites):
    return "%s (%d bytes, %s) made at %s" % (v.hex()[:16] + ("..." if len(v) > 8 else ""), len(v),
                                             "the byte 0x%02x" % v[0] if v == v[:1] * len(v) else "mixed",
                                             ", ".join(sorted(sites)))


def _plain(x):
    if isinstance(x, (bytes, bytearray)):
        return bytes(x).hex()
    if isinstance(x, dict):
        return {str(k): _plain(v) for k, v in x.items()}
    if isinstance(x, (list, tuple, set)):
        return [_plain(v) for v in x]
    return x


def text(record):
    """The record as its JSON will read, lower case: bytes as hex, as vectors.hx writes them."""
    import json
    return json.dumps(_plain(record), default=str).lower()


STARTING_PAIR_KEY = "the pair key the two machines hold at the start: current and Idle, made at 0 s (32 bytes)"
IMPOSTOR_SEED = ("an impostor's ML-KEM seed (64 bytes): it holds a victim's static X25519 key and device keys, and its own "
                 "ML-KEM key from this seed")

_PARTS = {"s": "static X25519 secret", "kem_seed": "static ML-KEM seed", "ed_pub": "Ed25519 device key",
          "mldsa_pub": "ML-DSA device key", "e_i": "ephemeral X25519 secret", "sender_index": "sender_index"}


def keys(who, **parts):
    """An Identity's (or an initiator's) parts made by hand, each stated as "<who>'s <part> (<n> bytes)"."""
    for k, v in parts.items():
        state("%s's %s (%d bytes)" % (who, _PARTS.get(k, k), len(v)), v)
    return parts
