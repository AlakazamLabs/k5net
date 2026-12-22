"""K5P draft 101's row N100 (§2, §8.4, §9.1: a rotation and a contact that cross), on the clock (k5pref.clock), every
packet 1 ms on its way, with N98's machines and keys (n98.world): B's rotation is to V13's keys, its entry at epoch 8;
a machine that has applied the entry shows epoch 8 in its payloads, one that has not shows 7; B is R.

In every case but (f) and (g) A and B have never had a session and hold no pair key, and one of them has one IP packet
for the other at 1 s. (a) B applied its entry at 0 s; A has not (its record of B is the old one); A has the packet; A
applies the entry at 2 s. (b) As (a), but B has the packet. (c) B submitted its rotation at 0 s and has not applied it;
A applied the entry at 0 s; B has the packet; B applies its entry at 2 s. (d) As (c), but A has the packet. (e) As (d)
with the parts exchanged, so that the rotated machine is O: A submitted a rotation to N55's keys (39..., 3A...; its entry
at epoch 8) at 0 s and has not applied it; B applied that entry at 0 s and has the packet; A applies its entry at 2 s.
(f) A and B hold a pair key and a normal session, from a contact A began at 0 s (V1, V8, V2); at 0.5 s B submits its
rotation and A applies the entry; at 1 s A starts a handshake by hand; at 2 s B applies its entry. (g) As (f) to 0.5 s,
but B applies its entry at 0.5 s, as A does, and nothing is started by hand; A has one IP packet for B at 130 s. (h) As
(a), but A applies the entry at 1.001 s. (i) As (a), but A applies the entry at 1.003 s. (j) The submitted key's rule
alone (§8.4): as (d), but A, which holds B's new keys, shows epoch 7 in its payloads (a false epoch: a machine that has
applied the entry shows 8); and once more as (e) in the same way: B, which holds A's new keys, shows 7. (k) A submitted
key that is withdrawn, and the machine then level: as (e), with B showing 8, but A never applies its entry. Once, A
withdraws its rotation at 1.6 s, and at 3 s its roster reaches epoch 8 by an entry that is not its own; and once, A
withdraws at 1.002 s, between its RESP and the CONF, and its roster reaches epoch 8 at 2 s. (g) ends at 131 s, (k) at
30 s and at 20 s, the others at 5 s."""

from collections import OrderedDict

from . import clock as CK
from . import fixtures as F
from . import n98 as N98
from . import stated as ST
from .handshake import Identity
from .wire import T_INIT, T_RESP, rep
from .n103 import biscuit_flags

EPOCH = 8


def a_new_keys():
    return Identity(**ST.keys("An (the initiator's new keys, N55's: its device keys are the initiator fixture's)",
                              s=rep(0x39, 32), kem_seed=rep(0x3A, 64)), ed_pub=F.ed_pub_i, mldsa_pub=F.mldsa_pub_i)


def observe(sim, A, B):
    def sessions(m):
        return [[s.local_index.hex(), s.kind, getattr(s, "role", None), round(s.established_at, 3),
                 "made with a previous static key" if getattr(s, "old_key_until", None) is not None else
                 ("answered under a submitted key: " + s.submitted_key if getattr(s, "submitted_key", None) else None),
                 s.erased]
                for s in sorted(m.sessions.values(), key=lambda s: getattr(s, "est_order", 0))
                if getattr(s, "established_at", None) is not None]

    def normal_current(m):
        ts = [s.established_at for s in m.sessions.values() if getattr(s, "established_at", None) is not None
              and s.kind == "normal" and getattr(s, "old_key_until", None) is None and s.established_at >= 0.5]
        return round(min(ts), 3) if ts else None

    pk = [[round(e["t"], 3), e["from"], e["what"]] + (["dropped: " + e["dropped at the receiver"]]
                                                      if "dropped at the receiver" in e else [])
          for e in sim.trace if e["what"] in ("PK1", "PK2", "PK3", "PK_ACK", "PK_REQ")]
    hs = [[round(e["t"], 3), e["from"], e["what"].split(" (")[0]] + (["lost"] if e["lost"] else [])
          + (["dropped: " + e["dropped at the receiver"]] if "dropped at the receiver" in e else [])
          for e in sim.trace if e["packet"][0] in (T_INIT, T_RESP)]
    lines = lambda m: [x for x in m.events if "draft 101" in x or "draft 98" in x or "previous static key" in x
                       or "submitted" in x]
    return OrderedDict([
        ("INITs and RESPs (t, from, what)", hs),
        ("pair-key frames (t, from, what)", pk),
        ("the biscuit each CONF brings back (t, from, to, flags)", biscuit_flags(sim)),
        ("A's sessions (index, kind, role, Established at, previous key or submitted key, erased by the end)", sessions(A)),
        ("B's sessions (index, kind, role, Established at, previous key or submitted key, erased by the end)", sessions(B)),
        ("a normal session made with current keys from 0.5 s, Established at (A, B)", [normal_current(A), normal_current(B)]),
        ("pair-key frames dropped in such sessions (A, B)", [getattr(A, "old_key_pk_drops", 0), getattr(B, "old_key_pk_drops", 0)]),
        ("handshakes given up for a change of keys (A, B)", [getattr(A, "keys_gave_up", []), getattr(B, "keys_gave_up", [])]),
        ("alarms (A, B)", [[list(map(str, a)) for a in A.alarms], [list(map(str, a)) for a in B.alarms]]),
        ("A's lines", lines(A)), ("B's lines", lines(B)),
        ("timer firings, A (t, what)", [[round(t, 3), w] for t, w in A.fired]),
        ("timer firings, B (t, what)", [[round(t, 3), w] for t, w in B.fired]),
    ])


FALSE_EPOCH = 7         # (j): the epoch a machine that holds the new keys shows, as if it had not applied the entry


def run(case):
    sim, A, B, newR = N98.world()
    until = {"g": 131.0, "k1": 30.0, "k2": 20.0}.get(case, 5.0)
    if case in ("a", "b", "h", "i"):
        sim.at(0.0, "B", lambda t: B.apply_own_rotation(newR, EPOCH, t))
        who = B if case == "b" else A
        sim.at(1.0, who.name, lambda t: who.send_ip(t))
        at = {"a": 2.0, "b": 2.0, "h": 1.001, "i": 1.003}[case]
        sim.at(at, "A", lambda t: A.apply_peer_rotation(newR, EPOCH, t))
    elif case in ("c", "d"):
        sim.at(0.0, "A", lambda t: A.apply_peer_rotation(newR, EPOCH, t))
        sim.at(0.0, "B", lambda t: B.submit_own_rotation(newR, EPOCH, t))
        who = B if case == "c" else A
        sim.at(1.0, who.name, lambda t: who.send_ip(t))
        sim.at(2.0, "B", lambda t: B.apply_own_rotation(newR, EPOCH, t))
    elif case == "e":
        An = a_new_keys()
        sim.at(0.0, "A", lambda t: A.submit_own_rotation(An, EPOCH, t))
        sim.at(0.0, "B", lambda t: B.apply_peer_rotation(An, EPOCH, t))
        sim.at(1.0, "B", lambda t: B.send_ip(t))
        sim.at(2.0, "A", lambda t: A.apply_own_rotation(An, EPOCH, t))
    elif case == "f":
        CK.start_v1(sim)
        sim.at(0.5, "A", lambda t: A.apply_peer_rotation(newR, EPOCH, t))
        sim.at(0.5, "B", lambda t: B.submit_own_rotation(newR, EPOCH, t))
        sim.at(1.0, "A", lambda t: A.start_hs(t, "by hand (N100 (f))"))
        sim.at(2.0, "B", lambda t: B.apply_own_rotation(newR, EPOCH, t))
    elif case == "j1":
        # as (d), but A shows epoch 7 though it holds B's new keys
        def a_applies(t):
            out = A.apply_peer_rotation(newR, EPOCH, t)
            A.resp.roster_epoch = FALSE_EPOCH
            return out
        sim.at(0.0, "A", a_applies)
        sim.at(0.0, "B", lambda t: B.submit_own_rotation(newR, EPOCH, t))
        sim.at(1.0, "A", lambda t: A.send_ip(t))
        sim.at(2.0, "B", lambda t: B.apply_own_rotation(newR, EPOCH, t))
    elif case in ("j2", "k1", "k2"):
        # as (e); in (j) B shows epoch 7 though it holds A's new keys; in (k) A withdraws and never applies its entry
        An = a_new_keys()
        sim.at(0.0, "A", lambda t: A.submit_own_rotation(An, EPOCH, t))

        def b_applies(t):
            out = B.apply_peer_rotation(An, EPOCH, t)
            if case == "j2":
                B.resp.roster_epoch = FALSE_EPOCH
            return out
        sim.at(0.0, "B", b_applies)
        sim.at(1.0, "B", lambda t: B.send_ip(t))
        if case == "j2":
            sim.at(2.0, "A", lambda t: A.apply_own_rotation(An, EPOCH, t))
        else:
            withdraw, level = (1.6, 3.0) if case == "k1" else (1.002, 2.0)
            sim.at(withdraw, "A", lambda t: A.withdraw_own_rotation(t))
            sim.at(level, "A", lambda t: A.apply_entry(EPOCH, t))
    elif case == "g":
        CK.start_v1(sim)
        sim.at(0.5, "A", lambda t: A.apply_peer_rotation(newR, EPOCH, t))
        sim.at(0.5, "B", lambda t: B.apply_own_rotation(newR, EPOCH, t))
        sim.at(130.0, "A", lambda t: A.send_ip(t))
    sim.run(until)
    return observe(sim, A, B)


def no_alarm(x):
    return x["alarms (A, B)"] == [[], []]


def inits(x, frm=None, after=0.0):
    return [h for h in x["INITs and RESPs (t, from, what)"] if h[2] == "INIT" and h[0] >= after and (frm is None or h[1] == frm)]


def check(x, case):
    """The row's claims that do not rest on its derived instants; the instants are recorded and compared apart."""
    assert no_alarm(x), x["alarms (A, B)"]
    a, b = x["a normal session made with current keys from 0.5 s, Established at (A, B)"]
    pk = x["pair-key frames (t, from, what)"]
    # K5P draft 106 (§4.4): bit 3 in the biscuit of the RESP of 1.001 s (its CONF at 1.002 s) in (b), (d), (e) and (f),
    # where the responder answers an INIT showing epoch 8 while its own is 7; bit 2 with it in (d), (e) and (f); no
    # other biscuit of the row has bit 3
    bit3 = [c[:3] for c in x["the biscuit each CONF brings back (t, from, to, flags)"] if c[3] is not None and c[3] & 8]
    if case in ("b", "d", "e", "f", "k1", "k2"):
        responder = "A" if case in ("b", "e", "k1", "k2") else "B"
        assert bit3 == [[1.002, "B" if responder == "A" else "A", responder]], (case, x["the biscuit each CONF brings back (t, from, to, flags)"])
        if case != "b":
            assert [c[3] & 4 for c in x["the biscuit each CONF brings back (t, from, to, flags)"] if c[0] == 1.002] == [4], x
    else:
        assert not bit3, (case, x["the biscuit each CONF brings back (t, from, to, flags)"])
    if case in ("a", "b"):
        assert [h[0] for h in inits(x, "A", 1.5)][:1] == [2.0], x          # at 2 s, in the step of the apply, A starts
        assert a is not None and b is not None, x
        assert all(f[0] >= 2.0 for f in pk), pk                             # no pair-key frame on the first session
    if case == "c":
        assert [h[0] for h in inits(x, "B", 1.5)][:1] == [2.0], x          # B, in the step of its apply
        # K5P draft 105 (§8.4): B, behind (A's RESP showed epoch 8, its own is 7), starts no exchange in that session
        assert not [f for f in pk if f[0] < 2.0], pk
        assert [f[:3] for f in pk if f[1] == "B" and f[2] == "PK1"][:1] == [[2.004, "B", "PK1"]], pk
        assert a is not None and b is not None, x
    if case == "d":
        assert not [f for f in pk if f[0] < 2.0], pk                        # B starts no exchange before its apply
        assert [f for f in pk if f[0] == 2.0 and f[1] == "B" and f[2] == "PK1"], pk     # PK1 in the step of its apply
        assert not [s for who in "AB" for s in x["%s's sessions (index, kind, role, Established at, previous key or "
                                                  "submitted key, erased by the end)" % who]
                    if s[4] == "made with a previous static key"], x
    if case == "e":
        assert x["pair-key frames dropped in such sessions (A, B)"][0] >= 2, x
        assert [f for f in pk if f[1] == "B" and f[2] == "PK1" and f[0] >= 2.0], pk
        assert a is not None and b is not None, x
    if case == "f":
        assert [f for f in pk if f[0] == 2.0 and f[1] == "B" and f[2] == "PK1"], pk
        assert not [h for h in inits(x, None, 1.5)], x                      # no handshake follows
    if case in ("j1", "j2"):
        # K5P draft 108: bit 2 alone: the INIT's payload shows the responder's own epoch
        conf = [c for c in x["the biscuit each CONF brings back (t, from, to, flags)"] if c[0] == 1.002]
        assert [c[1:3] + [c[3] & 12] for c in conf] == [["A", "B", 4] if case == "j1" else ["B", "A", 4]], x
        assert a is not None and b is not None, x
    if case == "j1":
        assert not [f for f in pk if f[0] < 2.0], pk                        # the submitted key's rule alone holds B
        assert [f[:3] for f in pk if f[0] == 2.0] == [[2.0, "B", "PK1"]], pk    # PK1 in the step of B's apply
        assert x["pair-key frames dropped in such sessions (A, B)"] == [0, 0], x    # no pair-key frame dropped
    if case == "j2":
        early = [f for f in pk if f[0] < 2.0]
        assert [f[:3] for f in early] == [[1.004, "B", "PK1"], [1.504, "B", "PK1"]], pk
        assert x["pair-key frames dropped in such sessions (A, B)"] == [2, 0], x            # A drops both: counted
        assert [f[:3] for f in pk if f[1] == "A" and f[2] == "PK2"][:1] == [[2.505, "A", "PK2"]], pk
    if case in ("k1", "k2"):
        # K5P draft 108 (§4.5 step 4): the session answered under the withdrawn key runs no exchange, for good
        assert not [f for f in pk if f[1] == "A"], pk                        # no PK2, nothing from A
        b_pk1 = [f for f in pk if f[1] == "B" and f[2] == "PK1"]
        assert b_pk1 and len(b_pk1) == len(pk), pk                            # B's PK1s and nothing else
        assert [f[0] for f in b_pk1] == [1.004, 1.504, 2.504, 4.504, 8.504, 16.504] + ([24.504] if case == "k1" else []), pk
        assert x["pair-key frames dropped in such sessions (A, B)"] == [len(b_pk1), 0], x    # every one dropped at A
        assert a is None and b is None, x                                     # no normal session comes
        level = 3.0 if case == "k1" else 2.0
        assert [f for f in b_pk1 if f[0] < level] and [f for f in b_pk1 if f[0] > level], pk   # before level and after
    if case == "g":
        assert not [h for h in inits(x, None, 0.5) if h[0] < 130.0], x       # none between 0.5 s and 130 s
        assert not [f for f in pk if 0.5 <= f[0] < 130.0], pk
        assert [h[0] for h in inits(x, "A", 130.0)][:1] == [130.0], x
    if case == "h":
        assert x["handshakes given up for a change of keys (A, B)"][0], x
        assert [h[0] for h in inits(x, "A")][:2] == [1.0, 1.001], x
        assert not [s for s in x["A's sessions (index, kind, role, Established at, previous key or submitted key, erased "
                                 "by the end)"] if s[4] == "made with a previous static key"], x
    if case == "i":
        s_a = x["A's sessions (index, kind, role, Established at, previous key or submitted key, erased by the end)"]
        assert s_a[0][3] == 1.004 and s_a[0][4] == "made with a previous static key", s_a
        assert [h[0] for h in inits(x, "A", 1.002)][:1] == [1.004], x       # in that step A starts a handshake


CASES = [(k, "(%s)" % k) for k in "abcdefghi"] + [
    ("j1", "(j) first run: as (d), A shows epoch 7"), ("j2", "(j) second run: as (e), B shows epoch 7"),
    ("k1", "(k) first run: A withdraws at 1.6 s, level at 3 s"), ("k2", "(k) second run: A withdraws at 1.002 s, level at 2 s")]

REQUIRED = ("the row's own text (§2, §8.4, §9.1; drafts 101, 105, 106 and 108), case by case; the instants the row gives were derived, not "
            "run: this record's are the reference's run, and the readings name each that differs")

READINGS = [
    "every packet is 1 ms on its way; a machine applies an entry at the instant given, in the step of its hand actions "
    "there; an IP packet given with no session leaves a standing want (§9.1)",
    "a session at a machine is listed as 'made with a previous static key' from the moment it is one there (at its "
    "making, or at an apply), and as 'answered under a submitted key' while that holds",
    "(j): the false epoch is given by setting the machine's shown roster epoch to 7 in the step of its apply, after the "
    "apply; nothing else of the apply changes",
    "(k): the entry that brings A level is one that touches neither machine of the pair (A's payloads show 8 from it); "
    "the withdrawal is the operator's, in A's own step at the instant given",
]


def n100():
    cases = OrderedDict()
    for k, name in CASES:
        x = run(k)
        check(x, k)
        cases[name] = x
    return OrderedDict([
        ("id", "N100"), ("rows", "N100 (K5P draft 101; §2, §8.4, §9.1: a rotation and a contact that cross)"),
        ("input", " ".join(__doc__.split("\n\n", 1)[1].split())),
        ("required", REQUIRED), ("readings", READINGS), ("observed", cases)])


def set_n100():
    return OrderedDict([("what", "K5P draft 101: N100 (a rotation and a contact that cross); clocked"),
                        ("vectors", [n100()])])


SETS = [("n100-rotation-crosses-contact", set_n100)]
