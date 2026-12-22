"""K5P draft 98's row N98 (§2, "Which key the rotated machine initiates with, and when it leaves the old one"), on the
clock (k5pref.clock), every packet 1 ms on its way.

A and B are the reference's clocked machines (A: the initiator fixture, O; B: the responder fixture, R). B's static
keys rotate by the entry at roster epoch 8 (the fixture's epoch is 7): its new keys are V13's (s_r 29..., ML-KEM seed
2A...), and it keeps its old ones beside them. A machine that applies the entry shows epoch 8 in its payloads. (a) A and
B hold no pair key and have never had a session; both apply the entry at 0 s; at 1 s B has an IP packet for A. (b) V1,
V8 and V2 run from 0 s (A initiates; the pair key is made; a normal session), so A's last payloads to B (its INITs)
showed epoch 7; both apply the entry at 0.5 s; at 1 s B starts a handshake by hand. (c) as (b), but nothing B sends
reaches A from 1 s on, and B starts a handshake by hand again in the instant one gives up. (d) as (b) to its end at 2 s;
then nothing B sends reaches A from 10 s on; at 10 s B starts a handshake by hand, and again in the instant one gives
up. (e) as (a), but A has not applied the entry (its record of B is the old one; its payloads show epoch 8 all the same),
and A starts a handshake by hand at 1 s."""

from collections import OrderedDict

from . import clock as CK
from . import fixtures as F
from .handshake import Identity
from .wire import T_INIT

ENTRY_EPOCH = 8
LAT = 0.001


def new_identity():
    return Identity(s=F.s_r_new, kem_seed=F.kem_seed_static_r_new, ed_pub=F.ed_pub_r, mldsa_pub=F.mldsa_pub_r)


def world():
    sim = CK.Sim(latency=LAT)
    return sim, sim.A, sim.B, new_identity()


def rotate(sim, A, B, newR, t, a_applies=True):
    def at_b(now):
        return B.apply_own_rotation(newR, ENTRY_EPOCH, now)

    def at_a(now):
        if a_applies:
            return A.apply_peer_rotation(newR, ENTRY_EPOCH, now)
        A.resp.roster_epoch = ENTRY_EPOCH          # (e): its payloads show 8; its record of B is the old one
        return []
    sim.at(t, "A", at_a)
    sim.at(t, "B", at_b)


def again_on_give_up(sim, B):
    """B is made to start a handshake again in the instant one gives up (by hand)."""
    orig = B._given_up

    def gave_up(now, why):
        orig(now, why)
        sim.at(now, "B", lambda t: B.start_hs(t, "by hand: again, its last handshake having given up"))
    B._given_up = gave_up


def observe(sim, A, B, until_firings=None):
    def sessions(m):
        return [[s.local_index.hex(), s.kind, getattr(s, "role", None), round(s.established_at, 3),
                 None if getattr(s, "old_key_until", None) is None else "made with a previous static key", s.erased]
                for s in sorted(m.sessions.values(), key=lambda s: getattr(s, "est_order", 0))
                if getattr(s, "established_at", None) is not None]

    def current_normal(m):
        """When the first normal session made with current keys became Established at m, if any."""
        ts = [s.established_at for s in m.sessions.values() if getattr(s, "established_at", None) is not None
              and s.kind == "normal" and getattr(s, "old_key_until", None) is None and s.established_at >= 0.5]
        return round(min(ts), 3) if ts else None

    pk = [[round(e["t"], 3), e["from"], e["what"], bytes(e["packet"][4:8]).hex()] for e in sim.trace
          if e["what"] in ("PK1", "PK2", "PK3", "PK_ACK", "PK_REQ")]
    return OrderedDict([
        ("handshakes B began (t, handshake, its key, why)", [[round(t, 3), k, key, why] for t, k, key, why in B.hs_keys]),
        ("INITs (t, by, lost)", [[round(e["t"], 3), e["from"], e["lost"]] for e in sim.trace
                                 if e["packet"][0] == T_INIT]),
        ("pair-key frames (t, from, what, receiver's index)", pk),
        ("A's sessions (index, kind, role, Established at, made with a previous key, erased by the end)", sessions(A)),
        ("B's sessions (index, kind, role, Established at, made with a previous key, erased by the end)", sessions(B)),
        ("a normal session made with current keys, Established at (A, B)", [current_normal(A), current_normal(B)]),
        ("pair key at the end (A, B)", [A.store.current[1].hex() if A.store.current else None,
                                        B.store.current[1].hex() if B.store.current else None]),
        ("timer firings, A (t, what)", [[round(t, 3), w] for t, w in A.fired]),
        ("timer firings, B (t, what)", [[round(t, 3), w] for t, w in B.fired]),
        ("B's draft 98 lines", [x for x in B.events if "draft 98" in x]),
    ])


def run_a():
    sim, A, B, newR = world()
    rotate(sim, A, B, newR, 0.0)
    sim.at(1.0, "B", lambda t: B.send_ip(t))
    sim.run(2.0)
    return observe(sim, A, B)


def run_b(until=2.0, then=None):
    sim, A, B, newR = world()
    CK.start_v1(sim)
    rotate(sim, A, B, newR, 0.5)
    sim.at(1.0, "B", lambda t: B.start_hs(t, "by hand (N98)"))
    if then:
        then(sim, A, B)
    sim.run(until)
    return observe(sim, A, B)


TIED = ("K5P draft 99 (§10): B's handshake started by hand in the instant one gives up is a hand action tied to an event "
        "of that instant: it is done after B has been asked what is due there, in the same turn")


def run_c():
    def lose(sim, A, B):
        sim.lose = lambda t, frm, desc: frm == "B" and t >= 1.0
        again_on_give_up(sim, B)
    x = run_b(30.0, lose)
    x["hand actions tied to an event of their instant (draft 99)"] = TIED
    return x


def run_d():
    def later(sim, A, B):
        def cut(now):
            sim.lose = lambda t, frm, desc: frm == "B" and t >= 10.0
            again_on_give_up(sim, B)
            return B.start_hs(now, "by hand (N98 (d))")
        sim.at(10.0, "B", cut)
    x = run_b(40.0, later)
    x["hand actions tied to an event of their instant (draft 99)"] = TIED
    return x


def run_e():
    sim, A, B, newR = world()
    rotate(sim, A, B, newR, 0.0, a_applies=False)
    sim.at(1.0, "A", lambda t: A.start_hs(t, "by hand (N98 (e))"))
    sim.run(2.0)
    return observe(sim, A, B)


# ------------------------------------------------------------------------------------------------------------- checks

def keys_of(x):
    return [h[2] for h in x["handshakes B began (t, handshake, its key, why)"]]


def check_a(x):
    hs = x["handshakes B began (t, handshake, its key, why)"]
    assert [h[:3:2] for h in hs[:2]] == [[1.0, "previous"], [1.004, "current"]], hs      # in the step it is Established
    s_b = x["B's sessions (index, kind, role, Established at, made with a previous key, erased by the end)"]
    assert s_b[0][1:5] == ["restricted", "i", 1.004, "made with a previous static key"], s_b
    new = s_b[1]
    assert new[1:5] == ["restricted", "i", new[3], None] and new[3] > 1.004, s_b
    pk = x["pair-key frames (t, from, what, receiver's index)"]
    # no PK1 on the session made with the old key: the exchange begins once the new-key session is Established at B
    assert pk and pk[0][1:3] == ["B", "PK1"] and all(f[0] >= new[3] for f in pk), pk
    a, b = x["a normal session made with current keys, Established at (A, B)"]
    assert a is not None and b is not None and a < 1.1 and b < 1.1, x
    # no timer has run: the machines' firing logs hold §8.5's handshake after the commit too, which is not a timer
    timers = [f for f in x["timer firings, A (t, what)"] + x["timer firings, B (t, what)"] if not f[1].startswith("§8.5")]
    assert not [f for f in timers if f[0] < 1.1], timers


def check_b(x):
    hs = x["handshakes B began (t, handshake, its key, why)"]
    assert [h[:3:2] for h in hs[:2]] == [[1.0, "previous"], [1.004, "current"]], hs
    s_b = x["B's sessions (index, kind, role, Established at, made with a previous key, erased by the end)"]
    mine = [s for s in s_b if s[3] >= 1.0]
    assert mine[0][1:5] == ["normal", "i", 1.004, "made with a previous static key"], s_b
    new = mine[1]
    assert new[1:5] == ["normal", "i", new[3], None], s_b
    pk = [f for f in x["pair-key frames (t, from, what, receiver's index)"] if f[0] >= 0.5]
    # none on the session made with the old key: the exchange the rotation owes runs once the new-key one is Established
    assert [f[2] for f in pk] == ["PK1", "PK2", "PK3", "PK_ACK"] and pk[0][0] >= new[3], pk
    a, b = x["a normal session made with current keys, Established at (A, B)"]
    assert a is not None and b is not None and a < 1.1 and b < 1.1, x
    ka, kb = x["pair key at the end (A, B)"]
    assert ka == kb, x


def check_c(x):
    ks = keys_of(x)
    assert len(ks) >= 5 and ks == ["previous", "current"] * (len(ks) // 2) + ["previous"] * (len(ks) % 2), ks


def check_d(x):
    hs = [h for h in x["handshakes B began (t, handshake, its key, why)"] if h[0] >= 10.0]
    assert len(hs) >= 5 and all(h[2] == "current" for h in hs), hs


def check_e(x):
    assert x["handshakes B began (t, handshake, its key, why)"] == [], x          # B starts no handshake for it
    assert [i[1] for i in x["INITs (t, by, lost)"]] == ["A"], x
    s_b = x["B's sessions (index, kind, role, Established at, made with a previous key, erased by the end)"]
    assert s_b and s_b[0][1:3] == ["restricted", "r"] and s_b[0][4] == "made with a previous static key", s_b
    assert not x["pair-key frames (t, from, what, receiver's index)"], x


CASES = OrderedDict([("(a)", (run_a, check_a)), ("(b)", (run_b, check_b)), ("(c)", (run_c, check_c)),
                     ("(d)", (run_d, check_d)), ("(e)", (run_e, check_e))])

REQUIRED = ("(a) B's INIT of 1 s is made with its OLD key (it has never heard A). The session is restricted and made with "
            "a previous key: no PK1 goes on it. It is Established at B at 1.004 s, and in that step B starts a handshake "
            "with its NEW key. The exchange runs on that session, and §8.5's handshake after the commit follows: both hold "
            "a normal session made with current keys before 1.1 s, and no timer has run. (b) B's INIT of 1 s is made with "
            "its old key and names the pair key: a normal session, made with a previous key, in which no exchange runs. It "
            "is Established at B at 1.004 s and B starts a handshake with its new key in that step; on the session it "
            "makes, the exchange the rotation owes runs and commits. Both hold a normal session made with current keys and "
            "a new pair key before 1.1 s. (c) the handshake of 1 s is made with the old key (A's last payload showed 7), "
            "gets no RESP and is given up; the next is made with the new key, the one after it with the old, and so in "
            "turn. (d) every handshake is made with the new key, however many give up. (e) the session A makes is "
            "restricted and, at B, made with a previous key. B starts no handshake for it")

READINGS = [
    "every packet is 1 ms on its way; B's handshakes are those listed with the key each was made with; the exact "
    "instants (the row's 'before 1.1 s' is a bound) are in each case's record",
    "applying the entry: B's own sessions with A, and A's with B, made with the key that is now B's previous one, are "
    "sessions made with a previous static key from that instant (§2); the change is a pair-key trigger (§8.2), which R "
    "(B) answers on the first session made with current keys (§8.4: none in a session made with a previous key)",
    "the roster epoch a machine's payloads show is its own: 7 before the entry, 8 once it has applied it; B keeps the "
    "epoch of A's last handshake payload, from an INIT it answers or a RESP to its own (in (b), A's INITs of V1 and V2: "
    "7)",
    "(c) and (d): 'B is made to start a handshake again whenever one has given up' is a handshake started by hand in "
    "the instant of the give-up, so the back-off of §9.1 does not hold it; nothing else starts one",
    "(a): the machines' logs of timer firings also hold §8.5's handshake after a commit, which is no timer: it is "
    "started in the step the exchange commits; 'no timer has run' is read of the rest",
    "(e): A's payloads show epoch 8 as in (a); only its record of B is the old one, so its INIT is addressed to B's old "
    "S_r; at B the session is one made with a previous key (§4.5 step 4, flags bit 1)",
]


def n98():
    cases = OrderedDict()
    for k, (run, check) in CASES.items():
        x = run()
        check(x)
        cases[k] = x
    return OrderedDict([
        ("id", "N98"), ("rows", "N98 (K5P draft 98; §2, which key the rotated machine initiates with)"),
        ("input", " ".join(__doc__.split("\n\n", 1)[1].split())),
        ("required", REQUIRED), ("readings", READINGS),
        ("observed", cases)])


def set_n98():
    return OrderedDict([("what", "K5P draft 98: N98 (which key a rotated machine initiates with; the handshake with its "
                                 "new key at once when one with its old key completes and the peer has the entry); clocked"),
                        ("vectors", [n98()])])


SETS = [("n98-rotated-initiator", set_n98)]
