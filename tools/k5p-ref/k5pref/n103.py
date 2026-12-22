"""K5P drafts 105 and 106's row N103 (§8.2, §8.4: a device-key replacement and a contact that cross; and a machine that
is behind), on the clock (k5pref.clock), every packet 1 ms on its way.

A machine that has applied an entry at epoch 8 shows 8 in its payloads; one that has not shows 7. The two machines are
the clock's A and B (A first at an instant, §10); each holds its own roster.
(a), (b), (c): the entry at epoch 8 replaces H's device key: H's peer_id was P and is P', its static keys the same. P is
the peer_id of one of §10's two identities; P' that of the same identity with new device keys (stated: H's new device
keys: the bytes 0x92 and 0x93, whose peer_id lies between the two identities' peer_ids, so that each of (a), (b) and
(c) has the order its row gives). (a) A (the identity with the lower peer_id) has not applied the entry: it holds H
as P with a pair key (stated) and no session; H runs as P' with no pair key. A has one IP packet for H at 1 s; at 2 s
A applies the entry and is given one IP packet for H. (b) As (a), but A's peer_id is above P and P' (A is the
identity with the higher peer_id). (c) The replaced machine is behind: H runs as P, has not applied the entry and holds
no session or pair key; S has applied it, holds H as P' with no pair key, and its peer_id is below P and P'. S has one
IP packet for H at 1 s and one at 17 s; H applies the entry at 2 s and runs as P' from that step.
(d) to (h): no device key changes; A and B hold no pair key and have never had a session. (d) B is R; B has applied an
entry at epoch 8 that touches neither machine, A has not and applies it at 2 s; A has one IP packet for B at 1 s. (e)
As (d), but A is R. (f) As (d), but B has the IP packet at 1 s. (g) As (f), but A is R. (h) A and B are both at epoch
8; B is R and has one IP packet for A at 1 s; a holder of B's X25519 key alone sends A an INIT, which A takes at
1.002 s, whose payload 1 shows epoch 99; A answers it, and nothing more comes of that handshake (its RESP goes to the
outsider's address). (c) ends at 18 s, the others at 5 s."""

from collections import OrderedDict

from . import clock as CK
from . import fixtures as F
from . import handgiven as HG
from . import stated as ST
from . import vectors as V
from .deadsession import IMPOSTOR_ADDR
from .handshake import Identity, Initiator, peer_id
from .pairkey import pair_key_id
from .responder import RosterEntry, Roster
from .scenarios import hs_inputs
from .wire import T_INIT, T_RESP, T_CONF, rep

LAT = 0.001
OLD, NEW = 7, 8
END = {"a": 5.0, "b": 5.0, "c": 18.0, "d": 5.0, "e": 5.0, "f": 5.0, "g": 5.0, "h": 5.0}
OUTSIDER_EPOCH = 99


def roster(*idents):
    ro = Roster()
    for i in idents:
        ro.add(RosterEntry(i, kind="member"))
    return ro


def device_keys():
    """H's new device keys: an ed25519 public of the byte 0x92 and an ML-DSA public of the byte 0x93. Their peer_id lies
    strictly between the two §10 identities' peer_ids (asserted), which gives each of (a), (b) and (c) its row's order."""
    I, R = V.identities()
    lo, hi = sorted((I.peer_id, R.peer_id))
    ed, ml = rep(0x92, 32), rep(0x93, 1952)
    ST.keys("H' (H's new device keys, the entry at epoch 8)", ed_pub=ed, mldsa_pub=ml)
    assert lo < peer_id(ed, ml) < hi, "P' is not between the two identities' peer_ids"
    return ed, ml


def replaced(ident, ed, ml):
    """The same static keys under new device keys: a new peer_id."""
    return Identity(s=ident.s, kem_seed=ident._kem_seed, ed_pub=ed, mldsa_pub=ml)


def identities():
    I, R = V.identities()
    I._kem_seed, R._kem_seed = F.kem_seed_static_i, F.kem_seed_static_r
    lo, hi = (R, I) if R.peer_id < I.peer_id else (I, R)
    return lo, hi


def place(sim, name, me, peer, ro, epoch, addr):
    m = CK.TMachine(name, me, peer, ro, addr=addr, sim=sim)
    m.resp.roster_epoch = epoch
    sim.m[name] = m
    setattr(sim, name, m)
    return m


def world(a, b):
    """a, b: (me, peer, roster, epoch) for the clock's A and B."""
    sim = CK.Sim(latency=LAT)
    A = place(sim, "A", *a, addr=F.src)
    B = place(sim, "B", *b, addr=F.other_src)
    A.peer_addr, B.peer_addr = B.addr, A.addr
    return sim, A, B


def give_key(m):
    key = ST.state(ST.STARTING_PAIR_KEY, rep(0x5A, 32))
    m.store.current = (key, pair_key_id(key))
    m.pk.state, m.pk.key_made_at = "Idle", 0.0


def ip(sim, name, t, did):
    m = sim.m[name]

    def go(now):
        did.append([now, "%s is given an IP packet for its peer" % name])
        return m.send_ip(now)
    sim.at(t, name, go)


def outsider_init(sim, A, victim, t, did):
    """A holder of the victim's X25519 key alone (not its ML-KEM key) sends A an INIT showing roster epoch 99; A's RESP
    goes to the outsider's address, which answers nothing."""
    me = Identity(s=victim.s, kem_seed=ST.state(ST.IMPOSTOR_SEED, rep(0x3E, 64)), ed_pub=victim.ed_pub,
                  mldsa_pub=victim.mldsa_pub)

    def go(now):
        k = sim.hs_for_new(None)
        inp = hs_inputs(k)
        ini = Initiator(suite=2, network_id=F.network_id, me=me, S_r=A.me.S, e_i=inp["e_i"], kem_seed=inp["kem_seed"],
                        sender_index=inp["index_i"], roster_epoch=OUTSIDER_EPOCH, roster_head=F.roster_head,
                        lanes_offered=2)
        init = ini.init_packet()
        sim.trace.append(OrderedDict([("t", now), ("from", "outsider"), ("to", "A"), ("what", "INIT (handshake %d)" % k),
                                      ("lost", False), ("packet", init)]))
        out = A.receive("INIT", init, now, src=IMPOSTOR_ADDR)
        for d, p in out:
            sim.trace.append(OrderedDict([("t", now), ("from", "A"), ("to", "outsider"), ("what", d), ("lost", False),
                                          ("packet", p)]))
        did.append([now, "the outsider's INIT (handshake %d, epoch %d) reaches A; A answers with %s"
                    % (k, OUTSIDER_EPOCH, ", ".join(d for d, _p in out))])
        return []
    sim.at(t, "A", go)


def run(case):
    lo, hi = identities()
    did = []
    if case in ("a", "b", "c"):
        ed, ml = device_keys()
    if case == "a":
        H, A_id = hi, lo                      # A below P and P'
        H2 = replaced(H, ed, ml)
        sim, A, B = world((A_id, H, roster(A_id, H), OLD), (H2, A_id, roster(A_id, H2), NEW))
        give_key(A)
        ip(sim, "A", 1.0, did)
        sim.at(2.0, "A", lambda t: (did.append([t, "A applies the entry: H's device key replaced"]),
                                    A.apply_peer_replacement(H2, NEW, t))[1])
        ip(sim, "A", 2.0, did)
    elif case == "b":
        H, A_id = lo, hi                      # A above P and P'
        H2 = replaced(H, ed, ml)
        sim, A, B = world((A_id, H, roster(A_id, H), OLD), (H2, A_id, roster(A_id, H2), NEW))
        give_key(A)
        ip(sim, "A", 1.0, did)
        sim.at(2.0, "A", lambda t: (did.append([t, "A applies the entry: H's device key replaced"]),
                                    A.apply_peer_replacement(H2, NEW, t))[1])
        ip(sim, "A", 2.0, did)
    elif case == "c":
        S, H = lo, hi                         # S below P and P'; A is S, B is H
        H2 = replaced(H, ed, ml)
        sim, A, B = world((S, H2, roster(S, H2), NEW), (H, S, roster(S, H), OLD))
        ip(sim, "A", 1.0, did)
        sim.at(2.0, "B", lambda t: (did.append([t, "H applies the entry: its own device key replaced"]),
                                    B.apply_own_replacement(H2, NEW, t))[1])
        ip(sim, "A", 17.0, did)
    else:
        # (d), (f), (h): B is R; (e), (g): A is R
        a_id, b_id = (lo, hi) if case in ("e", "g") else (hi, lo)
        ea, eb = (NEW, NEW) if case == "h" else (OLD, NEW)
        sim, A, B = world((a_id, b_id, roster(a_id, b_id), ea), (b_id, a_id, roster(a_id, b_id), eb))
        if case in ("d", "e"):
            ip(sim, "A", 1.0, did)
        else:
            ip(sim, "B", 1.0, did)
        if case == "h":
            outsider_init(sim, A, B.me, 1.002, did)
            orig = A.receive

            def receive(desc, pkt, now, src=None):
                if pkt[0] == T_CONF and not hasattr(sim, "conf_epoch"):
                    sim.conf_epoch = A.resp.peer_init_epochs.get(A.peer.peer_id)   # before the CONF's step
                return orig(desc, pkt, now, src)
            A.receive = receive
        else:
            sim.at(2.0, "A", lambda t: (did.append([t, "A applies an entry at epoch 8 that touches neither machine"]),
                                        A.apply_entry(NEW, t))[1])
    sim.run(END[case])
    return sim, did


def biscuit_flags(sim):
    """(t, from, to, flags) of the biscuit each CONF brings back, opened under its responder's bk (§4.4)."""
    from .handshake import open_biscuit, parse_biscuit_plaintext
    out = []
    for e in sim.trace:
        p = e["packet"]
        if p[0] != T_CONF or e["to"] not in sim.m:
            continue
        r = sim.m[e["to"]].resp
        pt = None
        for k in (r.bk, r.bk_prev):
            if k is not None and pt is None:
                pt = open_biscuit(k[0], p[1], p[16:168])
        out.append([round(e["t"], 3), e["from"], e["to"], None if pt is None else parse_biscuit_plaintext(pt)["flags"]])
    return out


def facts(sim):
    A, B = sim.A, sim.B
    pk = [[round(e["t"], 3), e["from"], e["what"]] + (["dropped: " + e["dropped at the receiver"]]
                                                      if "dropped at the receiver" in e else [])
          for e in sim.trace if e["what"] in ("PK1", "PK2", "PK3", "PK_ACK", "PK_REQ")]
    hs = [[round(e["t"], 3), e["from"], e["to"], e["what"]] for e in sim.trace if e["packet"][0] in (T_INIT, T_RESP)]

    def sessions(m):
        return [[s.local_index.hex(), s.kind, getattr(s, "role", None), round(s.established_at, 3),
                 getattr(s, "shown_epoch", None), bool(getattr(s, "behind_bit", False)), s.erased]
                for s in sorted(m.sessions.values(), key=lambda s: getattr(s, "est_order", 0))
                if getattr(s, "established_at", None) is not None]
    lines = lambda m: [x for x in m.events if "draft 105" in x or "applies" in x or "erased the" in x]
    return OrderedDict([
        ("INITs and RESPs (t, from, to, what)", hs),
        ("the biscuit each CONF brings back (t, from, to, flags)", biscuit_flags(sim)),
        ("pair-key frames (t, from, what)", pk),
        ("A's sessions (index, kind, role, Established at, epoch its RESP showed, biscuit bit 3, erased by the end)",
         sessions(A)),
        ("B's sessions (index, kind, role, Established at, epoch its RESP showed, biscuit bit 3, erased by the end)",
         sessions(B)),
        ("pair-key frames dropped while behind (A, B)", [A.behind_pk_drops, B.behind_pk_drops]),
        ("alarms (A, B)", [[list(map(str, a)) for a in A.alarms], [list(map(str, a)) for a in B.alarms]]),
        ("roles at the end (A, B)", [A.role, B.role]),
        ("roster epochs at the end (A, B)", [A.resp.roster_epoch, B.resp.roster_epoch]),
        ("the epoch each keeps for its peer's latest INIT (A, B)",
         [A.resp.peer_init_epochs.get(A.peer.peer_id), B.resp.peer_init_epochs.get(B.peer.peer_id)]),
        ("normal sessions made with current keys, Established at (A, B)",
         [[round(s.established_at, 3) for s in m.sessions.values() if s.kind == "normal"
           and getattr(s, "established_at", None) is not None] for m in (A, B)]),
        ("pair key at the end, the same at both ends", A.store.current is not None and A.store.current == B.store.current),
        ("A's lines", lines(A)), ("B's lines", lines(B)),
        ("the epoch A keeps for B when B's CONF reaches it", getattr(sim, "conf_epoch", None)),
        ("erasures (t, who, what)", [[round(t, 3), m.name, w] for m in (A, B) for t, w in m.fired if "erased" in w]),
    ])


def first(pk, who, what, after=0.0):
    ts = [p[0] for p in pk if p[1] == who and p[2] == what and p[0] >= after]
    return ts[0] if ts else None


def check(case, x):
    pk = x["pair-key frames (t, from, what)"]
    conf = x["the biscuit each CONF brings back (t, from, to, flags)"]
    drops = x["pair-key frames dropped while behind (A, B)"]
    assert x["alarms (A, B)"] == [[], []], x["alarms (A, B)"]                     # no alarm at either machine
    assert x["pair key at the end, the same at both ends"], x
    na, nb = x["normal sessions made with current keys, Established at (A, B)"]
    assert na and nb, (na, nb)                                                     # the normal handshake follows
    bit3 = [c for c in conf if c[3] is not None and c[3] & 8]
    if case in ("c", "f", "g"):
        assert [c[:3] for c in bit3] == [[1.002, "A" if case == "c" else "B", "B" if case == "c" else "A"]], conf
    else:
        assert not bit3, conf
    if case == "a":
        assert not [p for p in pk if p[0] < 2.0], pk                               # no pair-key frame before 2 s
        assert first(pk, "A", "PK1") == 2.004 and drops == [0, 0], (pk, drops)
    elif case == "b":
        assert [p[:3] for p in pk if p[0] < 2.0] == [[1.003, "B", "PK1"], [1.503, "B", "PK1"]], pk
        assert drops == [2, 0] and first(pk, "B", "PK1", 2.0) is not None, (pk, drops)
    elif case == "c":
        assert [p[:3] for p in pk if p[0] < 2.0] == [[1.004, "A", "PK1"], [1.504, "A", "PK1"]], pk
        assert drops == [0, 2], drops
        assert [p[0] for p in pk if p[1] == "A" and p[2] == "PK1" and 2.0 <= p[0] < 17.0] == [2.504, 4.504, 8.504], pk
        assert [e[:2] for e in x["erasures (t, who, what)"] if e[1] == "A" and "DEAD_AFTER" in e[2]] == [[16.004, "A"]], x
        assert first(pk, "A", "PK1", 17.0) is not None and min(na) >= 17.0, (pk, na)
    elif case == "d":
        assert [p[:3] for p in pk if p[0] < 2.0] == [[1.003, "B", "PK1"], [1.503, "B", "PK1"]], pk
        assert drops == [2, 0], drops
        assert not [p for p in pk if p[1] == "A" and p[0] <= 2.0], pk               # A sends nothing in its apply step
        assert first(pk, "A", "PK2") == 2.504, pk                    # B's PK1 of 2.503 s answered (1 ms on its way)
    elif case == "e":
        assert not [p for p in pk if p[0] < 2.0], pk
        assert first(pk, "A", "PK1") == 2.0, pk                                     # in the step that applies the entry
    elif case == "f":
        assert [p[:3] for p in pk if p[0] < 2.0] == [[1.004, "B", "PK1"], [1.504, "B", "PK1"]], pk
        assert drops == [2, 0] and first(pk, "A", "PK2") == 2.505, (pk, drops)      # B's PK1 of 2.504 s answered
    elif case == "g":
        assert not [p for p in pk if p[0] < 2.0], pk
        assert first(pk, "A", "PK1") == 2.0, pk
    elif case == "h":
        assert x["the epoch A keeps for B when B's CONF reaches it"] == OUTSIDER_EPOCH, x
        assert first(pk, "B", "PK1") == 1.004 and first(pk, "A", "PK2") == 1.005 and drops == [0, 0], (pk, drops)


REQUIRED = OrderedDict([
    ("(a)", "A's INIT of 1 s names the pair key it holds with P; H holds none and answers restricted. A's payload shows 7 "
            "and H's RESP 8. A starts no exchange in that session: no pair-key frame is sent before 2 s. At 2 s A erases "
            "the session and its pair key with P in the step that applies the entry, and its packet starts a handshake "
            "with P'. That session is a first contact between two machines at epoch 8: A's PK1 goes on it, the exchange "
            "commits, and A's handshake after the commit is normal. No alarm at either machine"),
    ("(b)", "H's PK1 goes at 1.003 s and again at 1.503 s. A drops both: counted, no decapsulation, no alarm, and no PK2. "
            "At 2 s as (a), with H's PK1 on the new session. No alarm at either machine"),
    ("(c)", "S's INIT of 1 s names no key, and H's old process answers it: a restricted session. S's payload shows 8 and "
            "H's RESP 7, and the biscuit in that RESP has flags bit 3 set (§4.4, draft 106). S's PK1 goes at 1.004 s and "
            "again at 1.504 s. H, which is behind, drops both: counted, no alarm. At 2 s H applies the entry and erases "
            "every session. Nothing answers S's PK1 of 2.504, 4.504 and 8.504 s, and S erases its end at 16.004 s, 15 s "
            "after its first packet that nothing answered (§8.5). Its packet of 17 s starts a handshake with P', a first "
            "contact at epoch 8 on both sides: the exchange commits and the normal handshake follows. No alarm at either "
            "machine"),
    ("(d)", "A restricted session, at B at 1.003 s and at A at 1.004 s. B's PK1 goes at 1.003 s and again at 1.503 s. A, "
            "which is behind, drops both: counted, no alarm. A applies the entry at 2 s and sends nothing in that step. "
            "B's PK1 of 2.503 s is answered in the same session, the exchange commits, and A's handshake after the commit "
            "is normal"),
    ("(e)", "A starts no exchange before 2 s. At 2 s, in the step that applies the entry, A sends PK1 on the session of "
            "1 s; the exchange commits and A's handshake after the commit is normal"),
    ("(f)", "B's INIT of 1 s shows epoch 8 and A's own is 7: the biscuit in A's RESP has flags bit 3 set. A restricted "
            "session, at A at 1.003 s and at B at 1.004 s. B's PK1 goes at 1.004 s and again at 1.504 s. A, which "
            "answered while behind, drops both: counted, no alarm. A applies the entry at 2 s: its epoch is now the one "
            "B's INIT showed. B's PK1 of 2.504 s is answered in the same session, the exchange commits, and B's handshake "
            "after the commit is normal"),
    ("(g)", "The biscuit as in (f). A starts no exchange at 1.003 s. At 2 s, in the step that applies the entry, A sends "
            "PK1 on the session of 1 s; the exchange commits and B's handshake after the commit is normal"),
    ("(h)", "A answers the outsider's INIT, and the biscuit in that RESP has bit 3 set (99 is above 8); no CONF comes for "
            "it. The epoch A keeps for B is now 99. B's CONF reaches A at 1.003 s: the biscuit it brings back, made at "
            "1.001 s, has no bit 3, and the session is one A answered level. A answers B's PK1 of 1.004 s; the exchange "
            "commits and B's handshake after the commit is normal. No alarm"),
    ("biscuits", "the biscuits of this row with bit 3 set: (c), (f), (g), and the RESP to the outsider in (h); no other"),
])

READINGS = [
    "the clock's A and B stand for the row's machines: in (a) and (b) A is A and B is H; in (c) A is S and B is H; in "
    "(d) to (h) A is A and B is B",
    "a device-key replacement makes another pair (§8.2, draft 105): the machine that applies it keeps none of the old "
    "pair's state, the §9.1 back-off included, so the packet A is given at 2 s in (a) and (b) starts the handshake with "
    "P' at once",
    "(h): the bit 3 of the RESP to the outsider is not in a CONF, since none comes; the record gives the epoch A keeps "
    "for B after it (99) and the bit 3 of the biscuit B's CONF brings back (none)",
]


def n103():
    out = OrderedDict([
        ("id", "N103"),
        ("rows", "N103 (K5P drafts 105 and 106; §8.2, §8.4: a machine behind the peer on the roster takes no part in a "
                 "pair-key exchange in that session; at the responder, the biscuit's flags bit 3 says so)"),
        ("input", " ".join(__doc__.split("\n\n", 1)[1].split())),
        ("readings", READINGS),
        ("required", REQUIRED)])
    for case in "abcdefgh":
        sim, did = run(case)
        x = facts(sim)
        check(case, x)
        part = OrderedDict([("what was given", did), ("facts", x)])
        part.update(CK.summary(sim))
        out["N103 (%s)" % case] = part
    return out


SETS = [("n103-behind-on-the-roster", n103)]
