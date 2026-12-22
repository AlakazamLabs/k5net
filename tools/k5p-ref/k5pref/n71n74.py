"""K5P draft 70's rows N71 (O's check of an old key), N72 (the schedule of bk and rk), N73 (the index is drawn first) and
N74 (DEAD_AFTER on a joiner's join session), on the clock of §10.

N71: A is O and B is R; both hold the same pair key, Idle, and no session; A handshakes by hand at 0 s (no latency: the
session is Established at both at 0 s). B's key is young on its own clock, so R is silent. The record lists every
instant at which A was asked what is due. N72: B is the responder; each handshake is made by hand from A's identity
and address and given to B's machine directly (as the record bk-rk-rotation), B's keys drawn by hand (K1, K2, ... and
R1, R2, ...). N73: the machine's random bytes are one stream, read in order. N74: hub B's packets are lost from 0.6 s."""

from collections import OrderedDict

from . import clock as CK
from . import stated as ST
from . import fixtures as F
from . import handgiven as HG
from . import keyrot86 as KR
from . import n65n66 as J
from . import pairkey as PKM
from .handshake import Initiator, INDEX_FURTHER_DRAWS, KEM_keygen
from .n69n70 import keyed_sim
from .scenarios import hs_inputs
from .wire import Drop, rep, T_INIT
from .primitives import x25519_public

HOUR = 3600.0


# ================================================================================================== N71
def n71_run(made_before, until, restarted=False, pk1_at=None, second_at=None):
    sim, A, B, _I = keyed_sim(latency=0.0)
    assert A.role == "O" and B.role == "R"
    A.pk.key_made_at = -made_before
    A.pk.restarted = restarted
    calls = []
    orig = A.due

    def due(now):
        calls.append(now)
        return orig(now)
    A.due = due
    sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand (N71)"))
    if pk1_at is not None:
        sim.at(pk1_at, "B", lambda t: B.ask_refresh(t))
    if second_at is not None:
        sim.at(second_at, "A", lambda t: A.start_hs(t, "by hand (N71: a second session)"))
    sim.run(until)
    req = [e["t"] for e in sim.trace if e["from"] == "A" and e["what"] == "PK_REQ"]
    pk1 = [e["t"] for e in sim.trace if e["from"] == "B" and e["what"] == "PK1"]
    out = OrderedDict([("O's key made (s before 0)", made_before), ("O restarted since", restarted),
                       ("instants O was asked what is due", sorted(set(calls))), ("PK_REQ sent at", req),
                       ("PK1 sent at", pk1), ("O's exchange state at the end", A.pk.state)])
    if second_at is not None:
        # K5P draft 78 (N71 (c)): where R's answer goes, and when the first session is erased
        from . import n83 as N83
        out["pair-key frames from %g s (t, from, frame, session at the sender, lost)" % second_at] = \
            N83.pk_frames(sim, second_at)
        out["the first session erased by KEEP_PREVIOUS at (O, R)"] = [N83.erased_at(A, "S1"), N83.erased_at(B, "S1")]
    return out


def n71():
    a = n71_run(1 * HOUR, 10.0)
    assert a["PK_REQ sent at"] == [] and 5.0 not in a["instants O was asked what is due"], a
    b = n71_run(26 * HOUR, 10.0)
    assert b["PK_REQ sent at"] == [5.0] and 5.0 in b["instants O was asked what is due"], b
    c = n71_run(26 * HOUR - 60.0, 140.0, second_at=130.0)
    assert c["PK_REQ sent at"] == [135.0], c
    assert c["instants O was asked what is due"] == [120.0, 135.0, 140.0], c
    cf = c["pair-key frames from 130 s (t, from, frame, session at the sender, lost)"]
    assert [x[:4] for x in cf] == [[135.0, "O", "PK_REQ", "S2"], [135.0, "R", "PK1", "S2"], [135.0, "O", "PK2", "S2"],
                                   [135.0, "R", "PK3", "S2"], [135.0, "O", "PK_ACK", "S2"]], c
    assert c["the first session erased by KEEP_PREVIOUS at (O, R)"] == [[140.0], [140.0]], c
    assert 5.0 not in c["instants O was asked what is due"] and 60.0 not in c["instants O was asked what is due"], c
    d = n71_run(26 * HOUR, 10.0, pk1_at=2.0)
    assert d["PK_REQ sent at"] == [] and d["PK1 sent at"] == [2.0], d
    e = n71_run(1 * HOUR, 10.0, restarted=True)
    assert e["PK_REQ sent at"] == [5.0], e
    return OrderedDict([("(a) the key 1 h old", a), ("(b) 26 h old", b),
                        ("(c) 25 h 59 min old; a second session at 130 s", c), ("(d) as (b); a PK1 at 2 s", d),
                        ("(e) as (a); O restarted since the key was made", e)])


# ================================================================================================== N72
def n72_world(n_keys):
    W = KR.World()
    B = W.B
    bks = [ST.state("B's bk draw %d (32 bytes)" % (k + 1), rep(0x61 + k, 32)) for k in range(n_keys)]
    rks = [ST.state("B's rk draw %d (32 bytes)" % (k + 1), rep(0x81 + k, 32)) for k in range(n_keys)]
    W.draws = []
    orig = W.B.__class__._rand.__get__(B)

    def r(label, n):
        if label == "bk":
            W.draws.append((W.sim.t / 1000.0, "bk", bks[0][:1].hex()))
            return bks.pop(0)
        if label == "rk":
            W.draws.append((W.sim.t / 1000.0, "rk", rks[0][:1].hex()))
            return rks.pop(0)
        return orig(label, n)
    B._rand = r
    B.resp.rand = r
    B.resp.force_load = False
    return W


def handshake_at(W, store, name):
    def go(t):
        ini = W.initiator()
        out, answer = W.give("INIT for %s" % name, ini.init_packet(store.get("cookie")), t)
        assert answer == "RESP", (t, answer)
        store["mac2 " + name] = W.B.resp.last_mac2_ok
        store["no " + name] = W.B.resp.biscuit_counter - 1
        _s, store[name] = ini.process_resp(out[0][1])
    return go


def conf_at(W, store, name):
    def go(t):
        W.give("CONF of %s" % name, store[name], t)
    return go


def bk_view(B):
    return [[B.resp.bk[0][:1].hex(), B.resp.bk[1]],
            [B.resp.bk_prev[0][:1].hex(), B.resp.bk_prev[1]] if B.resp.bk_prev else None]


def n72_a(conf_t):
    W = n72_world(4)
    st = {}
    W.at(110.0, handshake_at(W, st, "H"))
    W.at(conf_t, conf_at(W, st, "H"))
    W.sim.run(conf_t + 1)
    return OrderedDict([("CONF at", conf_t), ("answers (t, what, answer)", [list(x) for x in W.seen]),
                        ("keys drawn (t, which, first byte)", [list(x) for x in W.draws])])


def n72_b(late_conf):
    W = n72_world(8)
    B = W.B
    st = {}
    ck = {}

    def cookie_at(t):
        ini = W.initiator()
        out = B.receive("cookie request", ini.cookie_request(), t, src=F.src)
        ck["cookie"] = ini.on_cookie_reply(out[0][1])[1]
        W.seen.append((t, "cookie request", "cookie reply"))
    W.at(110.0, handshake_at(W, st, "H110"))
    W.at(110.0, cookie_at)
    orig_nd = B.next_deadline
    B.next_deadline = lambda: None if 110000 < W.sim.t < 500000 else orig_nd()     # no turn from 111 to 500 s
    W.at(500.0, conf_at(W, st, "H110"))
    W.at(500.0, handshake_at(W, ck, "with the cookie of 110 s"))
    seen_at = {}

    def look(t):
        seen_at["keys at 500 s"] = bk_view(B)
        seen_at["rk at 500 s"] = [B.resp.rk[:1].hex(), B.resp.rk_prev[:1].hex()]
        seen_at["next rotation due"] = B.keys_due
    W.at(500.0, look)
    W.at(500.0, handshake_at(W, st, "H500"))
    W.at(late_conf, conf_at(W, st, "H500"))
    W.sim.run(late_conf + 1)
    return OrderedDict([("CONF of 500 s's handshake at", late_conf), ("answers (t, what, answer)", [list(x) for x in W.seen]),
                        ("the INIT with the cookie of 110 s: its mac2 valid", ck["mac2 with the cookie of 110 s"]),
                        ("keys drawn (t, which, first byte)", [list(x) for x in W.draws])] + list(seen_at.items()))


def n72_c():
    W = n72_world(4)
    st = {}
    W.at(120.0, handshake_at(W, st, "H120"))
    W.sim.run(121.0)
    return OrderedDict([("keys drawn (t, which, first byte)", [list(x) for x in W.draws]),
                        ("the RESP's biscuit_no", st["no H120"]), ("bk then (current, previous: first byte, first_no)",
                                                                    bk_view(W.B))])


def n72():
    a1, a2 = n72_a(239.999), n72_a(240.0)
    assert a1["answers (t, what, answer)"][-1][2] == "0x06", a1                            # the ACK: opened, made
    assert a2["answers (t, what, answer)"][-1][2] == "dropped 4.5/2", a2                   # its key erased at 240 s
    b1, b2 = n72_b(599.0), n72_b(720.0)
    d = b1["keys drawn (t, which, first byte)"]
    assert [x[:2] for x in d[:8]] == [[500.0, "bk"], [500.0, "rk"]] * 4, b1                # four rotations at 500 s
    assert b1["keys at 500 s"][0][0] == "64" and b1["keys at 500 s"][1][0] == "63", b1    # made at 480 and 360 s
    assert b1["next rotation due"] == 600.0, b1
    ans = [x[2] for x in b1["answers (t, what, answer)"]]
    assert ans[2] == "dropped 4.5/2" and b1["the INIT with the cookie of 110 s: its mac2 valid"] is False, b1
    assert ans[-1] == "0x06" and b2["answers (t, what, answer)"][-1][2] == "dropped 4.5/2", (b1, b2)
    c = n72_c()
    assert c["keys drawn (t, which, first byte)"] == [[120.0, "bk", "61"], [120.0, "rk", "81"]], c
    assert c["bk then (current, previous: first byte, first_no)"][0] == ["61", c["the RESP's biscuit_no"]], c
    return OrderedDict([("(a) the CONF at 239.999 s", a1), ("(a) at 240 s", a2),
                        ("(b) no turn from 111 to 500 s; the CONF of 500 s at 599 s", b1), ("(b) at 720 s", b2),
                        ("(c) an INIT at exactly 120 s", c)])


# ================================================================================================== N73
class Stream:
    def __init__(self, data):
        self.data, self.pos = data, 0

    def take(self, n):
        assert self.pos + n <= len(self.data), "the stream ran out"
        v = self.data[self.pos:self.pos + n]
        self.pos += n
        return v


def streamed(m, s):
    """The machine m takes every random value from the stream s, in the order it draws (as the interop peer does)."""
    def draw_index_i(k):
        in_use, first = m.indexes_in_use(), None
        for _ in range(1 + INDEX_FURTHER_DRAWS):
            idx = s.take(4)
            first = first or idx
            if idx not in in_use:
                return idx, first
        return None, first
    m._draw_index_i = draw_index_i
    m._hs_inputs = lambda k: {"e_i": s.take(32), "kem_seed": s.take(64)}
    m._rand = lambda label, n: s.take(n)
    m.resp.rand = m._rand


def after_v1():
    sim = CK.Sim()
    CK.start_v1(sim)
    sim.run(1.0)
    return sim


def tail(start):
    return bytes((start + i) & 0xFF for i in range(200))


def n73_initiator(xs):
    sim = after_v1()
    A = sim.A
    X = A.current.local_index                  # the session A holds
    assert A.resp.index_in_use(X)
    Y = rep(0x7E, 4)
    s = Stream(X * xs + (Y if xs < 33 else b"") + tail(0x10))
    streamed(A, s)
    out = A.start_hs(2.0, "by hand (N73)")
    init = [p for _d, p in out if p[0] == T_INIT]
    took = s.pos
    if not init:
        return OrderedDict([("X", X.hex()), ("given", "X %d times, then other bytes" % xs), ("INIT sent", False),
                            ("bytes taken", took), ("alarms", [list(a) for a in A.resp.alarms] + [list(a) for a in getattr(A, "alarms", [])])])
    pkt = init[0]
    e_i = s.data[4 * (xs + 1):4 * (xs + 1) + 32]
    return OrderedDict([("X", X.hex()), ("given", "X, Y, then other bytes"), ("INIT sent", True),
                        ("its sender_index", pkt[4:8].hex()),
                        ("E_i made from the 32 bytes after Y", x25519_public(e_i) in pkt),
                        ("the ML-KEM key made from the 64 bytes after those",
                         A.hs.ek_i == KEM_keygen(s.data[4 * (xs + 1) + 32:4 * (xs + 1) + 96])[0]),
                        ("bytes taken", took)])


def n73_responder(xs):
    sim = after_v1()
    B = sim.B
    X = B.current.local_index
    assert B.resp.index_in_use(X)
    Y = rep(0x7D, 4)
    s = Stream(X * xs + (Y if xs < 33 else b"") + tail(0x30))
    streamed(B, s)
    inp = hs_inputs(41)
    ini = Initiator(suite=2, network_id=F.network_id, me=sim.A.me, S_r=B.me.S, e_i=inp["e_i"], kem_seed=inp["kem_seed"],
                    sender_index=inp["index_i"], roster_epoch=F.roster_epoch, roster_head=F.roster_head, lanes_offered=2)
    try:
        out = B.receive("INIT (N73)", ini.init_packet(), 2.0, src=F.src)
        verdict = "answered"
    except Drop as d:
        out, verdict = [], "dropped %s" % d.step
    took = s.pos
    if not out:
        return OrderedDict([("X", X.hex()), ("given", "X %d times, then other bytes" % xs), ("RESP sent", False),
                            ("verdict", verdict), ("bytes taken", took), ("alarms", [list(a) for a in B.resp.alarms])])
    pkt = out[0][1]
    e_r = s.data[4 * (xs + 1):4 * (xs + 1) + 32]
    return OrderedDict([("X", X.hex()), ("given", "X, Y, then other bytes"), ("RESP sent", True),
                        ("its sender_index", pkt[4:8].hex()),
                        ("E_r made from the 32 bytes after Y", x25519_public(e_r) in pkt),
                        ("bytes taken", took)])


def n73():
    a, b = n73_initiator(1), n73_responder(1)
    assert a["INIT sent"] and a["its sender_index"] == "7e7e7e7e" and a["E_i made from the 32 bytes after Y"], a
    assert a["the ML-KEM key made from the 64 bytes after those"] and a["bytes taken"] == 8 + 96, a
    assert b["RESP sent"] and b["its sender_index"] == "7d7d7d7d" and b["E_r made from the 32 bytes after Y"], b
    assert b["bytes taken"] == 8 + 64, b
    ci, cr = n73_initiator(33), n73_responder(33)
    assert not ci["INIT sent"] and ci["bytes taken"] == 33 * 4, ci
    assert not cr["RESP sent"] and cr["bytes taken"] == 33 * 4 and cr["verdict"].startswith("dropped 4/index"), cr
    return OrderedDict([("(a) an initiator", a), ("(b) a responder", b), ("(c) as an initiator", ci),
                        ("(c) as a responder", cr)])


# ================================================================================================== N74
def n74_run(done_at, hand, case):
    sim, A, B = J.join_sim()
    sim.lose = lambda t, frm, desc: frm == "B" and t > 0.6
    started = []
    orig = A.start_hs

    def start(now, reason, **kw):
        out = orig(now, reason, **kw)
        if A.hs is not None:
            started.append((now, reason, A.hs.join, A.hs.invite_id.hex(), A.hs.me.S.hex()[:16]))
        return out
    A.start_hs = start
    if done_at is not None:
        J.give(sim, hand, done_at, B, J.J_DONE, b"done", case=case)
    J.give(sim, hand, 1.0, A, J.J_HELLO, b"hello", case=case)
    sim.run(40.0)
    s1 = J.joins(A)[0]
    return OrderedDict([("handshakes started (t, why, a join handshake, invite_id, S_i)", [list(x) for x in started]),
                        ("the first join session erased at", J.erased_at(A, s1)),
                        ("J_DONE delivered at the joiner", A.join_done_delivered()),
                        ("DEAD_AFTER fired at the joiner at", [t for t, w in A.fired if w.startswith("DEAD_AFTER on")])])


def n74():
    hand = []
    a, b = n74_run(None, hand, "(a)"), n74_run(0.5, hand, "(b)")
    hs = a["handshakes started (t, why, a join handshake, invite_id, S_i)"]
    assert [x[0] for x in hs[:2]] == [0.0, 16.0] and hs[1][1] == "DEAD_AFTER" and hs[1][2] and hs[1][3:] == hs[0][3:], a
    assert a["the first join session erased at"] is None or a["the first join session erased at"] >= 16.0, a
    assert [x[0] for x in b["handshakes started (t, why, a join handshake, invite_id, S_i)"]] == [0.0], b
    assert b["J_DONE delivered at the joiner"] and b["DEAD_AFTER fired at the joiner at"] == [], b
    assert a["DEAD_AFTER fired at the joiner at"][:1] == [16.0], a
    return OrderedDict([("(a)", a), ("(b) a J_DONE delivered at 0.5 s", b)]), hand


def set_n71_n74():
    recs = [  # in this order: each runs as it always has
        OrderedDict([("id", "N71"), ("rows", "N71 (K5P draft 70; §8.4, §10)"), ("observed", n71())]),
        OrderedDict([("id", "N72"), ("rows", "N72 (K5P draft 70; §4.4, §4.6, §10)"), ("observed", n72())]),
        OrderedDict([("id", "N73"), ("rows", "N73 (K5P draft 70; §4 'unused locally', §10's draws)"), ("observed", n73())])]
    n74_observed, n74_hand = n74()
    return OrderedDict([
        ("id", "N71 to N74"), ("what", "K5P draft 70: timers, the key schedule, the draw order, a joiner's DEAD_AFTER"),
        ("setting", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("records", recs + [
            OrderedDict([("id", "N74"), ("rows", "N74 (K5P draft 70; §4.9, §5)"), (HG.KEY, n74_hand),
                         ("observed", n74_observed)]),
        ]),
    ])


SETS = [("n71-n74-timers", set_n71_n74)]


def n72_c_checked():
    c = n72_c()
    assert c["keys drawn (t, which, first byte)"] == [[120.0, "bk", "61"], [120.0, "rk", "81"]], c
    assert c["bk then (current, previous: first byte, first_no)"][0] == ["61", c["the RESP's biscuit_no"]], c
    return c
