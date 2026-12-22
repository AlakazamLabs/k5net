"""Job 86: the responder's bk and rk made anew every 120 s (K5P §4.4, §4.6, §13), on the clock of §10, past 240 s.

B is a responder under load (so every INIT needs a good mac2) on the clocked machine. Its keys: bk K0 and rk R0 at
its start (§10's 12... and 13...), then at 120 s K1 and R1, at 240 s K2 and R2 (given by hand, distinct). Each handshake
here is made by hand by A's identity at A's address (an Initiator driven by the record, its packets given to B's
machine directly), so the record sees exactly what B answers; B's own sessions and pair-key frames are not this
record's."""

from collections import OrderedDict

from . import clock as CK
from . import stated as ST
from . import fixtures as F
from .handshake import Initiator
from .scenarios import hs_inputs
from .wire import Drop, rep, T_COOKIE, T_RESP

def keys_bk():
    """K1, K2, K3: B's bk draws at 120, 240 (and 360) s, stated in the record."""
    return [ST.state("B's bk drawn at %d s, K%d (32 bytes)" % (120 * (k + 1), k + 1), rep(0x61 + k, 32)) for k in range(3)]


def keys_rk():
    """R1, R2, R3: B's rk draws at the same instants."""
    return [ST.state("B's rk drawn at %d s, R%d (32 bytes)" % (120 * (k + 1), k + 1), rep(0x71 + k, 32)) for k in range(3)]


class World:
    def __init__(self):
        self.sim = CK.Sim()
        self.A, self.B = self.sim.A, self.sim.B
        B = self.B
        B.resp.force_load = True                        # §4.6: under load, an INIT is answered only with a good mac2
        B.hold_pk = True
        bks, rks = keys_bk(), keys_rk()
        orig = B._rand

        def r(label, n):
            if label == "bk":
                return bks.pop(0)
            if label == "rk":
                return rks.pop(0)
            return orig(label, n)
        B._rand = r
        B.resp.rand = r
        self.k = 40
        self.seen = []                                  # (t, what, B's answer)

    def initiator(self):
        self.k += 1
        inp = hs_inputs(self.k)
        self.sim.hs_by_index[inp["index_i"]] = self.k
        return Initiator(suite=2, network_id=F.network_id, me=self.A.me, S_r=self.B.me.S, e_i=inp["e_i"],
                         kem_seed=inp["kem_seed"], sender_index=inp["index_i"], roster_epoch=F.roster_epoch,
                         roster_head=F.roster_head, lanes_offered=2)

    def give(self, what, pkt, t):
        try:
            out = self.B.receive(what, pkt, t, src=F.src)
            kinds = [{T_RESP: "RESP", T_COOKIE: "cookie reply"}.get(p[0], "0x%02x" % p[0]) for _d, p in out]
            answer = kinds[0] if kinds else "nothing"
        except Drop as d:
            out, answer = [], "dropped %s" % d.step
        self.seen.append((t, what, answer))
        return out, answer

    def at(self, t, fn):
        self.sim.at(t, "B", lambda now: (fn(now), [])[1])


def short_k(k):
    return None if k is None else k[:2].hex() + "..."


def short_bk(bk):
    return None if bk is None else [short_k(bk[0]), bk[1]]


def rotation():
    W = World()
    B = W.B
    cookies = {}
    held_conf = {}

    def get_cookie(name):
        def go(t):
            ini = W.initiator()
            out, answer = W.give("INIT without mac2 (%s)" % name, ini.init_packet(), t)
            assert answer == "cookie reply", (t, answer)
            cookies[name] = ini.on_cookie_reply(out[0][1])[1]
        return go

    def init_with(name):
        def go(t):
            W.give("INIT with mac2 under %s" % name, W.initiator().init_packet(cookies[name]), t)
        return go

    def handshake(name):
        """A RESP now; its CONF held, given later."""
        def go(t):
            ini = W.initiator()
            out, answer = W.give("INIT for %s (mac2 under c1)" % name, ini.init_packet(cookies["c1"]), t)
            assert answer == "RESP", (t, answer)
            _sess, held_conf[name] = ini.process_resp(out[0][1])
        return go

    def conf(name):
        def go(t):
            W.give("CONF of %s" % name, held_conf[name], t)
        return go

    # cookies: c0 under R0 at 10 s; c1 under R0 at 100 s (for the handshakes); c2 under R1 at 130 s
    W.at(10.0, get_cookie("c0"))
    W.at(100.0, get_cookie("c1"))
    for name in ("H1", "H2", "H3"):                     # three RESPs at 110 s, their biscuits under K0
        W.at(110.0, handshake(name))
    W.at(125.0, conf("H1"))                             # K0 is the previous bk: opens
    W.at(130.0, init_with("c0"))                        # R0 is the previous rk: mac2 good, a RESP
    W.at(130.0, get_cookie("c2"))
    W.at(230.0, init_with("c1"))                        # still R0 as previous: RESP (c1 is 130 s old at A's end; B
    #                                                     does not know a cookie's age, only its key)
    W.at(230.0, handshake("H4"))                        # a RESP under K1 (current since 120 s)
    W.at(239.0, conf("H2"))                             # K0 still the previous bk: opens
    W.at(239.0, init_with("c0"))                        # R0 still the previous rk: RESP
    W.at(240.0, conf("H3"))                             # K0 erased at 240 s: dropped
    W.at(240.0, init_with("c0"))                        # R0 erased: mac2 fails; under load, a cookie reply
    W.at(245.0, conf("H4"))                             # K1 is now the previous bk: opens
    W.at(250.0, init_with("c2"))                        # R1 is now the previous rk: RESP
    W.sim.run(260.0)
    seen = [(t, what, answer) for t, what, answer in W.seen]
    out = OrderedDict([
        ("B's keys made anew at (t, due)", [list(x) for x in B.key_rotations]),
        ("B's bk at the end (key, first_no) and previous", [short_bk(B.resp.bk), short_bk(B.resp.bk_prev)]),
        ("B's rk at the end, and previous", [short_k(B.resp.rk), short_k(B.resp.rk_prev)]),
        ("what B answered (t, what, answer)", [list(x) for x in seen]),
    ])
    want = [
        (10.0, "INIT without mac2 (c0)", "cookie reply"),
        (100.0, "INIT without mac2 (c1)", "cookie reply"),
        (110.0, "INIT for H1 (mac2 under c1)", "RESP"), (110.0, "INIT for H2 (mac2 under c1)", "RESP"),
        (110.0, "INIT for H3 (mac2 under c1)", "RESP"),
        (125.0, "CONF of H1", "0x06"),
        (130.0, "INIT with mac2 under c0", "RESP"),
        (130.0, "INIT without mac2 (c2)", "cookie reply"),
        (230.0, "INIT with mac2 under c1", "RESP"),
        (230.0, "INIT for H4 (mac2 under c1)", "RESP"),
        (239.0, "CONF of H2", "0x06"),
        (239.0, "INIT with mac2 under c0", "RESP"),
        (240.0, "CONF of H3", "dropped 4.5/2"),
        (240.0, "INIT with mac2 under c0", "cookie reply"),
        (245.0, "CONF of H4", "0x06"),
        (250.0, "INIT with mac2 under c2", "RESP"),
    ]
    assert seen == want, out
    # K5P draft 70 (§4.4, §10): a timer on the schedule from the start, made at 120 s exactly though nothing reaches B
    # between 110 and 125 s
    assert [list(x) for x in B.key_rotations] == [[120.0, 120.0], [240.0, 240.0]], out
    assert B.resp.bk_prev is not None and B.resp.bk_prev[1] == 4, out             # K1's first_no: the counter after the three RESPs at 110 s
    assert B.resp.rk == keys_rk()[1] and B.resp.rk_prev == keys_rk()[0] and B.resp.bk[0] == keys_bk()[1], out
    return OrderedDict([
        ("id", "bk and rk made anew (job 86)"),
        ("rows", "K5P §4.4 and §4.6 (a new bk and rk every 120 s; the one before valid 120 s more; older erased), §13"),
        ("input", "on the clock: B, a responder under load, keys K0 = 12... and R0 = 13... at its start, then made anew "
                  "at 120 s (K1 = 61..., R1 = 71...) and 240 s (K2 = 62..., R2 = 72...). Handshakes by hand from A's "
                  "identity and address: a cookie c0 (under R0) at 10 s and c1 (R0) at 100 s; three RESPs at 110 s (H1, "
                  "H2, H3, biscuits under K0) whose CONFs come at 125, 239 and 240 s; at 130 s an INIT with mac2 under c0, "
                  "and a cookie c2 (R1); at 230 s an INIT under c1 and a RESP H4 (K1), its CONF at 245 s; at 239 and 240 s "
                  "INITs under c0; at 250 s one under c2. Run to 260 s"),
        ("required", "the keys are made anew at 120 and 240 s, the schedule from B's start, as a timer of their own (K5P "
                     "draft 70: at 120 s though nothing reaches B between 110 and 125 s), and not otherwise. A CONF whose biscuit is under the "
                     "previous bk opens (H1 at 125 s, H2 at 239 s, H4 at 245 s); one under a bk made two rotations ago "
                     "is dropped at §4.5 step 2 (H3 at 240 s). An INIT with mac2 under the previous rk is answered with a "
                     "RESP (c0 at 130 and 239 s, c1 at 230 s, c2 at 250 s); under an rk made two rotations ago its mac2 "
                     "fails and, under load, it gets a cookie reply (c0 at 240 s)"),
        ("observed", out),
    ])


def set_rotation():
    return OrderedDict([("id", "bk and rk made anew"), ("what", "job 86: the responder's bk and rk every 120 s, past 240 s"),
                        ("records", [rotation()])])


SETS = [("bk-rk-rotation", set_rotation)]
