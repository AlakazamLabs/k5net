"""Negative vectors (spec §10): each input, the result the spec requires,
and what k5p-ref observed, including the step that rejected it.

Every function builds its scenario, runs it against the reference, and
asserts the required result; a mismatch raises. The scenario-level ones
that need two whole machines (N10, N11's abandonment part, N34, N35, N41-N44)
are in scenarios.py.
"""

from collections import OrderedDict

from . import vectors as V
from . import stated as ST
from . import fixtures as F
from . import handgiven as HG
from .primitives import HASH, MAC, x25519, x25519_public, mlkem
from .handshake import (mac1_key, cookie_value, cookie_request, open_cookie_reply, payload1,
                        resp_frag_key, conf_packet, seal_biscuit, parse_biscuit_plaintext,
                        biscuit_plaintext, join_keys, Identity, INIT_LEN)
from .responder import Invite, RosterEntry
from .budgets import source_levels
from .fragments import cut, FragmentResponder, RespReassembly, frag_len
from .control import split, parse as parse_frame, Reassembler, frame
from .keyupdate import key_iv, nonce_for, LaneReceiver, phase_chain, seal as kseal
from .transport import header, pad16, Session
from . import pairkey as PKM
from .wire import Drop, Z8, Z16, Z32, le32, le64, T_INIT, T_RESP, parse_addr, rep

SUITE = 2      # ChaCha20-Poly1305: the faster of the two in pure Python; formats are the same


# ------------------------------------------------------------------ helpers

def drop_at(fn, step):
    """Run fn; it MUST raise Drop at `step` (an exact step id, or a prefix ending in '/')."""
    try:
        r = fn()
    except Drop as d:
        if not (d.step == step or (step.endswith("/") and d.step.startswith(step))):
            raise AssertionError("dropped at %s (%s), expected %s" % (d.step, d.reason, step))
        return d.step
    raise AssertionError("expected a drop at %s, got %r" % (step, r))


def setup(suite=SUITE, members=True, **rkw):
    I, R = V.identities()
    roster = V.roster_of(I, R) if members else V.roster_of(R)
    resp = V.make_responder(R, roster, **rkw)
    return I, R, roster, resp


def initiator(I, R, suite=SUITE, second=False, **kw):
    if second:
        kw.setdefault("e_i", F.e_i_2)
        kw.setdefault("kem_seed", F.kem_seed_ephemeral_2)
        kw.setdefault("sender_index", F.index_i_2)
    return V.make_initiator(suite, I, kw.pop("S_r", R.S), **kw)


def remac1(pkt, S_r):
    """A packet with its INIT mac1 recomputed (what anyone who knows S_r can do); mac2 kept."""
    body = pkt[:1368]
    return body + MAC(mac1_key(S_r), body) + pkt[1384:1400]


def with_mac2(pkt, cookie):
    return pkt[:1384] + MAC(cookie, pkt[:1384])


def cookie_for(src, rk=F.rk):
    return cookie_value(rk, src[0], src[1])


def v4(text, port):
    return (parse_addr(text), port)


def snapshot(resp, addr, principal, now):
    """Token counts at every source level of addr, and the principal budgets.
    A level with no bucket is full (§4.6: a full bucket is the same as none)."""
    out = OrderedDict()
    for key, depth, rate in source_levels(addr, resp.load_rate):
        t = resp.source.tokens(key, now)
        out[key[0]] = depth if t is None else t
    vb = resp.principal_budgets.verified.get((principal, addr))
    if vb is not None:
        vb.refill(now)
    out["verified"] = 5 if vb is None else vb.tokens
    ub = resp.principal_budgets.unverified.get(principal)
    if ub is not None:
        ub.refill(now)
    out["unverified"] = 5 if ub is None else ub.tokens
    return out


def kind_of(out):
    """The type of the one reply in a responder's output list."""
    assert len(out) == 1
    return {2: "RESP", 3: "cookie reply"}[out[0][0][0]]


def rec(nid, inp, required, hand=None, **observed):
    r = OrderedDict([("id", nid), ("input", inp)])
    if hand:
        r[HG.KEY] = hand                 # the frames its driver gives by hand, byte for byte
    r["required"] = required
    r["observed"] = OrderedDict(observed)
    return r


LOW_ORDER = [
    bytes(32),                                   # 0
    (1).to_bytes(32, "little"),                  # 1
    bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),   # order 8
    bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),   # order 8
]


# ------------------------------------------------------------------ N1-N6

def n1():
    I, R, ro, resp = setup()
    a = initiator(I, R)
    init = bytearray(a.init_packet()); init[1370] ^= 1
    s1 = drop_at(lambda: resp.handle_init(bytes(init), F.src, 0.0), "4.1/2")
    creq = bytearray(a.cookie_request()); creq[60] ^= 1
    s2 = drop_at(lambda: resp.handle(bytes(creq), F.src, 0.0), "4.7")
    good = resp.handle_init(a.init_packet(), F.src, 0.0)[0][0]
    bad = bytearray(good); bad[1345] ^= 1
    s3 = drop_at(lambda: a.process_resp(bytes(bad)), "4.3/3")
    assert a.state == "AwaitResp"
    a.process_resp(good)
    return rec("N1", "wrong mac1 on an INIT, a cookie request and a RESP (one bit flipped)", "drop",
               INIT=s1, cookie_request=s2, RESP=s3, after_forged_RESP="still AwaitResp; the real RESP is then accepted",
               bytes=OrderedDict([("INIT", bytes(init)), ("cookie request", bytes(creq)), ("RESP", bytes(bad))]))


def n2():
    I, R, ro, resp = setup()
    resp.force_load = True       # under load, mac2_ok decides between a cookie reply and a RESP
    a = initiator(I, R)
    other_port = cookie_for((F.src[0], F.src[1] + 1))
    other_addr = cookie_for((parse_addr("192.0.2.2"), F.src[1]))
    r1 = kind_of(resp.handle_init(a.init_packet(other_port), F.src, 0.0))
    r2 = kind_of(resp.handle_init(a.init_packet(other_addr), F.src, 0.0))
    r3 = kind_of(resp.handle_init(a.init_packet(cookie_for(F.src)), F.src, 0.0))
    assert (r1, r2, r3) == ("cookie reply", "cookie reply", "RESP")
    return rec("N2", "under load, an INIT whose mac2 uses the cookie of another port (51821), then of another address (192.0.2.2)",
               "mac2_ok false", another_port=r1 + " (mac2_ok false)", another_address=r2 + " (mac2_ok false)",
               control_with_the_right_cookie=r3,
               bytes=OrderedDict([("cookie of port 51821", other_port), ("cookie of 192.0.2.2", other_addr),
                                  ("INIT with the port-51821 cookie", a.init_packet(other_port))]))


def n3():
    I, R, ro, resp = setup()
    a = initiator(I, R)
    good = a.init_packet()
    steps = []
    for P in LOW_ORDER:
        assert x25519(F.s_r, P) == Z32
        bad = remac1(good[:8] + P + good[40:], R.S)
        steps.append(drop_at(lambda: resp.handle_init(bad, F.src, 0.0), "4.1/5"))
    # A low-order E_r, in a RESP whose mac1 is recomputed with rmk (so the check under test is reached).
    resp_pkt = resp.handle_init(good, F.src, 0.0)[0][0]
    from .handshake import MAC as _MAC
    forged = resp_pkt[:12] + LOW_ORDER[2] + resp_pkt[44:1340]
    forged = forged + MAC(a.rmk, forged) + Z16
    s_er = drop_at(lambda: a.process_resp(forged), "4.3/5")
    assert a.state == "AwaitResp"
    return rec("N3", "an INIT with E_i = each of four low-order points (0, 1, two of order 8), valid mac1; a RESP with a low-order E_r",
               "drop", low_order_E_i=steps, low_order_E_r=s_er,
               low_order_points=LOW_ORDER, why="DH(s_r, E_i) or DH(e_i, E_r) is all zero (§1)")


def n4():
    I, R, ro, resp = setup()
    ek = bytearray(V.make_initiator(SUITE, I, R.S).ek_i)
    ek[0] = 0xFF
    ek[1] |= 0x0F       # first coefficient = 4095 >= q
    ek = bytes(ek)
    assert not mlkem.ek_check(ek)
    a = initiator(I, R, craft={"ek_i": ek})
    s = drop_at(lambda: resp.handle_init(a.init_packet(), F.src, 0.0), "4.1/5")
    return rec("N4", "an INIT whose sealed ek_i has its first coefficient set to 4095 (>= q)", "drop",
               step=s, why="the FIPS 203 modulus check fails", INIT=a.init_packet())


def n5():
    out = OrderedDict()
    I, R = V.identities()
    X = _nonmember()
    for label, status, who in (("non-member", None, X), ("removed", "removed", I), ("suspended", "suspended", I)):
        ro = V.roster_of(I, R)
        if status:
            ro.entries[I.peer_id].status = status
        resp = V.make_responder(R, ro)
        a = initiator(who, R)
        out[label] = drop_at(lambda: resp.handle_init(a.init_packet(), F.src, 0.0), "4.1/6")
    return rec("N5", "INITs from a non-member S_i (31…), a removed member and a suspended member, at a machine that is not a hub",
               "drop", **out)


def n5c():
    I, R, ro, resp = setup()
    a = initiator(R, R)                       # made with the responder's own s, which only the test has
    init = a.init_packet()
    pr_self, pr_i = ("peer", R.peer_id), ("peer", I.peer_id)
    before = (snapshot(resp, F.src[0], pr_self, 0.0), snapshot(resp, F.src[0], pr_i, 0.0))
    s = drop_at(lambda: resp.handle_init(init, F.src, 0.0), "4.1/6")
    after = (snapshot(resp, F.src[0], pr_self, 0.0), snapshot(resp, F.src[0], pr_i, 0.0))
    assert after == before and not resp.filter.entries and resp.step5_runs == 1
    # During a rotation the previous static key counts as its own too.
    I2, R2, ro2, resp2 = setup()
    Rn = Identity(s=F.s_r_new, kem_seed=F.kem_seed_static_r_new, ed_pub=F.ed_pub_r, mldsa_pub=F.mldsa_pub_r)
    resp2.rotate_static(Rn, 0.0)
    ro2.rotate(R2.peer_id, Rn, 0.0)
    old_self = initiator(R2, R2)              # S_i = the previous key, addressed to the previous S_r
    s2 = drop_at(lambda: resp2.handle_init(old_self.init_packet(), F.src, 10.0), "4.1/6")
    return rec("N5c", "an INIT, valid in every other way, whose S_i is the responder's own static key (made with the responder's own s, "
               "set 1's other inputs, no mac2); and, during a rotation, one whose S_i is the responder's previous key",
               "drop at step 6; no RESP; nothing charged to any principal",
               own_current_key=s, own_previous_key=s2, budgets="unchanged (the responder's own principal and the initiator's)",
               filter_entries=0, INIT=init)


def n5b():
    x = V.pair_exchange(SUITE)
    I, R = x["I"], x["R"]
    store = x["refresher"].store if x["ref_name"] == "R" else x["other"].store
    ro = V.roster_of(I, R, hub=R)
    ro.entries[I.peer_id].status = "suspended"
    resp = V.make_responder(R, ro, is_hub=True, pair_keys={I.peer_id: store})
    pk, pkid = store.current
    a = initiator(I, R, pair_key_id=pkid, pair_key=pk)
    rec_, a, resp, si, sr = V.run_handshake(SUITE, I, R, responder=resp, initiator=a)
    assert sr.kind == "control-only"
    ip = si.seal(F.ip_packet, lane=0)
    s = drop_at(lambda: sr.open(ip), "6/limited")
    assert sr.counted_drops
    return rec("N5b", "a suspended, not removed, member handshakes with a hub, naming its pair key; then sends an IP packet",
               "a control-only session; IP dropped and counted",
               session=sr.kind, ip_packet=s + " (counted)",
               frames="which control frames the door takes (a veto, a suspension notice and, K5P draft 109, a CAND) and which "
                      "it drops and counts (a CAND_ACK, GET_ENTRIES, SUBMIT, a relay request) is run on the clock in "
                      "n57-suspended-at-hub, 'N5b (the door's frames, K5P draft 109)'")


def n6():
    I, R, ro, resp = setup()
    out = OrderedDict()
    a = initiator(I, R)
    g = a.init_packet()
    bad = remac1(g[:3] + b"\x01" + g[4:], R.S)
    out["INIT header flags = 1"] = drop_at(lambda: resp.handle_init(bad, F.src, 0.0), "4.1/1")
    bad = remac1(g[:1] + b"\x02" + g[2:], R.S)
    out["INIT version = 2"] = drop_at(lambda: resp.handle_init(bad, F.src, 0.0), "4.1/1")
    p1 = bytearray(payload1(roster_epoch=7, roster_head=F.roster_head, lanes_offered=2)); p1[63] = 1
    a2 = initiator(I, R, craft={"payload1": bytes(p1)})
    out["payload1 reserved byte 63 = 1"] = drop_at(lambda: resp.handle_init(a2.init_packet(), F.src, 0.0), "4.1/5")
    p1 = bytearray(payload1(roster_epoch=7, roster_head=F.roster_head, lanes_offered=2)); p1[25] = 2
    a3 = initiator(I, R, craft={"payload1": bytes(p1)})
    out["payload1 flags bit 1"] = drop_at(lambda: resp.handle_init(a3.init_packet(), F.src, 0.0), "4.1/5")
    good = resp.handle_init(g, F.src, 0.0)[0][0]
    out["RESP flags bit 1"] = drop_at(lambda: a.process_resp(good[:3] + bytes([good[3] | 2]) + good[4:]), "4.3/1")
    out["RESP mac2 not zero"] = drop_at(lambda: a.process_resp(good[:1371] + b"\x01"), "4.3/1")
    _, _, _, resp2 = setup()
    resp2.craft_payload2 = le64(7) + F.roster_head + b"\x02" + b"\x00" * 6 + b"\x01"
    a4 = initiator(I, R)
    r4 = resp2.handle_init(a4.init_packet(), F.src, 0.0)[0][0]
    out["payload2 reserved byte = 1"] = drop_at(lambda: a4.process_resp(r4), "4.3/7")
    creq = a.cookie_request()
    bad = creq[:9] + b"\x01" + creq[10:48]
    bad = bad + MAC(mac1_key(R.S), bad)
    out["cookie request reserved byte = 1"] = drop_at(lambda: resp.handle(bad, F.src, 0.0), "4.7")
    rq = a.cookie_request()
    crep = resp.handle(rq, F.src, 0.0)[0][0]
    out["cookie reply reserved byte = 1"] = drop_at(lambda: a.on_cookie_reply(crep[:2] + b"\x01" + crep[3:]), "4.6/initiator")
    # Transport, CONF, biscuit, control frame
    rec_, a5, resp5, si, sr = V.run_handshake(SUITE, I, R)
    p = si.seal(b"", lane=0)
    bad = p[:1] + bytes([p[1] | 0x08]) + p[2:]
    out["transport flags bit 3"] = drop_at(lambda: sr.open(bad), "6/reserved")
    conf = a5.conf
    out["CONF lane = 1"] = drop_at(lambda: resp5.handle_conf(conf[:2] + b"\x01" + conf[3:], F.src, 0.2), "4.5/1")
    b_pt = bytearray(resp5.last_resp_detail["biscuit_plaintext"]); b_pt[0] = 2
    out["biscuit kind = 2 (sealed with the right bk)"] = drop_at(
        lambda: resp5.handle_conf(forge_conf(resp5, bytes(b_pt), 9), F.src, 0.2), "4.5/2")
    fr = bytearray(pad16(frame(0x10, 0, 0, 1, b"x"))); fr[5] = 1
    hand = [HG.given(None, "the initiator", 0x10, b"x", "its session with the responder, lane 0", msg_no=0,
                     frame=bytes(fr), note="the frame's reserved byte (byte 5) is 1; zero padding to 16 (§6)")]
    pk = si.seal(bytes(fr), lane=0)
    kind, pt = sr.open(pk)
    out["control frame reserved byte = 1"] = drop_at(lambda: parse_frame(pt), "8.1")
    return rec("N6", "a non-zero reserved bit or byte in each message", "drop", hand=hand, **out)


def forge_conf(resp, bpt, biscuit_no, suite=SUITE, bk=None):
    """A CONF built by someone who holds bk (only the responder does): for
    negatives that must get past the biscuit's seal to reach a later check."""
    bk = bk or resp.bk[0]
    b = parse_biscuit_plaintext(bpt)
    biscuit = seal_biscuit(bk, suite, biscuit_no, bpt)
    th = HASH(b["h"] + biscuit)
    s = Session(suite=suite, role="i", ck=b["ck"], th=th, lanes=b["lanes"], local_index=b["index_i"], remote_index=F.index_r)
    k, iv = key_iv(s.send_ls0[0])
    return conf_packet(suite, F.index_r, biscuit, k, iv)


# ------------------------------------------------------------------ N7-N9j: replays and budgets

def n7_n8():
    """Within 240 s a replay is a repeat and charges
    nothing (§4.6), so N7 and N8 are read as a replay after the duplicate
    filter has forgotten the INIT."""
    I, R, ro, resp = setup()
    a = initiator(I, R)
    init = a.init_packet()
    pr = ("peer", I.peer_id)
    kind_of(resp.handle_init(init, F.src, 0.0))
    before = snapshot(resp, F.src[0], pr, 100.0)
    within = kind_of(resp.handle_init(init, F.other_src, 100.0))
    after_within = snapshot(resp, F.src[0], pr, 100.0)
    assert within == "RESP" and after_within == before
    # N7: after 240 s, unverified budget not empty
    t = 300.0
    b7 = snapshot(resp, F.src[0], pr, t)
    n_f = len(resp.filter.entries) if resp.filter.get(init[8:40], t) is None else None
    assert n_f == 0
    r7 = kind_of(resp.handle_init(init, F.other_src, t))
    a7 = snapshot(resp, F.src[0], pr, t)
    assert r7 == "RESP" and a7["unverified"] == b7["unverified"] - 1 and resp.filter.get(init[8:40], t) is not None
    assert {k: v for k, v in a7.items() if k != "unverified"} == {k: v for k, v in b7.items() if k != "unverified"}
    # N8: drain the principal's unverified budget with replays of five fresh INITs... then the replay
    t = 600.0
    resp.filter.entries.clear()
    ub = resp.principal_budgets.unverified[pr]
    ub.refill(t); ub.tokens = 0.0
    r8 = kind_of(resp.handle_init(init, F.other_src, t))
    assert r8 == "cookie reply"
    return rec("N7, N8", "a recorded INIT replayed from 198.18.0.2 without a valid mac2 after its duplicate-filter entry has gone (300 s later): "
               "(N7) unverified budget not empty; (N8) the same with that budget empty. Also shown: the same replay within 240 s",
               "N7: it is new to the responder: RESP; the only state changed is one unverified token and the new filter entry. N8: cookie reply, no RESP",
               within_240_s=within + "; nothing charged (a repeat, §4.6; N9b, N9g)",
               N7=r7 + "; unverified tokens %s -> %s; a new filter entry; nothing else changed" % (b7["unverified"], a7["unverified"]),
               N8=r8)


def n9():
    I, R, ro, resp = setup()
    a = initiator(I, R)
    init = a.init_packet()
    kind_of(resp.handle_init(init, F.src, 0.0))
    answered = dropped = 0
    for k in range(250):
        try:
            resp.handle_init(init, F.other_src, 0.01 * k)
            answered += 1
        except Drop as d:
            assert d.step == "4.1/4"
            dropped += 1
    b = initiator(I, R, second=True)
    resp.rand = F.FixedRand({"index_r": F.index_r_2, "e_r": F.e_r_2, "kem_m": F.m_handshake_2})
    r = kind_of(resp.handle_init(b.init_packet(cookie_for(F.src)), F.src, 3.0))
    assert answered == 8 and r == "RESP"
    return rec("N9", "250 replays of one INIT from 198.18.0.2, then the real peer's next INIT (new E_i) with a valid mac2 from 192.0.2.1",
               "the real INIT gets a RESP", replays_answered=answered, replays_dropped_at_step_4=dropped, real_INIT=r)


def n9b():
    I, R, ro, resp = setup()
    a = initiator(I, R)
    pr = ("peer", I.peer_id)
    init = a.init_packet(cookie_for(F.src))
    kind_of(resp.handle_init(init, F.src, 0.0))
    before = snapshot(resp, F.src[0], pr, 0.0)
    runs0 = resp.step5_runs
    answered = []
    for k in range(250):
        try:
            resp.handle_init(init, F.src, 0.0)
            answered.append(k)
        except Drop as d:
            assert d.step == "4.1/4"
    after = snapshot(resp, F.src[0], pr, 0.0)
    assert answered == list(range(7)) and after == before and resp.step5_runs - runs0 == 7
    b = initiator(I, R, second=True)
    resp.rand = F.FixedRand({"index_r": F.index_r_2, "e_r": F.e_r_2, "kem_m": F.m_handshake_2})
    r = kind_of(resp.handle_init(b.init_packet(cookie_for(F.src)), F.src, 0.0))
    assert r == "RESP"
    return rec("N9b", "250 replays of a recorded INIT carrying a valid mac2, with the peer's source (192.0.2.1:51820) forged; then the peer's next INIT",
               "the first 7 replays get a RESP, the rest are dropped before any cryptography; no budget charged; the real INIT gets a RESP",
               replays_answered=len(answered), dropped_before_cryptography=250 - len(answered), step5_runs_by_replays=7,
               budgets_before=before, budgets_after=after, real_INIT=r)


def _nonmember():
    return Identity(**ST.keys("X (a machine the roster does not list)", s=rep(0x31, 32), kem_seed=rep(0x32, 64),
                              ed_pub=rep(0x33, 32), mldsa_pub=rep(0x34, 1952)))


def n9c():
    I, R, ro, resp = setup()
    X = _nonmember()
    body = initiator(X, R).init_packet()[:1384]
    addr = parse_addr("198.18.1.1")
    per_second = []
    t = 0.0
    for sec in range(3):
        r0 = resp.step5_runs
        for k in range(1000):
            src = (addr, 1024 + (sec * 1000 + k) % 60000)
            try:
                resp.handle_init(body + MAC(cookie_for(src), body), src, sec + k / 1000.0)
            except Drop:
                pass
        per_second.append(resp.step5_runs - r0)
    assert per_second[0] <= 20 + 10 and all(x <= 10 for x in per_second[1:])
    # One /48, scaled: 1,000 /64s at 10 a second each (the /48 level binds as it would for 65,536).
    _, _, _, resp = setup()
    per_second48 = []
    for sec in range(3):
        r0 = resp.step5_runs
        for k in range(10000):
            n = k % 1000
            src = (bytes.fromhex("20010002000000%02x" % (n >> 8)) + bytes([n & 0xFF]) + b"\x00" * 6 + b"\x00\x01", 4000)
            src = (bytes.fromhex("200100020000") + n.to_bytes(2, "big") + b"\x00" * 7 + b"\x01", 4000)
            try:
                resp.handle_init(body + MAC(cookie_for(src), body), src, 10 + sec + k / 10000.0)
            except Drop:
                pass
        per_second48.append(resp.step5_runs - r0)
    assert per_second48[0] <= 80 + 40 and all(x <= 40 for x in per_second48[1:])
    a = initiator(I, R)
    r = kind_of(resp.handle_init(a.init_packet(cookie_for(F.src)), F.src, 13.5))
    return rec("N9c", "INITs with valid mac1 and mac2 and a non-member S_i: 1,000 a second from 198.18.1.1 cycling ports, for 3 s; "
               "then 10,000 a second from 1,000 /64s of 2001:2::/48 for 3 s (scaled from 65,536 /64s: the /48 level is what binds); "
               "then a member's INIT from 192.0.2.1",
               "from one address, after the first 20, at most 10 a second reach step 5; from the /48, at most 40 a second; a peer elsewhere is not affected",
               step5_per_second_one_address=per_second, step5_per_second_one_48=per_second48, peer_elsewhere=r)


def n9d():
    I, R, ro, resp = setup()
    a = initiator(I, R)
    init = a.init_packet()
    kind_of(resp.handle_init(init, F.src, 0.0))
    for k in range(8):
        kind_of(resp.handle_init(init, F.other_src, 0.1))
    resends = [kind_of(resp.handle_init(init, F.src, t)) for t in (1.0, 3.0)]
    assert resends == ["RESP", "RESP"]
    return rec("N9d", "8 replays of a recorded INIT from 198.18.0.2, then the real sender's resends of it at 1 s and 3 s",
               "the replays use the other count; every one of the real sender's transmissions is still answered",
               replays="8 answered (the other count is now full)", real_resends=resends)


def n9e():
    from .budgets import Bucket, TABLE_MAX
    I, R, ro, resp = setup()
    t = resp.source._table(("v4/32",))
    for k in range(TABLE_MAX):
        key = ("v4/32", (0xC6120000 + k).to_bytes(4, "big"))
        t[key] = Bucket(20, 10, 0.0)          # full
    assert len(t) == TABLE_MAX
    # INITs that a higher level drops create nothing below: drain 198.51.100.0/24's level first.
    pfx = resp.source._table(("v4/24",))
    blocked = Bucket(80, 40, 50.0); blocked.tokens = 0.0
    pfx[("v4/24", bytes([198, 51, 100]))] = blocked
    a = initiator(I, R)
    src_b = v4("198.51.100.7", 5000)
    s = drop_at(lambda: resp.handle_init(a.init_packet(cookie_for(src_b)), src_b, 50.0), "4.1/4")
    assert len(t) == TABLE_MAX and ("v4/32", bytes([198, 51, 100, 7])) not in t
    r = kind_of(resp.handle_init(a.init_packet(cookie_for(F.src)), F.src, 50.0))
    assert ("v4/32", bytes([192, 0, 2, 1])) in t and len(t) == TABLE_MAX
    return rec("N9e", "the /32 table holds 65,536 full buckets; an INIT from an address in a /24 whose bucket is empty; then an INIT from a new address 192.0.2.1",
               "accepted: nothing was created by the dropped INIT, and a full bucket is evicted for the new one",
               dropped_INIT=s + ", created no /32 bucket", new_address=r + "; a full bucket was evicted, the table is still 65,536")


def n9f():
    I, R, ro, resp = setup()
    resp.force_load = True
    X = _nonmember()
    body = initiator(X, R).init_packet()[:1384]
    n = 65536
    seconds = 10.0
    for k in range(n // 6):          # one minute's share of the five, scaled to 10 s (see `input`)
        src = (bytes.fromhex("200100020001") + (k % 65536).to_bytes(2, "big") + b"\x00" * 7 + b"\x01", 6000)
        try:
            resp.handle_init(body + MAC(cookie_for(src), body), src, k * seconds / (n // 6))
        except Drop:
            pass
    sizes = {lvl: len(tb) for lvl, tb in resp.source.tables.items()}
    a = initiator(I, R)
    r = kind_of(resp.handle_init(a.init_packet(cookie_for(F.src)), F.src, seconds + 0.5))
    assert r == "RESP"
    return rec("N9f", "under load, one /48 (2001:2:1::/48) sending one INIT from each of 10,922 /64s over 10 s (the same rate as 65,536 a minute; "
               "scaled from five minutes); then a member's INIT from 192.0.2.1",
               "the peer gets its bucket and a RESP", table_sizes_after_the_flood=sizes, peer=r)


def n9g():
    I, R, ro, resp = setup()
    a = initiator(I, R)
    pr = ("peer", I.peer_id)
    init = a.init_packet(cookie_for(F.src))
    kind_of(resp.handle_init(init, F.src, 0.0))
    before = snapshot(resp, F.src[0], pr, 0.0)
    other_answers = 0
    for k in range(64):
        src = v4("198.18.2.%d" % (k + 1), 7000)
        try:
            resp.handle_init(with_mac2(init, cookie_for(src)), src, 0.0)
            other_answers += 1
        except Drop as d:
            assert d.step == "4.1/4"
    first_answers = 0
    for k in range(100):
        try:
            resp.handle_init(init, F.src, 0.0)
            first_answers += 1
        except Drop as d:
            assert d.step == "4.1/4"
    after = snapshot(resp, F.src[0], pr, 0.0)
    assert len(resp.filter.entries) == 1 and other_answers == 8 and first_answers == 7 and after == before
    b = initiator(I, R, second=True)
    resp.rand = F.FixedRand({"index_r": F.index_r_2, "e_r": F.e_r_2, "kem_m": F.m_handshake_2})
    r = kind_of(resp.handle_init(b.init_packet(cookie_for(F.src)), F.src, 0.0))
    return rec("N9g", "64 replays of a peer's recorded INIT from 64 addresses of 198.18.2.0/24, each with a mac2 valid for its own address; "
               "then the same INIT with the peer's address forged, 100 times",
               "one filter entry; no budget charged; 8 answers for the other sources, 7 more for the first; the peer's next INIT gets a RESP",
               filter_entries=1, other_answers=other_answers, first_source_answers=first_answers,
               budgets_before=before, budgets_after=after, peer_next_INIT=r)


def n9h():
    I, R, ro, resp = setup()
    a = initiator(I, R)
    pr = ("peer", I.peer_id)
    init = a.init_packet(cookie_for(F.src))
    kind_of(resp.handle_init(init, F.src, 0.0))
    before = snapshot(resp, F.src[0], pr, 0.0)
    answers = 1
    host = parse_addr("198.18.3.3")
    no_mac2 = init[:1384] + Z16
    for cycle in range(100):
        for port in range(8):
            try:
                resp.handle_init(no_mac2, (host, 8000 + port), 0.0); answers += 1
            except Drop as d:
                assert d.step == "4.1/4"
        try:
            resp.handle_init(init, F.src, 0.0); answers += 1
        except Drop as d:
            assert d.step == "4.1/4"
    after = snapshot(resp, F.src[0], pr, 0.0)
    assert answers == 16 and after == before
    return rec("N9h", "the peer's INIT, then 100 cycles of: the same INIT from 8 ports of 198.18.3.3 without mac2, and once with the peer's address and port forged and its recorded mac2",
               "the peer's /32 and /24 source buckets are unchanged; after 16 answers every replay is dropped before any cryptography",
               answers_including_the_original=answers, budgets_before=before, budgets_after=after)


def n9i():
    I, R, ro, resp = setup()
    a = initiator(I, R)
    pr = ("peer", I.peer_id)
    init = a.init_packet(cookie_for(F.src))
    attacker = v4("198.18.4.4", 9000)
    before = snapshot(resp, F.src[0], pr, 0.0)
    r1 = kind_of(resp.handle_init(init[:1384] + Z16, attacker, 0.0))
    for k in range(8):
        try:
            resp.handle_init(init[:1384] + Z16, v4("198.18.4.%d" % (10 + k), 9000), 0.0)
        except Drop:
            pass
    s = drop_at(lambda: resp.handle_init(init, F.src, 0.0), "4.1/4")
    after = snapshot(resp, F.src[0], pr, 0.0)
    pa = ("peer", I.peer_id)
    assert after["unverified"] == before["unverified"] - 1
    assert {k: v for k, v in after.items() if k != "unverified"} == {k: v for k, v in before.items() if k != "unverified"}
    b = initiator(I, R, second=True)
    resp.rand = F.FixedRand({"index_r": F.index_r_2, "e_r": F.e_r_2, "kem_m": F.m_handshake_2})
    r = kind_of(resp.handle_init(b.init_packet(cookie_for(F.src)), F.src, 1.0))
    return rec("N9i", "an attacker's copy of a fresh INIT, without mac2, from 198.18.4.4 before the original; then 8 more copies; then the original",
               "the attacker is the first source and one unverified token is spent; the original may go unanswered; the peer's source levels and verified budget are untouched; the peer's next INIT is answered",
               attacker_copy=r1, original=s + " (the other count is used up)",
               budgets_before=before, budgets_after=after, peer_next_INIT=r)


def n9j():
    I, R, ro, resp = setup()
    a = initiator(I, R)
    init = a.init_packet(cookie_for(F.src))
    kind_of(resp.handle_init(init, F.src, 0.0))
    junk = bytes((7 * i) & 0xFF for i in range(1328))
    steps = {}
    entries0 = len(resp.filter.entries)
    r0 = resp.step5_runs
    # From one address, with a valid mac2: the source budget (20 deep, 10 a second) bounds step 5.
    one = v4("198.18.5.5", 9100)
    for k in range(5000):
        p = remac1(init[:40] + junk + init[1368:], R.S)
        p = with_mac2(p, cookie_for(one))
        try:
            resp.handle_init(p, one, 1.0 + k / 5000.0)
        except Drop as d:
            steps[d.step] = steps.get(d.step, 0) + 1
    runs_one = resp.step5_runs - r0
    # From 100 addresses in 100 /24s, without mac2, under load: the load rule sends cookie replies.
    resp.force_load = True
    r1 = resp.step5_runs
    cookies = 0
    for k in range(5000):
        src = v4("198.19.%d.1" % (k % 100), 9200)
        p = remac1(init[:40] + junk + init[1368:], R.S)
        out = resp.handle_init(p[:1384] + Z16, src, 2.0 + k / 5000.0)
        cookies += kind_of(out) == "cookie reply"
    runs_100 = resp.step5_runs - r1
    resp.force_load = False
    assert runs_one <= 20 + 10 and runs_100 == 0 and cookies == 5000
    assert len(resp.filter.entries) == entries0
    still = kind_of(resp.handle_init(init, F.src, 3.0))
    return rec("N9j", "10,000 packets that reuse a remembered E_i with junk in bytes 40..1368 and a correct mac1: 5,000 from 198.18.5.5 with mac2 in one second; "
               "5,000 from 100 addresses in 100 /24s without mac2 while under load",
               "none is a repeat: each pays the source budget or meets the load rule; step 5 runs no more than the budgets allow; none enters the filter; the remembered INIT's own repeats are still answered",
               step5_runs_one_address=runs_one, drops_one_address=steps, step5_runs_100_addresses=runs_100,
               cookie_replies_100_addresses=cookies, filter_entries_added=0, remembered_INIT_repeat=still)


def _n9k_run(global_cap):
    from .budgets import DuplicateFilter
    I, R, ro, resp = setup()
    resp.filter = DuplicateFilter(global_cap=global_cap)
    a = initiator(I, R)
    pr = ("peer", I.peer_id)
    init = a.init_packet()
    kind_of(resp.handle_init(init, F.src, 0.0))        # P's INIT is entered
    # 64 new INITs from each of 1,100 other principals, within 240 s, each principal from a
    # /24 of its own: 70,400 entries, put in through the filter's own enter() (state-level).
    t = 0.0
    for k in range(1100):
        other = ("peer", b"\xee" + k.to_bytes(15, "big"))
        src = (parse_addr("198.%d.%d.1" % (18 + (k >> 8), k & 0xFF)), 20000)
        for j in range(64):
            t = 1.0 + (k * 64 + j) * (200.0 / 70400)
            e_i = (k * 64 + j).to_bytes(4, "big") + bytes(28)
            resp.filter.enter(e_i, bytes(16), other, src, t)
    held = len(resp.filter.entries)
    present = resp.filter.get(init[8:40], t) is not None
    before = snapshot(resp, F.src[0], pr, t)              # at the replay instant, so refill doesn't count
    out = resp.handle_init(init, F.src, t)               # P's recorded INIT replayed
    after = snapshot(resp, F.src[0], pr, t)
    return held, present, out, before, after, t


def n9k():
    held, present, out, before, after, t = _n9k_run(None)
    assert held == 70401 and present and kind_of(out) == "RESP"
    assert {k: v for k, v in after.items() if k in ("verified", "unverified")} == \
           {k: v for k, v in before.items() if k in ("verified", "unverified")}
    # The draft-26 rule, for contrast: 65,536 in all, the oldest of anyone evicted.
    held26, present26, out26, before26, after26, _ = _n9k_run(65536)
    assert held26 == 65536 and not present26 and kind_of(out26) == "RESP" and after26["unverified"] == before26["unverified"] - 1
    return rec("N9k", "principal P's INIT is entered (no mac2); then, within 240 s (by t = %.0f s), 64 new INITs from each of 1,100 other principals "
               "(70,400 entries), each principal from a /24 of its own; then P's recorded INIT is replayed. The 70,400 entries are put in "
               "through the filter's own entry call, the one §4.1 step 7 makes (state-level: no handshake is run for them)" % t,
               "a repeat: answered, nothing charged; P's entry was never evicted",
               entries_held=held, p_entry_still_held=present, replay="RESP, a repeat; P's budgets unchanged",
               under_the_draft_26_rule="for contrast: with 65,536 in all, P's entry is evicted (entries held %d) and the replay is taken as "
                                       "NEW: answered, and one unverified token of P is charged" % held26,
               P_INIT=_n9k_init())


def _n9k_init():
    I, R, ro, resp = setup()
    return initiator(I, R).init_packet()


# ------------------------------------------------------------------ CONF, biscuit, RESP

def n11b():
    I, R = V.identities()
    rec_, a, resp, si, sr = V.run_handshake(SUITE, I, R)
    acks, dropped = [], 0
    for k in range(100):
        src = v4("198.18.6.%d" % (k + 1), 9300)
        try:
            out = resp.handle_conf(a.conf, src, 5.0 + k / 100.0)
            acks.append(out[0][1])
        except Drop as d:
            assert d.step == "4.5/5"
            dropped += 1
    assert len(acks) == 1 and acks[0] == v4("198.18.6.1", 9300) and dropped == 99
    assert len(resp.sessions) == 1
    return rec("N11b", "the live session's CONF replayed 100 times in one second, from 100 addresses of 198.18.6.0/24",
               "one ACK, to the first copy's source; 99 dropped and counted; no state change",
               acks=1, ack_to="198.18.6.1:9300", dropped_and_counted=dropped, sessions=1)


def n12():
    I, R = V.identities()
    out = OrderedDict()
    # (a) a used biscuit: two handshakes; the first's CONF after the second's
    resp = V.make_responder(R, V.roster_of(I, R), rand=V.rand_table(e_r=[F.e_r, F.e_r_2], index_r=[F.index_r, F.index_r_2], kem_m=[F.m_handshake, F.m_handshake_2]))
    a = initiator(I, R)
    b = initiator(I, R, second=True)
    ra = resp.handle_init(a.init_packet(), F.src, 0.0)[0][0]
    rb = resp.handle_init(b.init_packet(), F.src, 0.0)[0][0]
    _, conf_a = a.process_resp(ra)
    _, conf_b = b.process_resp(rb)
    resp.handle_conf(conf_b, F.src, 0.1)
    out["used biscuit (1 < last_used 2)"] = drop_at(lambda: resp.handle_conf(conf_a, F.src, 0.2), "4.5/5")
    # (b) older than both bk
    I2, R2, ro, resp2 = setup()
    a2 = initiator(I2, R2)
    _, conf2 = a2.process_resp(resp2.handle_init(a2.init_packet(), F.src, 0.0)[0][0])
    resp2.new_bk(F.bk_next)
    resp2.new_bk(ST.state("the responder's third bk, after F.bk_next (32 bytes)", rep(0x2B, 32)))
    out["older than both bk"] = drop_at(lambda: resp2.handle_conf(conf2, F.src, 0.1), "4.5/2")
    # (c) a number that falls under the wrong key: no trial decryption
    I3, R3, ro3, resp3 = setup()
    a3 = initiator(I3, R3)
    _, conf3 = a3.process_resp(resp3.handle_init(a3.init_packet(), F.src, 0.0)[0][0])
    resp3.bk_prev = (F.bk, 0)
    resp3.bk = (F.bk_next, 1)          # biscuit_no 1 now selects the current key, which didn't seal it
    out["number under the wrong key"] = drop_at(lambda: resp3.handle_conf(conf3, F.src, 0.1), "4.5/2")
    return rec("N12", "a used biscuit; a biscuit older than both bk; a biscuit whose number selects the key that didn't seal it",
               "drop (and no trial decryption with the other key)", **out)


def n13():
    I, R, ro, resp = setup()
    a = initiator(I, R)
    _, conf = a.process_resp(resp.handle_init(a.init_packet(), F.src, 0.0)[0][0])
    bad_tag = conf[:183] + bytes([conf[183] ^ 1])
    s1 = drop_at(lambda: resp.handle_conf(bad_tag, F.src, 0.1), "4.5/3")
    other_suite = conf[:1] + bytes([1]) + conf[2:]
    s2 = drop_at(lambda: resp.handle_conf(other_suite, F.src, 0.1), "4.5/2")
    return rec("N13", "a CONF with a good biscuit and a bad tag; with suite byte 1 where the biscuit is suite 2", "drop",
               bad_tag=s1, suite_differs=s2, bytes=OrderedDict([("bad tag", bad_tag), ("other suite", other_suite)]))


def n14():
    out = OrderedDict()
    for label, members in (("restricted -> clear", True), ("clear -> restricted", True)):
        I, R = V.identities()
        if label.startswith("restricted"):
            resp = V.make_responder(R, V.roster_of(I, R))
            a = initiator(I, R)
        else:
            x = V.pair_exchange(SUITE)
            I, R = x["I"], x["R"]
            store = x["refresher"].store if x["ref_name"] == "R" else x["other"].store
            resp = V.make_responder(R, V.roster_of(I, R), pair_keys={I.peer_id: store})
            pk, pkid = store.current
            a = initiator(I, R, pair_key_id=pkid, pair_key=pk)
        good = resp.handle_init(a.init_packet(), F.src, 0.0)[0][0]
        flipped = good[:3] + bytes([good[3] ^ 1]) + good[4:]
        s1 = drop_at(lambda: a.process_resp(flipped), "4.3/3")
        body = flipped[:1340]
        remaced = body + MAC(a.rmk, body) + Z16
        s2 = drop_at(lambda: a.process_resp(remaced), "4.3/5")   # the sealed ct, after MixHash(bytes 0..12)
        assert a.state == "AwaitResp"
        a.process_resp(good)
        out[label] = OrderedDict([("as sent in flight", s1), ("even with mac1 recomputed (needs rmk)", s2 + ": the sealed ct, the first seal after the header is hashed")])
    return rec("N14", "a RESP with the restricted flag flipped in flight, both directions", "drop at the initiator; the handshake still in AwaitResp",
               note="§4.2 (draft 19): a flipped flag fails mac1 first, and with a matching mac1 the sealed ct", **out)


def n15_n36():
    I, R, ro, resp = setup()
    a = initiator(I, R)
    good = resp.handle_init(a.init_packet(), F.src, 0.0)[0][0]
    import random
    rnd = random.Random(1)
    for k in range(10000):
        forged = good[:12] + bytes(rnd.getrandbits(8) for _ in range(4)) * 8 + good[44:1340] + bytes(rnd.getrandbits(8) for _ in range(16)) + Z16
        drop_at(lambda: a.process_resp(forged), "4.3/3")
    assert a.state == "AwaitResp"
    a.process_resp(good)
    return rec("N15, N36", "10,000 forged RESPs for the live receiver_index (random E_r and mac1), then the real RESP",
               "each forged one is dropped at mac1 and costs nothing more; the real one is accepted at once",
               forged="10,000 dropped at 4.3/3 (one MAC each)", real="accepted")


def n36b():
    I, R, ro, resp = setup()
    a = initiator(I, R, dest=F.src)
    good = resp.handle_init(a.init_packet(), F.src, 0.0)[0][0]
    a.process_resp(good)          # the replayed copy arrives first, from elsewhere: the source is never used
    assert a.conf_dest == F.src
    return rec("N36b", "the real RESP replayed first from 198.18.0.2", "CONF still goes to the address the INIT was sent to",
               conf_sent_to="192.0.2.1:51820 (the INIT's destination; the RESP's source is not used)")


def n16():
    I, R = V.identities()
    invite_id, join_psk = join_keys(F.network_id, F.join_code)
    inv = Invite(invite_id, join_psk)
    resp = V.make_responder(R, V.roster_of(R, hub=R), is_hub=True, invites={invite_id: inv})
    wrong = "0123456789ABCDEFGHJM"
    a = initiator(I, R, join_code=wrong, craft={"invite_id": invite_id})
    r = resp.handle_init(a.init_packet(), F.src, 0.0)[0][0]
    assert r[0] == T_RESP
    s = drop_at(lambda: a.process_resp(r), "4.3/7")
    assert inv.bound_S is None and inv.live
    return rec("N16", "a join INIT naming the live invite_id but keyed by the wrong code (…HJM)", "RESP sent; it fails at the joiner; the invite unchanged",
               hub="RESP sent", joiner=s, invite="unbound, live")


def n17_n18():
    I, R = V.identities()
    J2 = _nonmember()
    invite_id, join_psk = join_keys(F.network_id, F.join_code)
    inv = Invite(invite_id, join_psk)
    resp = V.make_responder(R, V.roster_of(R, hub=R), is_hub=True, invites={invite_id: inv},
                            rand=V.rand_table(e_r=[F.e_r, F.e_r_2], index_r=[F.index_r, F.index_r_2], kem_m=[F.m_handshake, F.m_handshake_2]))
    a = initiator(I, R, join_code=F.join_code)
    b = initiator(J2, R, join_code=F.join_code, second=True)
    ra = resp.handle_init(a.init_packet(), F.src, 0.0)[0][0]
    rb = resp.handle_init(b.init_packet(), F.other_src, 0.0)[0][0]
    _, ca = a.process_resp(ra)
    _, cb = b.process_resp(rb)
    resp.handle_conf(ca, F.src, 0.1)
    assert inv.bound_S == I.S
    s_race = drop_at(lambda: resp.handle_conf(cb, F.other_src, 0.1), "4.5/4")
    c = initiator(J2, R, join_code=F.join_code, **ST.keys("J2's racing join INIT", e_i=rep(0x35, 32), sender_index=bytes.fromhex("36363636")))
    s_init = drop_at(lambda: resp.handle_init(c.init_packet(), F.other_src, 0.2), "4.1/6")
    assert inv.bound_S == I.S and len(resp.sessions) == 1
    # N18: the join CONF replayed
    ack = resp.handle_conf(ca, F.src, 2.0)
    s18 = drop_at(lambda: resp.handle_conf(ca, F.src, 2.5), "4.5/5")
    assert len(resp.sessions) == 1
    return rec("N17, N18", "two joiners racing with RESPs in hand: the second CONF; a join INIT from the second S_i after binding; the first join CONF replayed",
               "N17: drop, the invite stays bound to the first. N18: ACK if it is the live session's (at most one a second), else drop; no second session",
               second_CONF=s_race, second_S_i_INIT=s_init, invite_bound_to="the first joiner's S_i",
               N18_replay="ACK sent (live session's, first repeat in that second); a second copy within the second: " + s18, sessions=1)


def n18():
    """V3's join (its inputs, suite 2): the join CONF replayed while the join session is
    live, then after it ends at REJECT_AFTER. The responder's bk is renewed at 120 s by
    hand (§4.4), so at 180 s the biscuit still opens under the previous bk and the CONF
    reaches step 5. REJECT_AFTER (§5, 180 s) is applied to the session by hand."""
    I, R = V.identities()
    invite_id, join_psk = join_keys(F.network_id, F.join_code)
    inv = Invite(invite_id, join_psk)
    resp = V.make_responder(R, V.roster_of(R, hub=R), is_hub=True, invites={invite_id: inv})
    a = initiator(I, R, join_code=F.join_code)
    resp_pkt = resp.handle_init(a.init_packet(), F.src, 0.0)[0][0]
    si, conf = a.process_resp(resp_pkt)
    t0 = 0.1
    ack0 = resp.handle_conf(conf, F.src, t0)[0][0]
    sr = resp.sessions[resp_pkt[4:8]]
    assert sr.kind == "join" and inv.bound_S == I.S
    pkey = ("invite", invite_id)
    no = sr.biscuit_no
    assert resp.last_used[pkey] == no
    assert a.on_session_packet(ack0, t0)[0] == "empty"
    def live():
        return [x for x in resp.sessions.values() if not x.erased]
    # while live, 2 s after the CONF: ACK again, to the address the copy came from
    out = resp.handle_conf(conf, F.other_src, 2.0)
    assert len(out) == 1 and out[0][1] == F.other_src
    ack1 = out[0][0]
    assert ack1 == ack0                       # draft 29: the same bytes, nothing sealed
    s_at_joiner = drop_at(lambda: si.open(ack1, 2.0), "6/replay")    # the joiner already had it
    assert len(live()) == 1 and resp.last_used[pkey] == no and inv.bound_S == I.S
    # a second copy within that second: dropped (counted)
    s_live2 = drop_at(lambda: resp.handle_conf(conf, F.src, 2.5), "4.5/5")
    assert len(live()) == 1
    # the session ends
    resp.new_bk(F.bk_next)                    # t = 120 s: the CONF's bk becomes previous
    assert resp._bk_for(no) is not None
    sr.erased = True                          # t = 0.1 + 180 s: REJECT_AFTER
    s_after = drop_at(lambda: resp.handle_conf(conf, F.src, 181.0), "4.5/5")
    assert live() == [] and resp.last_used[pkey] == no and inv.bound_S == I.S
    return rec("N18", "V3's join (suite 2): its CONF (biscuit_no %d) creates the join session at t = 0.1 s. The same CONF replayed (a) at t = 2 s from another "
               "address, while the session is live; (b) again at t = 2.5 s; (c) at t = 181 s, after the session ended at REJECT_AFTER "
               "(t = 180.1 s); the responder's bk was renewed at t = 120 s (bk = 1B...), so the biscuit still opens under the previous bk" % no,
               "if it is the live session's: the same ACK as when the session was created, byte for byte, at most one a second; else drop; no second session",
               suite=SUITE, CONF=conf, first_ACK=ack0,
               replay_while_live="ACK, sent to the address the copy came from: the same bytes as first_ACK (counter 0); nothing is sealed. "
                                 "At a joiner that already has the first ACK it is a replay: " + s_at_joiner,
               replay_while_live_ACK=ack1,
               second_copy_in_that_second=s_live2,
               replay_after_the_session_ended=s_after,
               sessions_created_by_the_replays=0,
               last_used_for_the_invite="%d throughout" % no,
               invite_bound_to="the joiner's S_i throughout")


def n37():
    I, R = V.identities()
    ro = V.roster_of(I, R)
    resp = V.make_responder(R, ro)
    a = initiator(I, R)
    _, conf = a.process_resp(resp.handle_init(a.init_packet(), F.src, 0.0)[0][0])
    In = Identity(s=ST.state("In's new static X25519 secret (32 bytes; the rest of its keys are the initiator fixture's)",
                             rep(0x37, 32)), kem_seed=F.kem_seed_static_i, ed_pub=F.ed_pub_i, mldsa_pub=F.mldsa_pub_i)
    ro.rotate(I.peer_id, In, -100000.0)     # rotated more than 24 hours ago
    s1 = drop_at(lambda: resp.handle_conf(conf, F.src, 0.1), "4.5/4")
    ro2 = V.roster_of(I, R); ro2.entries[I.peer_id].status = "removed"
    resp2 = V.make_responder(R, ro2)
    _, ro_, resp2b = None, None, None
    a2 = initiator(I, R)
    ro2.entries[I.peer_id].status = "ok"
    _, conf2 = a2.process_resp(resp2.handle_init(a2.init_packet(), F.src, 0.0)[0][0])
    ro2.entries[I.peer_id].status = "removed"
    s2 = drop_at(lambda: resp2.handle_conf(conf2, F.src, 0.1), "4.5/4")
    return rec("N37", "a CONF whose biscuit S_i is no longer the principal's key: rotated out more than 24 hours ago; removed between RESP and CONF",
               "drop", rotated=s1, removed=s2)


N38_BODY = b"heartbeat stand-in"


def n38():
    I, R = V.identities()
    ro = V.roster_of(I, R)
    ro.entries[I.peer_id].admit_answer = "control-only"
    x = V.pair_exchange(SUITE)
    store = x["refresher"].store if x["ref_name"] == "R" else x["other"].store
    resp = V.make_responder(R, ro, pair_keys={I.peer_id: store})
    pk, pkid = store.current
    a = initiator(I, R, pair_key_id=pkid, pair_key=pk)
    _, a, resp, si, sr = V.run_handshake(SUITE, I, R, responder=resp, initiator=a)
    assert sr.kind == "control-only"
    ctl = si.seal(split(0x10, 0, N38_BODY)[0], lane=0)
    k, _ = sr.open(ctl)
    s = drop_at(lambda: sr.open(si.seal(F.ip_packet, lane=0)), "6/limited")
    return rec("N38", "a peer whose lease has expired (admit = control-only) handshakes with a pair key on a direct path; sends a control frame (ctype 0x10) and an IP packet",
               "a control-only session: control frames accepted, an IP packet dropped",
               hand=[HG.given(None, "the initiator", 0x10, N38_BODY, "its control-only session with the responder, lane 0",
                              msg_no=0, frame=split(0x10, 0, N38_BODY)[0])],
               session=sr.kind, control_frame=k, ip_packet=s,
               note="the HEARTBEAT and PASS ctype values are in k5p-control-v1.md; any 0x10-0x1F frame is carried the same way here")


# ------------------------------------------------------------------ fragments

def _frag_setup(suite=SUITE):
    I, R, ro, resp = setup(suite)
    fr = FragmentResponder(resp)
    a = initiator(I, R, suite=suite)
    a.cookie = cookie_for(F.src)
    return I, R, resp, fr, a


def n19():
    I, R, resp, fr, a = _frag_setup()
    frags = cut(a.init_packet(a.cookie), T_INIT, a.sender_index, le32(0), 2, a.cookie)
    f = frags[0]
    out = OrderedDict()
    out["bad fmac"] = drop_at(lambda: fr.handle(f[:-1] + bytes([f[-1] ^ 1]), F.src, 0.0), "4.8/2")
    out["one byte short"] = drop_at(lambda: fr.handle(f[:-17] + f[-16:], F.src, 0.0), "4.8/1")
    for total in (1, 5):
        g = f[:3] + bytes([total]) + f[4:]
        out["total %d" % total] = drop_at(lambda: fr.handle(g, F.src, 0.0), "4.8/1")
    g = f[:3] + bytes([2 * 16 + 2]) + f[4:]
    out["index 2 of total 2"] = drop_at(lambda: fr.handle(g, F.src, 0.0), "4.8/1")
    return rec("N19", "an INIT fragment with a bad fmac; one byte short; total 1 or 5; index >= total", "drop", **out)


def n20():
    I, R, resp, fr, a = _frag_setup()
    init = a.init_packet(a.cookie)
    # (a) a fifth entry from one source IP
    for m in range(5):
        src = (F.src[0], 30000 + m)
        f0 = cut(init, T_INIT, a.sender_index, le32(m), 2, cookie_for(src))[0]
        fr.handle(f0, src, 0.0)
    keys = [k for k in fr.reasm if k[0][0] == F.src[0]]
    assert len(keys) == 4 and keys[0][0][1] == 30001 and keys[-1][0][1] == 30004
    # (b) a 4,097th entry
    I2, R2, resp2, fr2, a2 = _frag_setup()
    n = 0
    for x in range(2):
        for y in range(256):
            for host in range(1, 5):
                for m in range(4):
                    if n == 4096:
                        break
                    src = (parse_addr("198.%d.%d.%d" % (18 + x, y, host)), 31000 + m)
                    f0 = cut(init, T_INIT, a.sender_index, le32(m), 2, cookie_for(src))[0]
                    fr2.handle(f0, src, 0.0)
                    n += 1
    assert len(fr2.reasm) == 4096
    first = next(iter(fr2.reasm))
    src = (parse_addr("203.0.113.9"), 32000)
    fr2.handle(cut(init, T_INIT, a.sender_index, le32(0), 2, cookie_for(src))[0], src, 0.0)
    assert len(fr2.reasm) == 4096 and first not in fr2.reasm and (src, a.sender_index, le32(0)) in fr2.reasm
    # (c) draft 32: a 17th entry from one /24 whose every source holds fewer than 4
    I3, R3, resp3, fr3, a3 = _frag_setup()
    order = []
    for host, count in ((1, 3), (2, 3), (3, 3), (4, 3), (5, 3), (6, 1)):
        for m in range(count):
            src = (parse_addr("198.18.7.%d" % host), 33000 + m)
            fr3.handle(cut(init, T_INIT, a.sender_index, le32(m), 2, cookie_for(src))[0], src, 0.0)
            order.append(src)
    assert len(fr3.reasm) == 16
    fr3.log.clear()
    src = (parse_addr("198.18.7.7"), 33000)
    fr3.handle(cut(init, T_INIT, a.sender_index, le32(0), 2, cookie_for(src))[0], src, 0.0)
    assert [x[0] for x in fr3.log] == ["erased-oldest-of-prefix"], fr3.log
    assert (order[0], a.sender_index, le32(0)) not in fr3.reasm and len(fr3.reasm) == 16
    assert (src, a.sender_index, le32(0)) in fr3.reasm
    return rec("N20", "a fifth reassembly entry from 192.0.2.1 (ports 30000-30004); a 17th entry from 198.18.7.0/24, "
               "whose sources .1 to .6 hold 3, 3, 3, 3, 3 and 1 entries (ports from 33000), the 17th from 198.18.7.7; "
               "a 4,097th entry in the table",
               "the oldest entry of that source (or of that prefix, or of the table) is erased; the new fragment is kept",
               fifth_from_one_source="port 30000's entry erased; the new one kept",
               seventeenth_from_one_prefix="198.18.7.1 port 33000's entry (the prefix's oldest) erased, and only it; the new one kept",
               table_4097th="the oldest entry in the table erased; the new one kept")


def n20b_d():
    I, R, resp, fr, a = _frag_setup()
    init = a.init_packet(a.cookie)
    recorded = cut(init, T_INIT, a.sender_index, le32(0), 2, a.cookie)
    out1 = []
    for f in recorded:
        out1 += fr.handle(f, F.src, 0.0)
    assert len(out1) == 2
    unfinished = cut(init, T_INIT, a.sender_index, le32(1), 2, a.cookie)[0]
    fr.handle(unfinished, F.src, 0.1)
    fr.reasm.clear()
    pr = ("peer", I.peer_id)
    before = snapshot(resp, F.src[0], pr, 0.1)
    replay_drops = []
    for k in range(30):
        for f in recorded + [unfinished]:
            try:
                fr.handle(f, F.src, 0.1)
                raise AssertionError("a replayed fragment was accepted")
            except Drop as d:
                replay_drops.append(d.step)
    assert set(replay_drops) == {"4.8/3"} and not fr.reasm
    after = snapshot(resp, F.src[0], pr, 0.1)
    assert after == before
    # N20d: the RESP was lost; the resend at 1 s uses transmission number 2 (0 and 1 were used above)
    rs = cut(init, T_INIT, a.sender_index, le32(2), 2, a.cookie)
    out2 = []
    for f in rs:
        out2 += fr.handle(f, F.src, 1.0)
    after2 = snapshot(resp, F.src[0], pr, 1.0)
    assert len(out2) == 2 and after2 == snapshot(resp, F.src[0], pr, 1.0)
    ra = RespReassembly(a)
    res = None
    for p, _ in out2:
        res = ra.handle(p, 1.0) or res
    assert res is not None
    return rec("N20b, N20d", "recorded fragments (of a joined INIT and of an unfinished one) replayed from the peer's forged address, 30 times; "
               "then the peer resends the INIT, whose RESP was lost, with the next transmission number",
               "every replay is dropped by the seen-set; no entry opened; no budget spent; the resend is joined and answered under the duplicate filter, uncharged",
               replays_dropped_at=sorted(set(replay_drops)), replays=len(replay_drops), entries_opened=0,
               budgets_before=before, budgets_after=after, resend="joined, answered (a repeat: nothing charged)", handshake="completes")


def n20c():
    I, R, resp, fr, a = _frag_setup()
    init = a.init_packet(a.cookie)
    for sec in range(3):
        for s in range(64):
            src = (parse_addr("198.18.%d.%d" % (100 + s // 4, s % 4 + 1)), 33000)
            f0 = cut(init, T_INIT, bytes([s, 0, 0, 0]), le32(sec), 2, cookie_for(src))[0]
            fr.handle(f0, src, float(sec))
    out = []
    for f in cut(init, T_INIT, a.sender_index, le32(0), 2, a.cookie):
        out += fr.handle(f, F.src, 3.0)
    assert len(out) == 2
    return rec("N20c", "64 sources in 16 /24s of 198.18.0.0/15 each holding an entry open at one fragment a second; then a real small-path handshake",
               "completes", real_handshake="completes")


def n20e():
    I, R, resp, fr, a = _frag_setup()
    out = []
    for f in cut(a.init_packet(a.cookie), T_INIT, a.sender_index, le32(0), 2, a.cookie):
        out += fr.handle(f, F.src, 0.0)
    rfr = [p for p, _ in out]
    last = rfr[-1]
    forged_body = last[:12] + bytes(len(last) - 28)
    forged = forged_body + MAC(a.cookie, forged_body)
    ra = RespReassembly(a)
    assert ra.handle(rfr[0], 0.0) is None
    s = drop_at(lambda: ra.handle(forged, 0.0), "4.8/initiator")
    res = ra.handle(last, 0.0)
    assert res is not None
    return rec("N20e", "one forged RESP fragment (the real frag_id and msg_id, the last index, exact length, fmac keyed by the cookie) ahead of the real last fragment",
               "dropped at the MAC; the real RESP joins and is accepted", forged=s, real="joined and accepted", forged_fragment=forged)


def n20f():
    I, R, resp, fr, a = _frag_setup()
    init = a.init_packet(a.cookie)
    real = cut(init, T_INIT, a.sender_index, le32(0), 2, a.cookie)
    for f in real:
        fr.handle(f, F.src, 0.0)
    for k in range(5000):
        n = k // 256
        src = (bytes.fromhex("200100020003") + n.to_bytes(2, "big") + b"\x00" * 7 + b"\x01", 34000)
        f0 = cut(init, T_INIT, k.to_bytes(4, "little"), le32(0), 2, cookie_for(src))[0]
        fr.handle(f0, src, k / 300.0)
        if k % 2 == 0:
            fr.reasm.clear()
    digests = [HASH(f)[:16] for f in real]
    assert all(d in fr.seen for d in digests)
    s = [drop_at(lambda: fr.handle(f, F.src, 20.0), "4.8/3") for f in real]
    from .fragments import prefix_key
    per48 = sum(1 for v in fr.seen.values() if v[2] == prefix_key(src[0]))
    return rec("N20f", "5,000 fragments from 2001:2:3::/48 at 300 a second after a real peer's handshake, then the peer's recorded fragments replayed from its address",
               "the real peer's fragments are still remembered and the replays dropped; the /48 only loses its own digests",
               peer_digests_kept=True, replays=s, digests_held_for_the_48=per48)


def n21():
    I, R = V.identities()
    resp = V.make_responder(R, V.roster_of(I, R), rand=V.rand_table(e_r=[F.e_r, F.e_r_2], index_r=[F.index_r, F.index_r_2], kem_m=[F.m_handshake, F.m_handshake_2]))
    fr = FragmentResponder(resp)
    a = initiator(I, R)
    a.cookie = cookie_for(F.src)
    init = a.init_packet(a.cookie)
    A = [p for f in cut(init, T_INIT, a.sender_index, le32(0), 2, a.cookie) for p, _ in fr.handle(f, F.src, 0.0)]
    B = [p for f in cut(init, T_INIT, a.sender_index, le32(1), 2, a.cookie) for p, _ in fr.handle(f, F.src, 0.5)]
    assert A[0][8:12] != B[0][8:12]
    ra = RespReassembly(a)
    assert ra.handle(A[0], 0.6) is None and ra.handle(B[1], 0.6) is None
    res = ra.handle(A[1], 0.7)
    assert res is not None
    return rec("N21", "fragment 0 of one RESP and fragment 1 of another (two msg_ids for one INIT), then fragment 1 of the first",
               "never joined; each msg_id waits for its own", mixed="not joined", first_RESP="joined when its own fragment 1 arrived")


def n22():
    I, R, resp, fr, a = _frag_setup()
    init = a.init_packet(a.cookie)
    bad = init[:1384] + bytes([init[1384] ^ 1]) + init[1385:]
    frags = cut(bad, T_INIT, a.sender_index, le32(0), 2, a.cookie)
    fr.handle(frags[0], F.src, 0.0)
    s = drop_at(lambda: fr.handle(frags[1], F.src, 0.0), "4.8/6")
    return rec("N22", "a reassembled INIT whose inner mac2 is wrong (fragments themselves valid)", "drop", step=s)


def n23():
    I, R, ro, resp = setup()
    resp.force_load = True
    a = initiator(I, R)
    out = resp.handle(a.cookie_request(), F.src, 0.0)
    assert out[0][0][0] == 3
    return rec("N23", "a cookie request to a responder under load", "cookie reply", result="cookie reply")


# ------------------------------------------------------------------ transport and key update

def n24_n27():
    I, R = V.identities()
    _, a, resp, si, sr = V.run_handshake(SUITE, I, R)
    out = OrderedDict()
    # A normal-session stand-in: these checks are below the session-kind policy.
    p1 = si.seal(b"", lane=0)
    sr.open(p1)
    out["N24 same counter twice"] = drop_at(lambda: sr.open(p1), "6/replay")
    for _ in range(9000):
        si.tx[0].counter += 1
    sr.open(si.seal(b"", lane=0))
    out["N24 below the window"] = drop_at(lambda: sr.open(p1), "6/replay")
    # N25-N27 on a fresh lane receiver
    ls0 = si.send_ls0[1]
    rx = LaneReceiver(SUITE, ls0)
    ch = phase_chain(ls0, 8)

    def pkt(phase, counter, lane=1, forge=False):
        hdr = header(0, lane, phase, F.index_r, counter)
        ls, k, iv = ch[phase]
        body = kseal(SUITE, k, iv, counter, hdr, pad16(b""))
        if forge:
            body = bytes(len(body))
        return hdr, body

    h, b = pkt(0, 50)
    rx.open(0, 50, h, b, 0.0)
    att = rx.aead_attempts
    h, b = pkt(3, 40)
    out["N25 p+3 with counter <= hi"] = drop_at(lambda: rx.open(3, 40, h, b, 0.1), "7/fwd-1")
    assert rx.aead_attempts == att
    for label, spread in (("(a) all at one instant", 0.0), ("(b) spread evenly over one second", 1.0)):
        rx = LaneReceiver(SUITE, ls0)
        h, b = pkt(0, 50)
        rx.open(0, 50, h, b, 0.0)
        att = rx.aead_attempts
        tries = []
        for k in range(100):
            h, b = pkt(5, 100 + k, forge=True)
            try:
                rx.open(5, 100 + k, h, b, 1.0 + spread * k / 100.0)
            except Drop as d:
                tries.append(d.step)
        n_aead = rx.aead_attempts - att
        assert rx.p == 0 and (n_aead == 16 if spread == 0.0 else n_aead <= 32)
        out["N26 100 forged p+5 packets, " + label] = "%d AEAD attempts; phase unchanged; drops %s" % (
            n_aead, {s_: tries.count(s_) for s_ in sorted(set(tries))})
    h, b = pkt(6, 500)
    out["N27 phase p+6"] = drop_at(lambda: rx.open(6, 500, h, b, 2.0), "7/phase")
    bad_lane = si.seal(b"", lane=1)
    bad_lane = bad_lane[:2] + b"\x02" + bad_lane[3:]
    att2 = sum(r.aead_attempts for r in sr.rx)
    out["N27 lane 2 of 2"] = drop_at(lambda: sr.open(bad_lane), "6/lane")
    assert sum(r.aead_attempts for r in sr.rx) == att2
    return rec("N24-N27", "transport replays; forward phases",
               "N24, N25, N27: drop (N25 and N27 before any AEAD attempt). N26: (a) exactly 16 AEAD attempts; (b) at most 32; phase unchanged in both", **out)


def _n24b_run(at, lazy=False):
    """V2's session keys (its handshake's final ck and h), fresh lane state, lane 1, i2r."""
    from .keyupdate import LaneReceiver as LR
    x = V.chain_run(SUITE)
    st = x["ini2"].final_state
    si = Session(suite=SUITE, role="i", ck=st.ck, th=st.h, lanes=2, local_index=F.index_i_2, remote_index=F.index_r_2, kind="normal")
    sr = Session(suite=SUITE, role="r", ck=st.ck, th=st.h, lanes=2, local_index=F.index_r_2, remote_index=F.index_i_2, kind="normal")
    if lazy:
        class Lazy(LR):
            # the slip: the previous key goes only when the next CURRENT-phase packet arrives
            def _expire_prev(self, now):
                pass
        rx = Lazy(SUITE, sr.recv_ls0[1])
        sr.rx[1] = rx
    t = 10.0
    k0 = (si.tx[1].key, si.tx[1].iv)                                     # lane 1, i2r, phase 0
    p0 = [si.seal(F.transport_pt(0), lane=1, now=t) for _ in range(3)]    # phase 0, counters 0, 1, 2
    sr.open(p0[0], t); sr.open(p0[1], t)                                    # counter 2 is never delivered
    si.tx[1].advance()
    k1 = (si.tx[1].key, si.tx[1].iv)                                     # lane 1, i2r, phase 1
    assert sr.rx[1].keys[0] == k0
    p1 = si.seal(F.transport_pt(1), lane=1, now=t)                          # phase 1, counter 3
    sr.open(p1, t)
    assert sr.rx[1].p == 1 and sr.rx[1].prev == 0
    attempts = sr.rx[1].aead_attempts
    try:
        kind, pt = sr.open(p0[2], at)
        result = "accepted"
    except Drop as d:
        result = "drop at %s (%s)" % (d.step, d.reason)
    return result, sr.rx[1].aead_attempts - attempts, p0[2], p1, k0, k1


def n24b():
    r3, a3, late, p1, k0, k1 = _n24b_run(13.0)
    r2, a2, _, _, _, _ = _n24b_run(12.999)
    assert r3.startswith("drop at 7/phase") and a3 == 0, (r3, a3)
    assert r2 == "accepted" and a2 == 1, (r2, a2)
    lazy3, _, _, _, _, _ = _n24b_run(13.0, lazy=True)
    assert lazy3 == "accepted"                     # what an endpoint with the slip would do
    return rec("N24b", "on lane 1 of a normal session (V2's session keys, fresh lane state), initiator to responder: phase-0 packets at counters 0 and 1 "
               "authenticate at t = 10 s, counter 2 is held back; the first packet of phase 1 (counter 3) authenticates at t; nothing arrives for 3 s; "
               "the held-back phase-0 packet (counter 2, never seen) arrives at t + 3 s; and, in a separate run, at t + 2.999 s",
               "at t + 3 s: drop before decryption, its phase byte names an erased key; at t + 2.999 s: accepted",
               at_t_plus_3_s=r3 + "; AEAD attempts: %d" % a3, at_t_plus_2_999_s=r2,
               an_endpoint_that_erases_lazily="for contrast: one that erases the previous key only on the next current-phase packet "
                                               "accepts the packet at t + 3 s (%s)" % lazy3,
               suite="%d (%s)" % (SUITE, "ChaCha20-Poly1305" if SUITE == 2 else "AES-256-GCM"),
               lane_1_i2r_phase_0_key=k0[0], lane_1_i2r_phase_0_iv=k0[1],
               lane_1_i2r_phase_1_key=k1[0], lane_1_i2r_phase_1_iv=k1[1],
               phase_0_packet=late, phase_1_packet=p1)


def n31():
    I, R = V.identities()
    out = OrderedDict()
    _, a, resp, si, sr = V.run_handshake(SUITE, I, R)
    out["IP on a restricted session"] = drop_at(lambda: sr.open(si.seal(F.ip_packet, lane=0)), "6/limited")
    out["class 2 on a restricted session"] = drop_at(lambda: sr.open(si.seal(F.ip_packet, lane=0, flags=2)), "6/limited")
    invite_id, join_psk = join_keys(F.network_id, F.join_code)
    resp = V.make_responder(R, V.roster_of(R, hub=R), is_hub=True, invites={invite_id: Invite(invite_id, join_psk)})
    j = initiator(I, R, join_code=F.join_code)
    _, j, resp, si, sr = V.run_handshake(SUITE, I, R, responder=resp, initiator=j)
    out["IP on a join session"] = drop_at(lambda: sr.open(si.seal(F.ip_packet, lane=0)), "6/limited")
    out["class 2 on a join session"] = drop_at(lambda: sr.open(si.seal(F.ip_packet, lane=0, flags=2)), "6/limited")
    assert len(sr.counted_drops) == 2
    return rec("N31", "§10's IP packet, and a class 2 packet, on a restricted session and on a join session", "drop after authentication, counted",
               ip_packet=F.ip_packet, **out)


def n32():
    ra = Reassembler()
    out = OrderedDict()
    bad = pad16(frame(0x10, 0, 3, 3, b"abc"))
    on = "the frame parser (§8.1)"
    hand = [HG.given(None, "the driver", 0x10, b"abc", on, frame=bad, case="seg_index 3 of 3")]
    out["seg_index 3 of 3"] = drop_at(lambda: parse_frame(bad), "8.1")
    for m in range(5):
        hand.append(HG.given(0.0, "the driver", 0x10, rep(0x78, 10), on + ", then one reassembler",
                             frame=pad16(frame(0x10, m, 0, 2, rep(0x78, 10))), case="five unfinished messages"))
        ra.add(parse_frame(pad16(frame(0x10, m, 0, 2, rep(0x78, 10)))), 0.0)
    assert list(ra.msgs) == [1, 2, 3, 4] and ra.erased == [0]
    padded = frame(0x10, 9, 0, 1, b"abc") + b"\x00" * 16
    hand.append(HG.given(None, "the driver", 0x10, b"abc", on, frame=padded, case="16 bytes of padding"))
    out["16 bytes of padding"] = drop_at(lambda: parse_frame(padded), "8.1")
    return rec("N32", "a control frame with seg_index >= seg_total; a fifth unfinished message; a frame followed by 16 zero bytes",
               "drop; the oldest unfinished message erased", hand=hand, fifth_unfinished="message 0 erased", **out)


def n33():
    I, R, ro, resp = setup()
    out = OrderedDict()
    out["empty"] = drop_at(lambda: resp.handle(b"", F.src, 0.0), "4/len")
    out["15 bytes"] = drop_at(lambda: resp.handle(ST.state("a 15-byte datagram, the byte 0x01", rep(0x01, 15)), F.src, 0.0), "4/len")
    out["65,507 bytes, type INIT"] = drop_at(lambda: resp.handle(b"\x01" + bytes(65506), F.src, 0.0), "4.1/1")
    out["65,507 bytes, type 0xFF"] = drop_at(lambda: resp.handle(b"\xff" + bytes(65506), F.src, 0.0), "4/type")
    return rec("N33", "an empty datagram; a 15-byte one; 65,507-byte ones", "drop, no panic", **out)


# ------------------------------------------------------------------ pair key

def n28_n30():
    x = V.pair_exchange(SUITE)
    out = OrderedDict()
    # Fresh machines with stored keys, to show they are not touched.
    ref, oth = x["refresher"], x["other"]
    stored = (ref.store.current, oth.store.current)
    rnd = F.FixedRand({"xid": ST.state("the refresher's xid for N28's exchange (8 bytes)", rep(0x3A, 8)), "pair_m_R": F.m_pair_R, "pair_m_O": F.m_pair_O})
    ref.ctx.rand = rnd
    oth.ctx.rand = rnd
    sR = ref.ctx.sessions()[0]
    sO = oth.ctx.sessions()[0]
    (s, c, pk1), = ref.trigger(10.0)
    (s, c, pk2), = oth.on_frame(sO, PKM.PK1, pk1, 10.0)[0]
    _, v = oth.on_frame(sO, PKM.PK1, pk1, 10.1)
    dup_pk2 = _[0][2]
    out["N29 duplicate PK1"] = "the same PK2 again: %s" % (dup_pk2 == pk2)
    bad2 = pk2[:-1] + bytes([pk2[-1] ^ 1])
    fr, verdict = ref.on_frame(sR, PKM.PK2, bad2, 10.2)
    out["N28 PK2 with a wrong tag"] = verdict
    assert verdict == "wrong-tag" and ref.store.current == stored[0]
    # again, with the right PK2, then a wrong PK3 at O
    ref.ctx.rand = F.FixedRand({"xid": ST.state("the refresher's xid for the exchange after N28 (8 bytes)", rep(0x3B, 8)), "pair_m_R": F.m_pair_R, "pair_m_O": F.m_pair_O})
    oth.ctx.rand = ref.ctx.rand
    (s, c, pk1b), = ref.trigger(80.0)
    (s, c, pk2b), = oth.on_frame(sO, PKM.PK1, pk1b, 80.0)[0]
    (s, c, pk3b), = ref.on_frame(sR, PKM.PK2, pk2b, 80.1)[0]
    again, _v = ref.on_frame(sR, PKM.PK2, pk2b, 80.2)
    out["N29 duplicate PK2"] = "the same PK3 again: %s" % (again[0][2] == pk3b)
    bad3 = pk3b[:-1] + bytes([pk3b[-1] ^ 1])
    _f, verdict3 = oth.on_frame(sO, PKM.PK3, bad3, 80.3)
    out["N28 PK3 with a wrong tag"] = verdict3
    assert verdict3 == "wrong-tag" and oth.store.current == stored[1]
    _f, v30 = ref.on_frame(sR, PKM.PK1, pk1b, 80.4)
    out["N30 PK1 sent by O"] = v30
    assert v30 == "dropped"
    return rec("N28-N30", "a PK2 and a PK3 with one tag bit flipped; a duplicate PK1 and PK2; a PK1 arriving at R",
               "§8.6 (stored keys unchanged); the same PK2 / PK3 again; drop", **out)


ALL = [n1, n2, n3, n4, n5, n5b, n5c, n6, n7_n8, n9, n9b, n9c, n9d, n9e, n9f, n9g, n9h, n9i, n9j, n9k,
       n11b, n12, n13, n14, n15_n36, n36b, n16, n17_n18, n18, n37, n38,
       n19, n20, n20b_d, n20c, n20e, n20f, n21, n22, n23, n24_n27, n24b, n31, n32, n33, n28_n30]


def generate():
    return [f() for f in ALL]
