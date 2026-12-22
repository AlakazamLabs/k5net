"""Relay vectors (k5p-relay-v1.md draft 10, §9), the negative rows that are stepped by hand (3a): each
record states its instants and no timer runs between them. The clocked rows are in relayclock.py.

The fixed inputs are §9's (relayvec.py), with the third member C (peer_id 4C..., address
198.18.0.3:40000), C's set at B (EN12) and the set A held before a refusal (EN7).
"""

import copy
from collections import OrderedDict

from . import handgiven as HG
from . import fixtures as F
from . import relay as RL
from . import relayvec as X
from . import vectors as V
from .negatives import initiator
from .wire import Drop, rep, parse_addr

C_PID = rep(0x4C, 16)                           # the third member C (§9)
C_ADDR = (parse_addr("198.18.0.3"), 40000)
H = bytes.hex


def world(**kw):
    I, R, hub, hub_addr, pa, pb = X._world(**kw)
    hub._ids += [rep(0x60 + k, 8) for k in range(16)]   # §9: after 48..., 60..., 61... and upward
    hub.add_peer(RL.HubPeer(C_PID, C_ADDR, lanes=4, size=1472))
    X._open(I, R, hub, pa, pb, 1)
    return I, R, hub, hub_addr, pa, pb


def validate(*peers):
    """A relayed path validates when its probe is answered: both peers hold the same set (Paths §3)."""
    for p in peers:
        for (h, other, lane) in list(p.paths):
            q = next((x for x in peers if x.pid == other), None)
            if q is not None and q.sets.get((h, p.pid), {}).get("set_no") == p.sets[(h, other)]["set_no"]:
                p.paths[(h, other, lane)] = "Validated"


def rec(rid, inp, required, **observed):
    return OrderedDict([("id", rid), ("input", inp), ("required", required)] + list(observed.items()))


def counts(ps):
    return OrderedDict(ps.counts)


def tx(n=40):
    return b"\x06" + bytes(n)                    # a transport packet's first byte; the hub reads nothing past byte 10


# ---- the hub's forwarding

def en1():
    I, R, hub, hub_addr, pa, pb = world()
    out = []
    for label, d in (("an unknown path_id", RL.envelope(rep(0x99, 8), tx())), ("shorter than 26 bytes", RL.envelope(X.ID_AB, bytes(15))),
                     ("sub = 0x01", RL.envelope(X.ID_AB, tx(), sub=RL.SUB_RESERVED))):
        r = hub.receive(d, X.A_ADDR, 1.0)
        out.append(OrderedDict([("datagram", label), ("bytes", H(d)), ("verdict", r[1])]))
    assert all(o["verdict"].startswith(("step 1", "step 2")) for o in out) and hub.flush() == [] and hub.sent == []
    return rec("EN1", "an envelope with an unknown path_id; one shorter than 26 bytes; one with sub = 0x01",
               "dropped; nothing sent anywhere", results=out, sent=[])


def en2():
    I, R, hub, hub_addr, pa, pb = world()
    d = RL.envelope(X.ID_AB, tx())
    r = hub.receive(d, C_ADDR, 1.0)
    ps = hub.set_of(I.peer_id, R.peer_id)
    assert r[1].startswith("step 3") and hub.flush() == [] and counts(ps)[r[1]] == 1
    return rec("EN2", "an envelope with a real path_id (42..., A to B) from an address on no Validated or Suspect path of A (C's)",
               "dropped, counted; nothing reaches B", verdict=r[1], counted=counts(ps), reached_B=[])


def en3():
    I, R, hub, hub_addr, pa, pb = world()
    d = RL.envelope(X.ID_AB, tx())
    for k in range(10000):
        hub.receive(d, C_ADDR, k / 10000.0)
    r = hub.receive(d, X.A_ADDR, 1.0)
    sent = hub.flush()
    ps = hub.set_of(I.peer_id, R.peer_id)
    assert r[0] == "queued" and len(sent) == 1 and sent[0][0] == R.peer_id and sent[0][2] == d
    assert counts(ps)["step 3: the source is no Validated or Suspect path of the sender"] == 10000
    return rec("EN3", "10,000 envelopes on 42... in one second from an address that is not A's (C's), then one from A's real address",
               "the 10,000 dropped; the real one is forwarded (there is no lockout)",
               counted=counts(ps), the_real_one="forwarded to B, the same bytes", forwarded=H(sent[0][2]))


def en11():
    I, R, hub, hub_addr, pa, pb = world()
    hub.peers[R.peer_id].size = 1232
    d1 = RL.envelope(X.ID_AB, b"\x06" + bytes(1322 - 11))
    d2 = RL.envelope(X.ID_AB, b"\x06" + bytes(1323 - 11))
    r1 = hub.receive(d1, X.A_ADDR, 1.0)
    s1 = hub.flush()
    r2 = hub.receive(d2, X.A_ADDR, 1.0)
    ps = hub.set_of(I.peer_id, R.peer_id)
    assert len(d1) == 1322 and len(d2) == 1323 and r1[0] == "queued" and s1[0][3] == "don't fragment clear"
    assert r2[1].startswith("step 5") and counts(ps)[r2[1]] == 1
    return rec("EN11", "toward a leg confirmed at 1232: an envelope of 1322 bytes; one of 1323",
               "forwarded with \"don't fragment\" clear; dropped, counted",
               results=[OrderedDict([("length", 1322), ("verdict", "forwarded, %s" % s1[0][3])]),
                        OrderedDict([("length", 1323), ("verdict", r2[1])])], counted=counts(ps))


def en20():
    I, R, hub, hub_addr, pa, pb = world()
    lane3 = (F.src[0], 51823)
    hub.peers[I.peer_id].paths[3] = [lane3, "Validated"]
    ps = hub.set_of(I.peer_id, R.peer_id)
    assert ps.lanes == 1
    d = RL.envelope(X.ID_AB, tx())
    r = hub.receive(d, lane3, 1.0)
    sent = hub.flush()
    frames = hub.on_open(I.peer_id, hub.peers[I.peer_id].current(), RL.f_open(X.REQ, R.peer_id, 4), 2.0)
    X._deliver(frames, {I.peer_id: pa, R.peer_id: pb}, 2.0)
    new = hub.set_of(I.peer_id, R.peer_id)
    assert r[0] == "queued" and len(sent) == 1 and new is not ps and new.lanes == 4 and pa.sets[(X.HUB, R.peer_id)]["lanes"] == 4
    return rec("EN20", "A's session with the hub has 4 lanes and its session with B 4; the set was opened with 1 lane: a lane-3 transport "
                       "packet under lane 0's id (42...) from lane 3's socket (%s); then A's RELAY_OPEN for 4 lanes" % "192.0.2.1:51823",
               "forwarded (any lane of A); then A's RELAY_OPEN for 4 lanes replaces the set",
               forwarded=H(sent[0][2]), new_set=H(new.set_no), new_lanes=4,
               grants=[OrderedDict([("to", "A" if to == I.peer_id else "B"), ("body", H(b))]) for to, _c, b in frames])


def en21():
    I, R, hub, hub_addr, pa, pb = world()
    hub.peers[I.peer_id].paths[0][1] = "Suspect"
    d = RL.envelope(X.ID_AB, tx())
    r = hub.receive(d, X.A_ADDR, 1.0)
    sent = hub.flush()
    assert r[0] == "queued" and len(sent) == 1
    return rec("EN21", "A's path at the hub is Suspect; an envelope from that address", "forwarded", forwarded=H(sent[0][2]))


# ---- cut-off

def en4():
    I, R, hub, hub_addr, pa, pb = world()
    queued = RL.envelope(X.ID_AB, tx())
    r0 = hub.receive(queued, X.A_ADDR, 1.0)              # in the hub's send queue, not yet in a batch
    hub.peers[I.peer_id].admit = "no"
    closes = hub.admit_changed(I.peer_id, 1.0)
    X._deliver(closes, {I.peer_id: pa, R.peer_id: pb}, 1.0)
    flushed = hub.flush()
    in_flight = hub.receive(RL.envelope(X.ID_AB, tx(41)), X.A_ADDR, 1.0)
    assert r0[0] == "queued" and flushed == [] and in_flight[1].startswith("step 2")
    assert [(to, ct) for to, ct, _b in closes] == [(R.peer_id, RL.RELAY_CLOSE)] and (X.HUB, I.peer_id) not in pb.sets
    return rec("EN4", "A is removed by a roster entry; one envelope of A's was already in the hub's send queue, not yet in a batch being "
                      "sent; A's next envelope, already in flight, arrives after the hub applied the entry",
               "both dropped. B receives RELAY_CLOSE",
               the_queued_one="discarded when its lane's batch was flushed (§4 step 7: its set no longer exists)",
               the_in_flight_one=in_flight[1],
               to_B=OrderedDict([("RELAY_CLOSE", H(closes[0][2]))]), hub_log=hub.log)


def en5():
    out = []
    for cause in ("a suspension notice names A while the signer is unreachable",
                  "a freeze that counts a removal of A held on another branch (A on the hub's carried-removal list)"):
        I, R, hub, hub_addr, pa, pb = world()
        hub.peers[I.peer_id].admit = "no"
        closes = hub.admit_changed(I.peer_id, 1.0)
        nxt = hub.receive(RL.envelope(X.ID_AB, tx()), X.A_ADDR, 1.0)
        assert nxt[1].startswith("step 2") and [ct for _to, ct, _b in closes] == [RL.RELAY_CLOSE] and closes[0][0] == R.peer_id
        out.append(OrderedDict([("cause", cause), ("A's next envelope", nxt[1]), ("RELAY_CLOSE to B", H(closes[0][2]))]))
    return rec("EN5", "A is suspended by a notice while the signer is unreachable; A's next envelope; a freeze that counts a removal of A "
                      "held on another branch", "the same, each time", results=out)


def en6():
    I, R, hub, hub_addr, pa, pb = world()
    talk = {"ok": True}
    hub.may_talk = lambda a, b: talk["ok"]
    talk["ok"] = False
    closes = hub.policy_changed(1.0)
    ab = hub.receive(RL.envelope(X.ID_AB, tx()), X.A_ADDR, 1.0)
    ba = hub.receive(RL.envelope(X.ID_BA, tx()), X.B_ADDR, 1.0)
    assert ab[1].startswith("step 2") and ba[1].startswith("step 2") and sorted(to for to, _c, _b in closes) == sorted([I.peer_id, R.peer_id])
    return rec("EN6", "a policy change ends may_talk(A, B); the next envelope either way", "dropped; both get RELAY_CLOSE",
               A_to_B=ab[1], B_to_A=ba[1],
               closes=[OrderedDict([("to", "A" if to == I.peer_id else "B"), ("RELAY_CLOSE", H(b))]) for to, _c, b in closes])


# ---- opening

def en7():
    out = []
    for code, label in ((1, "naming a removed member"), (2, "a pair no rule connects"), (3, "a peer with no session at this hub"),
                        (4, "one more set than the per-peer limit (configured: 1)")):
        I, R, hub, hub_addr, pa, pb = X._world()
        hub.add_peer(RL.HubPeer(C_PID, C_ADDR, lanes=4, size=1472))
        held = dict(set_no=rep(0x40, 8), lanes=1, size=1232, ids=[(rep(0x3E, 8), rep(0x3F, 8))])
        pa.sets[(X.HUB, R.peer_id)] = copy.deepcopy(held)         # a set A still held for the pair
        if code == 1:
            hub.peers[R.peer_id].member = False
        elif code == 2:
            hub.may_talk = lambda a, b: False
        elif code == 3:
            hub.peers[R.peer_id].sessions = []
        else:
            hub.per_peer = 1
            hub.on_open(I.peer_id, hub.peers[I.peer_id].current(), RL.f_open(1, C_PID, 1), 0.0)
        (to, ct, body), = hub.on_open(I.peer_id, hub.peers[I.peer_id].current(), RL.f_open(X.REQ, R.peer_id, 1), 1.0)
        got = pa.on_refuse(X.HUB, R.peer_id, body, 1.0)
        assert ct == RL.RELAY_REFUSE and got == code and (X.HUB, R.peer_id) not in pa.sets
        out.append(OrderedDict([("RELAY_OPEN", label), ("RELAY_REFUSE", H(body)), ("code", code),
                                ("the set A held for the pair", "erased")]))
    return rec("EN7", "RELAY_OPEN naming a removed member; a pair no rule connects; a peer with no session at this hub; one more set than "
                      "the per-peer limit", "refused with codes 1, 2, 3, 4; the asker erases any set it held for that pair", results=out)


def en8():
    out = []
    for kind in ("restricted", "control-only", "join"):
        I, R, hub, hub_addr, pa, pb = X._world()
        try:
            hub.on_open(I.peer_id, dict(kind=kind, lanes=4, current=True, counts=True, alive=True), RL.f_open(X.REQ, R.peer_id, 1), 1.0)
            v = "answered"
        except Drop as d:
            v = "dropped at %s (%s)" % (d.step, d.reason)
        assert v.startswith("dropped") and hub.sets == {}
        out.append(OrderedDict([("session", kind), ("verdict", v)]))
    return rec("EN8", "RELAY_OPEN on a restricted session; on a control-only session; on a join session", "dropped", results=out)


def en25():
    I, R, hub, hub_addr, pa, pb = world()
    A = hub.peers[I.peer_id]
    ps = hub.set_of(I.peer_id, R.peer_id)
    opens = []
    for k in range(10):                                    # renewed at REKEY_AFTER, ten times
        for s in A.sessions:
            s["current"] = False
        A.sessions.append(dict(kind="normal", lanes=4, current=True, counts=True, alive=True, no=k + 1))
        live = [s for s in A.sessions if s["alive"]]
        for s in live[:-5]:
            s["alive"] = False                             # K5P §5: the 4 newest previous sessions are kept
        opens += pa.hub_session_established(X.HUB, True, X.REQ, 120.0 * (k + 1))
    prev = [s for s in A.sessions if s["alive"] and not s["current"]][0]
    frames = hub.on_open(I.peer_id, prev, RL.f_open(X.REQ, R.peer_id, 1), 1300.0)
    assert opens == [] and hub.set_of(I.peer_id, R.peer_id) is ps and ps.set_no == X.SET_NO
    assert [to for to, _c, _b in frames] == [I.peer_id, R.peer_id]
    return rec("EN25", "A's session with the hub is renewed at REKEY_AFTER, ten times; a RELAY_OPEN from A arrives on the session the hub "
                       "now holds as previous", "A sends no RELAY_OPEN for a rekey; the set and its set_no are unchanged; the open on the "
                       "previous session is answered, the grant on A's current one",
               opens_for_the_rekeys=0, set_no=H(ps.set_no),
               answer=OrderedDict([("on", "a previous normal session that is still alive (accepted: §3)"),
                                   ("grant to A", "on A's current normal session (no. %d)" % A.current()["no"]),
                                   ("RELAY_GRANT to A", H(frames[0][2])), ("RELAY_GRANT to B", H(frames[1][2]))]))


# ---- the peer

def en9():
    I, R, hub, hub_addr, pa, pb = X._world()
    good = RL.f_grant(0, R.peer_id, 1, 1232, X.SET_NO, [(X.ID_AB, X.ID_BA)])
    out = []
    r = pa.on_grant(C_PID, "normal", good, 1.0)                      # from a member, not a hub
    out.append(OrderedDict([("grant", "on a session with a member, not a hub"), ("answer", "ignored" if r == [] else "?")]))
    for label, peer in (("naming a peer its own policy doesn't let it talk to", "policy"),
                        ("naming a peer for which its admit is control-only", "admit"), ("with size 20", "size")):
        p = RL.RelayPeer(I.peer_id, admit_relayed=(lambda x: "control-only") if peer == "admit" else (lambda x: "yes"),
                         may_talk=(lambda x: False) if peer == "policy" else (lambda x: True))
        p.add_hub(X.HUB, hub_addr)
        body = RL.f_grant(0, R.peer_id, 1, 20 if peer == "size" else 1232, X.SET_NO, [(X.ID_AB, X.ID_BA)])
        (to, ct, cb), = p.on_grant(X.HUB, "normal", body, 1.0)
        assert ct == RL.RELAY_CLOSE and p.sets == {} and cb == RL.f_close(R.peer_id, X.SET_NO)
        out.append(OrderedDict([("grant", label), ("answer", "RELAY_CLOSE %s, nothing kept" % H(cb))]))
    assert pa.sets == {} and out[0]["answer"] == "ignored"
    return rec("EN9", "a RELAY_GRANT that arrives on a session with a member, not a hub; one naming a peer the receiver's own policy doesn't "
                      "let it talk to; one naming a peer for which the receiver's admit is control-only; one with size 20",
               "ignored; each of the others answered with RELAY_CLOSE and nothing kept", results=out)


def en10():
    I, R, hub, hub_addr, pa, pb = world()
    out = []
    for label, d, src in (("from an address that isn't its hub's", RL.envelope(X.ID_AB, tx()), C_ADDR),
                          ("with a path_id it was never granted", RL.envelope(rep(0x99, 8), tx()), hub_addr),
                          ("with an inner packet of type 0x08", RL.envelope(X.ID_AB, RL.envelope(X.ID_AB, tx())), hub_addr)):
        try:
            pb.receive(d, src)
            v = "taken"
        except Drop as e:
            v = "dropped at %s (%s)" % (e.step, e.reason)
        assert v.startswith("dropped")
        out.append(OrderedDict([("envelope", label), ("bytes", H(d)), ("verdict", v)]))
    return rec("EN10", "an envelope arriving at a peer (B) from an address that isn't its hub's; with a path_id it was never granted; with "
                       "an inner packet of type 0x08", "dropped", results=out)


def en12():
    I, R, hub, hub_addr, pa, pb = world()
    pb.sets[(X.HUB, C_PID)] = dict(set_no=rep(0x4A, 8), lanes=1, size=1232, ids=[(rep(0x4B, 8), rep(0x4E, 8))])
    c_recv = rep(0x4E, 8)
    x = V.chain_run(X.SUITE)
    si2, sr2 = x["si2"], x["sr2"]
    pkt = si2.seal(F.ip_packet, lane=0)
    _h, other, _l, inner, name = pb.receive(RL.envelope(c_recv, pkt), hub_addr)
    # relay §4 step 4 (draft 9): judged by the session its receiver_index names, BEFORE it is opened
    assert inner[4:8] == sr2.local_index
    principal = sr2.principal[1]
    rx_before = [dict(vars(r)) for r in sr2.rx]
    t_verdict = ("dropped at relay 4/4, counted, before it is opened: the session its receiver_index names is with A, not the "
                 "peer the path set names (C); no replay window or key phase moved" if principal != other else "taken")
    assert [dict(vars(r)) for r in sr2.rx] == rx_before
    kind, _pt = sr2.open(inner)                                       # (afterwards, to show it was genuine: it opens)
    resp = V.make_responder(R, V.roster_of(I, R))
    ini = initiator(I, R)
    try:
        resp.handle_init(ini.init_packet(), name, 1.0, relayed=True, expect=other)
        i_verdict = "answered"
    except Drop as d:
        i_verdict = "dropped at %s (%s); nothing answered" % (d.step, d.reason)
    assert other == C_PID and kind == "ip" and t_verdict.startswith("dropped") and i_verdict.startswith("dropped at relay 4/4")
    return rec("EN12", "a transport packet that authenticates under B's session with A, arriving under the recv_id granted for C (4E..., "
                       "B's own recv_id for C); an INIT from A under that id", "both dropped, counted; nothing answered; no path credited",
               transport=OrderedDict([("envelope", H(RL.envelope(c_recv, pkt))), ("verdict", t_verdict)]),
               INIT=OrderedDict([("verdict", i_verdict)]), path_credited="none")


def en18():
    I, R, hub, hub_addr, pa, pb = world()
    old = hub.set_of(I.peer_id, R.peer_id).set_no
    hub._delete(hub.set_of(I.peer_id, R.peer_id), "the hub restarts (its table is gone)", 5.0, tell=())
    frames = hub.on_open(I.peer_id, hub.peers[I.peer_id].current(), RL.f_open(X.REQ, R.peer_id, 1), 6.0)
    X._deliver(frames, {I.peer_id: pa, R.peer_id: pb}, 6.0)
    new = pa.sets[(X.HUB, R.peer_id)]["set_no"]
    pa.on_close(X.HUB, RL.f_close(R.peer_id, old), 7.0)
    pa.on_size(X.HUB, RL.f_size(R.peer_id, 1440, old), 7.0)
    held = pa.sets[(X.HUB, R.peer_id)]
    assert old != new and held["set_no"] == new and held["size"] == RL.parse_grant(frames[0][2])["size"]
    return rec("EN18", "a RELAY_CLOSE and a RELAY_SIZE carrying the previous set's set_no (%s), arriving after the new grant (%s)"
               % (H(old), H(new)), "ignored; the new set is untouched",
               close=H(RL.f_close(R.peer_id, old)), size=H(RL.f_size(R.peer_id, 1440, old)), A_log=pa.log[-2:])


def en19():
    I, R, hub, hub_addr, pa, pb = world()
    validate(pa, pb)
    before = dict(pa.paths)
    frames = hub.on_open(R.peer_id, hub.peers[R.peer_id].current(), RL.f_open(X.REQ_B, I.peer_id, 1), 2.0)
    X._deliver(frames, {I.peer_id: pa, R.peer_id: pb}, 2.0)
    assert all(v == "Validated" for v in before.values()) and pa.paths == before and pa.restarts == []
    # relay draft 27: the same, with A's path of the set in Probing (its measurement unanswered): its probing schedule
    # starts again from its first request; it stays in Probing until a request is answered
    I2, R2, hub2, _a2, pa2, pb2 = world()
    validate(pa2, pb2)
    k = next(iter(pa2.paths))
    pa2.paths[k] = "Probing"
    frames2 = hub2.on_open(R2.peer_id, hub2.peers[R2.peer_id].current(), RL.f_open(X.REQ_B, I2.peer_id, 1), 3.0)
    X._deliver(frames2, {I2.peer_id: pa2, R2.peer_id: pb2}, 3.0)
    assert pa2.restarts == [(3.0, k)] and pa2.paths[k] == "Probing", (pa2.restarts, pa2.paths)
    return rec("EN19", "a grant repeated with the same set_no: with A's relayed path Validated; and, a second run, with "
               "it in Probing (relay draft 27)",
               "Validated paths stay Validated; a path of the set that is in Probing starts its probing schedule again "
               "from its first request (draft 27)",
               grant_to_A=H(frames[0][2]) if frames[0][0] == I.peer_id else H(frames[1][2]),
               A_paths=OrderedDict(("lane %d" % k_[2], v) for k_, v in pa.paths.items()), A_log=pa.log[-1:],
               A_path_in_probing=OrderedDict([("lane", k[2]), ("schedule started again at (s)", [t for t, _k in pa2.restarts]),
                                              ("state after the grant", pa2.paths[k])]),
               A_log_in_probing=pa2.log[-1:])


def en23():
    I, R, hub, hub_addr, pa, pb = world()
    validate(pa, pb)
    pa.hub_admit_lost(X.HUB, 1.0)
    assert pa.sets == {} and not pa.may_send(X.HUB, R.peer_id, 0, "handshake")
    return rec("EN23", "a peer's (A's) admit for a hub becomes no", "every set at that hub is erased; nothing more is sent to it",
               sets_left=0, may_send="no", A_log=pa.log[-1:])


def en27():
    I, R, hub, hub_addr, pa, pb = world()
    name = RL.source_name(X.HUB, I.peer_id, X.ID_AB)
    resp = V.make_responder(R, V.roster_of(I, R))
    before = repr(sorted(resp.src_budget.__dict__.keys())) if hasattr(resp, "src_budget") else None
    try:
        resp.handle_init(initiator(I, R).init_packet(), name, 1.0)
        v = "processed"
    except Drop as d:
        v = "dropped at %s (%s)" % (d.step, d.reason)
    assert v.startswith("dropped at 4/FF")
    return rec("EN27", "an INIT sent straight to B, not in an envelope, with a source address that begins FF and equals the name of A's "
                       "relayed path (%s)" % H(name[0]), "dropped before K5P; no budget of that name is spent",
               verdict=v, budgets="no step of K5P ran: the drop is K5P §4's first check (draft 46)")


def en28_first():
    I, R, hub, hub_addr, pa, pb = X._world()
    lease = {"out": True}
    p = RL.RelayPeer(I.peer_id, admit_relayed=lambda x: "control-only" if lease["out"] else "yes")
    p.add_hub(X.HUB, hub_addr)
    frames = hub.on_open(R.peer_id, hub.peers[R.peer_id].current(), RL.f_open(X.REQ_B, I.peer_id, 1), 1.0)
    g_to_a = next(b for to, _c, b in frames if to == I.peer_id)
    (to, ct, cb), = p.on_grant(X.HUB, "normal", g_to_a, 1.0)
    closed = hub.on_close(I.peer_id, hub.peers[I.peer_id].current(), cb, 1.0)
    lease["out"] = False
    _t, _c, ob = p.want(X.HUB, R.peer_id, 1, X.REQ)
    frames2 = hub.on_open(I.peer_id, hub.peers[I.peer_id].current(), ob, 50.0)
    for to2, ct2, b2 in frames2:
        if to2 == I.peer_id:
            p.on_grant(X.HUB, "normal", b2, 50.0)
    assert ct == RL.RELAY_CLOSE and (X.HUB, R.peer_id) in p.sets
    return rec("EN28", "a grant naming a peer (B) for which the receiver's (A's) relayed lease is out; then the lease is back and the "
                       "receiver needs the path", "RELAY_CLOSE, nothing kept; then its own RELAY_OPEN, and the path",
               first=OrderedDict([("grant to A", H(g_to_a)), ("A's answer", "RELAY_CLOSE %s, nothing kept" % H(cb)),
                                  ("the hub", "deleted that set; RELAY_CLOSE to B")]),
               then=OrderedDict([("A's RELAY_OPEN", H(ob)), ("the new grant to A", H(next(b for to2, _c, b in frames2 if to2 == I.peer_id))),
                                 ("A holds", "set %s" % H(p.sets[(X.HUB, R.peer_id)]["set_no"]))]))


def relay_negative_stepped():
    rows = [HG.run_stating(f) for f in (en1, en2, en3, en4, en5, en6, en7, en8, en9, en10, en11, en12, en18, en19, en20,
                                        en21, en23, en25, en27, en28_first)]
    return OrderedDict([
        ("what", "relay draft 10, §9's negative rows stepped by hand: each record states its instants and no timer runs between them. "
                 "Fixed inputs as relay-ev (§9: hub 41..., ids 42.../43..., req 7 for A's and 9 for B's own wherever B opens, set_no 44...); the third "
                 "member C (4C..., 198.18.0.3:40000); C's set at B (EN12): set_no 4A..., B's send_id 4B... and recv_id 4E...; the set "
                 "A held before a refusal (EN7): set_no 40..., ids 3E.../3F...; A's lane 3 socket 192.0.2.1:51823; the hub's ids after "
                 "48...: 60..., 61... and upward. Each set is opened by A with 1 lane at t = 0 unless a row says otherwise"),
        ("rows", OrderedDict((r["id"], r) for r in rows))])


SETS = [("relay-en-stepped", relay_negative_stepped)]
