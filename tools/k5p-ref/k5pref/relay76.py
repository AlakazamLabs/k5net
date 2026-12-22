"""Relay rows the job 76 audit found unexercised (k5p-relay-v1.md draft 11), as records: group A in full and nine rows of
group B. Each record asserts what its row requires; each rule is a method of relay.py, so a test can put a mutation in
place of it. The fixed inputs are §9's (relayvec.py, relayneg.py) unless a record names others."""

import copy
import pickle
from collections import OrderedDict

from . import handgiven as HG
from . import stated as ST
from . import fixtures as F
from . import relay as RL
from . import relayclock as RC
from . import relayneg as RN
from . import relayvec as X
from . import vectors as V
from .budgets import SourceBudget
from .primitives import HASH
from .wire import Drop, rep

H = bytes.hex
def new_a():
    """A's peer_id after its device key is replaced (R2.6); any value not in use. Stated in the record."""
    return ST.state("A's peer_id after its device key is replaced (16 bytes)", rep(0xA7, 16))


def rec(rid, rows, inp, required, **observed):
    return OrderedDict([("id", rid), ("rows", rows), ("input", inp), ("required", required)] + list(observed.items()))


def verdict(fn):
    try:
        return "taken", fn()
    except Drop as d:
        return "dropped at %s (%s)" % (d.step, d.reason), None


def hub_frames(frames):
    return [OrderedDict([("to", to.hex()[:8]), ("frame", RL.FRAME_NAMES[ct]), ("body", H(b))]) for to, ct, b in frames]


# ---------------------------------------------------------------------------------------------------- group A

def hub_state(h):
    """Everything a hub holds, but what it sent (the output) and the queue (empty after a flush)."""
    sets = sorted((ps.set_no, ps.a, ps.b, ps.lanes, sorted(ps.ids.items()), ps.last_forward, ps.last_repeat, ps.size,
                   sorted((k, tuple(v)) for k, v in ps.buckets.items()), sorted(ps.counts.items()))
                  for ps in h.sets.values())
    table = sorted((k, v[0], v[1], v[2], v[3].set_no) for k, v in h.table.items())
    peers = sorted((pid, hp.admit, pickle.dumps(hp.sessions), pickle.dumps(list(hp.paths.items())), hp.size)
                   for pid, hp in h.peers.items())
    return pickle.dumps((sets, table, peers, sorted(h.drops.items()), list(h._ids), h._set_no, list(h.log)))


def r0_1_hub_reads_nothing():
    """§0, §4 (RL4): every byte past 10 varied; the same verdict, the same bytes out, the same hub state."""
    I, R, hub, hub_addr, pa, pb = RN.world()
    inner = bytes([0x04]) + bytes((7 * i + 3) & 0xFF for i in range(1, 64))
    d0 = RL.envelope(X.ID_AB, inner)
    variants = [("as made", d0)]
    for i in range(10, len(d0)):
        variants.append(("byte %d xor ff" % i, d0[:i] + bytes([d0[i] ^ 0xFF]) + d0[i + 1:]))
    for i in (10, len(d0) - 1):
        for x in range(256):
            if x != d0[i] and x != d0[i] ^ 0xFF:
                variants.append(("byte %d = %02x" % (i, x), d0[:i] + bytes([x]) + d0[i + 1:]))
    base_state = None
    outs = []
    for label, d in variants:
        h = copy.deepcopy(hub)
        r = h.receive(d, X.A_ADDR, 1.0)
        out = h.flush()
        assert r == ("queued", 0), (label, r)
        assert out == [(R.peer_id, X.B_ADDR, d, "")], (label, out)       # once, to B, the same bytes; nothing to A
        st = hub_state(h)
        if base_state is None:
            base_state = st
        assert st == base_state, label
        outs.append(d)
    digest = HASH(b"".join(outs)).hex()
    return rec("R0.1-R4.10", ["R0.1 (§0: a hub opens nothing; a relayed packet changes only counters and one timestamp)",
                              "R4.10 (§4: the hub doesn't read past byte 10, keeps no copy, sends nothing back)"],
               "A's envelope of %d bytes under 42... from A's address; then %d variants: each byte from 10 to %d xored with "
               "ff, and every other value of byte 10 (the inner packet's type) and of the last byte; each given to a copy "
               "of the hub in the same state at t=1" % (len(d0), len(variants) - 1, len(d0) - 1),
               "every one is forwarded once, to B, with the same bytes it arrived with, nothing to A; and the hub's state "
               "after it (sets, ids, buckets, counters, the time of the last forward, its tables, its log) is the same for "
               "every one",
               envelope=H(d0), variants=len(variants) - 1,
               observed="all %d forwarded once to B unchanged; the hub's state the same after each" % len(variants),
               sha256_of_every_datagram_forwarded_in_order=digest)


def r2_6_device_key_replaced():
    """§2, §7 row 1: a device key replaced: the sets that name the old peer_id die; the new one opens its own."""
    NEW_A = new_a()
    I, R, hub, hub_addr, pa, pb = RN.world()
    assert hub.set_of(I.peer_id, R.peer_id) is not None
    closes = hub.key_replaced(I.peer_id, RL.HubPeer(NEW_A, X.A_ADDR, lanes=4, size=1472), 2.0)
    assert [(to, ct) for to, ct, _b in closes] == [(R.peer_id, RL.RELAY_CLOSE)], closes
    assert hub.set_of(I.peer_id, R.peer_id) is None and X.ID_AB not in hub.table and X.ID_BA not in hub.table
    for to, ct, b in closes:
        pb.on_frame(X.HUB, "normal", ct, b, 2.0)
    assert (X.HUB, I.peer_id) not in pb.sets
    old = hub.receive(RL.envelope(X.ID_AB, RN.tx()), X.A_ADDR, 2.5)
    assert old == ("dropped", "step 2: path_id not in the table"), old
    grants = hub.on_open(NEW_A, hub.peers[NEW_A].current(), RL.f_open(X.REQ, R.peer_id, 1), 3.0)
    assert [(to, ct) for to, ct, _b in grants] == [(NEW_A, RL.RELAY_GRANT), (R.peer_id, RL.RELAY_GRANT)]
    g_b = RL.parse_grant(grants[1][2])
    assert g_b["peer_id"] == NEW_A and g_b["set_no"] != X.SET_NO
    assert not {X.ID_AB, X.ID_BA} & {i for pair in g_b["ids"] for i in pair}
    pb.on_frame(X.HUB, "normal", RL.RELAY_GRANT, grants[1][2], 3.0)
    assert (X.HUB, NEW_A) in pb.sets and (X.HUB, I.peer_id) not in pb.sets
    return rec("R2.6", ["R2.6 (§2: a machine whose device key is replaced has a new peer_id; every set naming the old one "
                        "dies by §7's first row, and the new one opens its own)"],
               "A's set with B (set_no 44..., ids 42.../43...); at t=2 A's device key is replaced (Control §3.4, change "
               "0x04): its new peer_id a7... (a7 sixteen times), the same address; at t=2.5 an envelope under 42... from "
               "A's address; at t=3 the new peer_id opens to B",
               "the set dies in the step that applies the change: RELAY_CLOSE to B, the old ids out of the table, the "
               "envelope dropped at step 2; the new peer_id's open makes a set of its own (fresh ids, the next set_no), "
               "granted to B under the new peer_id",
               at_the_change=hub_frames(closes), B_after_the_close="no set naming the old peer_id",
               envelope_under_the_old_id=old[1], new_peer_ids_grants=hub_frames(grants),
               B_holds="a set naming a7... (set_no %s); none naming the old peer_id" % H(g_b["set_no"]))


def r4_17_data_with_lease_out():
    """§4 peer step 5: data on a relayed path while the relayed lease for that peer is out: dropped after it
    authenticates, and counted."""
    x = V.chain_run(X.SUITE)
    si2, sr2 = x["si2"], x["sr2"]
    I, R, hub, hub_addr, pa, pb = X._world()
    X._open(I, R, hub, pa, pb, 1)
    lease = {"out": False}
    pb.admit_relayed = lambda p: "control-only" if lease["out"] else "yes"
    sessions = {sr2.local_index: (sr2, I.peer_id)}
    p1 = RL.envelope(X.ID_AB, si2.seal(F.ip_packet, lane=0))
    v1, out1 = verdict(lambda: pb.deliver_transport(p1, hub_addr, sessions, 1.0))
    lease["out"] = True
    p2 = RL.envelope(X.ID_AB, si2.seal(F.ip_packet, lane=0))
    v2, _ = verdict(lambda: pb.deliver_transport(p2, hub_addr, sessions, 2.0))
    counted = dict(pb.drops)
    lease["out"] = False
    v3, _ = verdict(lambda: pb.deliver_transport(p2, hub_addr, sessions, 3.0))
    p4 = RL.envelope(X.ID_AB, si2.seal(F.ip_packet, lane=0))
    v4, out4 = verdict(lambda: pb.deliver_transport(p4, hub_addr, sessions, 4.0))
    assert v1 == "taken" and out1[0] == "ip", v1
    assert v2.startswith("dropped at relay 4/5"), v2
    assert counted.get("relay 4/5: data on a relayed path with the relayed lease out") == 1, counted
    assert v3.startswith("dropped at") and "relay 4/5" not in v3, v3          # a replay: the first time it authenticated
    assert v4 == "taken" and out4[0] == "ip", v4
    assert pb.credits == {(X.HUB, I.peer_id, 0): 2}, pb.credits
    return rec("R4.17", ["R4.17 (§4 peer step 5, Control §6.3 rule 5: data that arrives on a relayed path while the "
                         "machine's relayed lease for that peer is out is dropped after it authenticates)"],
               "B holds its set with A (ids 42.../43...). A's IP packets (V3's test packet) in transport packets on A's "
               "normal session with B (set 1, chain run), each in an envelope under 42... from the hub's address: one with "
               "B's relayed lease for A holding; one sealed after it, arriving at t=2 while the lease is out (in the step "
               "it runs out, before B's own §7 erase); the same envelope again at t=3 with the lease back; a third packet "
               "at t=4",
               "the first is delivered; the second authenticates and is then dropped and counted (relay 4/5): no data is "
               "delivered and the path is not credited; given again it is a replay, which shows it authenticated the "
               "first time; the third is delivered",
               lease_holds=OrderedDict([("envelope", H(p1)), ("verdict", "delivered (%s)" % out1[0])]),
               lease_out=OrderedDict([("envelope", H(p2)), ("verdict", v2), ("counted", counted)]),
               the_same_again_lease_back=OrderedDict([("verdict", v3)]),
               lease_back=OrderedDict([("envelope", H(p4)), ("verdict", "delivered (%s)" % out4[0])]),
               path_credited="2 packets (the first and the last)")


def r8_2_unused_ctypes():
    """§8: ctypes 0x3D-0x3F are unused: dropped and counted at a hub and at a peer, nothing changes."""
    I, R, hub, hub_addr, pa, pb = RN.world()
    before_hub, before_a = hub_state(hub), pickle.dumps(pa.sets)
    rows = []
    for ct in (0x3D, 0x3E, 0x3F):
        body = RL.f_open(X.REQ, R.peer_id, 1)
        vh, _ = verdict(lambda: hub.on_frame(I.peer_id, hub.peers[I.peer_id].current(), ct, body, 1.0))
        vp, _ = verdict(lambda: pa.on_frame(X.HUB, "normal", ct, body, 1.0))
        assert vh.startswith("dropped at relay 3/frame") and vp.startswith("dropped at relay 3/frame"), (vh, vp)
        rows.append(OrderedDict([("ctype", "0x%02X" % ct), ("body", H(body)), ("at the hub (from A)", vh),
                                 ("at A (from the hub)", vp)]))
    hub_counts = {k: v for k, v in hub.drops.items() if "does not take" in k}
    assert len(hub_counts) == 3 and all(v == 1 for v in hub_counts.values()), hub_counts
    assert sum(1 for k in pa.drops if "not a frame a peer takes" in k) == 3
    hub.drops = OrderedDict((k, v) for k, v in hub.drops.items() if k not in hub_counts)
    assert hub_state(hub) == before_hub and pickle.dumps(pa.sets) == before_a
    return rec("R8.2", ["R8.2 (§8: ctype values 0x3D-0x3F are unused; K5P §8.1: an unknown ctype is dropped and counted)"],
               "on A's normal session with the hub, a control frame of ctype 0x3D, 0x3E and 0x3F (each with a "
               "RELAY_OPEN's body), from A to the hub and from the hub to A",
               "each dropped and counted, at the hub and at A; nothing else changes",
               frames=rows, hub_counted=hub_counts, A_counted=OrderedDict((k, v) for k, v in pa.drops.items()))


def r3_1_normal_sessions_only():
    """§3: the relay's frames only on a normal session, in either direction; and each only in its direction."""
    I, R, hub, hub_addr, pa, pb = X._world()
    frames = hub.on_open(R.peer_id, hub.peers[R.peer_id].current(), RL.f_open(X.REQ_B, I.peer_id, 1), 1.0)
    grant_a = next(b for to, _c, b in frames if to == I.peer_id)
    size_a = RL.f_size(R.peer_id, 1440, X.SET_NO)
    close_a = RL.f_close(R.peer_id, X.SET_NO)
    pa.reqs[(X.HUB, X.REQ)] = R.peer_id
    refuse_a = RL.f_refuse(X.REQ, RL.REFUSE_NO_SESSION)
    at_a = []
    for kind in ("restricted", "control-only", "join"):
        for ct, body in ((RL.RELAY_GRANT, grant_a), (RL.RELAY_REFUSE, refuse_a), (RL.RELAY_CLOSE, close_a),
                         (RL.RELAY_SIZE, size_a)):
            v, out = verdict(lambda: pa.on_frame(X.HUB, kind, ct, body, 1.0))
            assert v.startswith("dropped at relay 3/session") and out is None, (kind, ct, v)
            assert not pa.sets and not pa.paths and not pa.waits, (kind, ct)
            at_a.append(OrderedDict([("session", kind), ("frame", RL.FRAME_NAMES[ct]), ("body", H(body)), ("verdict", v),
                                     ("answered", "nothing")]))
    v_ok, out_ok = verdict(lambda: pa.on_frame(X.HUB, "normal", RL.RELAY_GRANT, grant_a, 1.0))
    assert v_ok == "taken" and out_ok == [] and (X.HUB, R.peer_id) in pa.sets
    at_hub = []
    for kind in ("restricted", "control-only", "join"):
        sess = dict(kind=kind, lanes=4, current=False, counts=True, alive=True)
        for ct, body in ((RL.RELAY_OPEN, RL.f_open(X.REQ, R.peer_id, 1)), (RL.RELAY_CLOSE, RL.f_close(R.peer_id, X.SET_NO))):
            v, _ = verdict(lambda: hub.on_frame(I.peer_id, sess, ct, body, 1.0))
            assert v.startswith("dropped at relay 3/session"), (kind, ct, v)
            assert hub.set_of(I.peer_id, R.peer_id).set_no == X.SET_NO
            at_hub.append(OrderedDict([("session", kind), ("frame", RL.FRAME_NAMES[ct]), ("verdict", v)]))
    wrong_way = []
    for ct, body in ((RL.RELAY_GRANT, grant_a), (RL.RELAY_REFUSE, refuse_a), (RL.RELAY_SIZE, size_a)):
        v, _ = verdict(lambda: hub.on_frame(I.peer_id, hub.peers[I.peer_id].current(), ct, body, 1.0))
        assert v.startswith("dropped at relay 3/frame"), v
        wrong_way.append(OrderedDict([("at the hub, from A", RL.FRAME_NAMES[ct]), ("verdict", v)]))
    v, _ = verdict(lambda: pa.on_frame(X.HUB, "normal", RL.RELAY_OPEN, RL.f_open(X.REQ, R.peer_id, 1), 1.0))
    assert v.startswith("dropped at relay 3/frame"), v
    wrong_way.append(OrderedDict([("at A, from the hub", "RELAY_OPEN"), ("verdict", v)]))
    assert hub.set_of(I.peer_id, R.peer_id).set_no == X.SET_NO and pa.sets[(X.HUB, R.peer_id)]["set_no"] == X.SET_NO
    return rec("R3.1", ["R3.1 (§3: the relay's frames travel only on a normal session; a restricted, control-only or join "
                        "session carries none of them in either direction)", "§3's direction column"],
               "a RELAY_GRANT the hub made for A (B opened, req 9), and a RELAY_REFUSE, RELAY_CLOSE and RELAY_SIZE for A, "
               "each given to A on a restricted, a control-only and a join session with the hub; the grant then on a "
               "normal session; RELAY_OPEN and RELAY_CLOSE from A on each of those session kinds at the hub; and each frame "
               "the wrong way",
               "on a restricted, control-only or join session each is dropped and counted, nothing is kept and nothing is "
               "answered; on the normal session the grant is taken; at the hub, nothing on those sessions changes the set; "
               "a frame the wrong way is dropped",
               at_A=at_a, the_grant_on_a_normal_session="taken: the set stored, its path in Probing", at_the_hub=at_hub,
               the_wrong_way=wrong_way, A_counted=OrderedDict(pa.drops))


def r3_19_open_from_unadmitted():
    """§3 step 1: admit(A) must be yes."""
    out = []
    for admit in ("control-only", "no"):
        I, R, hub, hub_addr, pa, pb = X._world()
        hub.peers[I.peer_id].admit = admit
        v, _ = verdict(lambda: hub.on_open(I.peer_id, hub.peers[I.peer_id].current(), RL.f_open(X.REQ, R.peer_id, 1), 1.0))
        assert v.startswith("dropped at relay 3/1") and not hub.sets and not hub.table, v
        out.append(OrderedDict([("admit(A) at the hub", admit), ("verdict", v), ("sets made", 0), ("frames sent", 0)]))
    return rec("R3.19", ["R3.19 (§3 step 1: the frame came on a normal session with A, and admit(A) is yes; else drop)"],
               "A's RELAY_OPEN naming B on A's normal session with the hub (still alive), while the hub's working state "
               "gives A admit control-only; then no",
               "dropped, each time: no answer, no set", cases=out)


def r3_30_grants_after_a_start():
    """§3 "After a start": every grant is closed until a heartbeat or a re-arm."""
    I, R, hub, hub_addr, pa, pb = X._world()
    pa.started(0.0)
    frames = hub.on_open(R.peer_id, hub.peers[R.peer_id].current(), RL.f_open(X.REQ_B, I.peer_id, 1), 1.0)
    g = next(b for to, _c, b in frames if to == I.peer_id)
    ans = pa.on_frame(X.HUB, "normal", RL.RELAY_GRANT, g, 1.0)
    assert [ct for _to, ct, _b in ans] == [RL.RELAY_CLOSE] and not pa.sets and not pa.paths, ans
    closed = hub.on_frame(I.peer_id, hub.peers[I.peer_id].current(), RL.RELAY_CLOSE, ans[0][2], 1.0)
    assert hub.set_of(I.peer_id, R.peer_id) is None and [(to, ct) for to, ct, _b in closed] == [(R.peer_id, RL.RELAY_CLOSE)]
    pa.lease_back(5.0)
    _h, _c, ob = pa.want(X.HUB, R.peer_id, 1, X.REQ, now=5.0)
    frames2 = hub.on_open(I.peer_id, hub.peers[I.peer_id].current(), ob, 5.0)
    g2 = next(b for to, _c, b in frames2 if to == I.peer_id)
    assert pa.on_frame(X.HUB, "normal", RL.RELAY_GRANT, g2, 5.0) == [] and (X.HUB, R.peer_id) in pa.sets
    return rec("R3.30", ["R3.30 (§3: after a start a machine holds no lease until it has accepted a heartbeat or been "
                         "re-armed by its hubs, so until then it closes every grant it is sent)"],
               "A starts at t=0 with no relayed lease; at t=1 B opens to A (req 9) and the hub grants to both; at t=5 A "
               "accepts a heartbeat, needs the path and opens (req 7)",
               "at t=1 A answers the grant with RELAY_CLOSE and keeps nothing, and the hub deletes the set and tells B; at "
               "t=5 A's own open is granted and the set is kept",
               grant_at_1=H(g), A_answers=hub_frames(ans), the_hub_then=hub_frames(closed), A_open_at_5=H(ob),
               grant_at_5=H(g2), A_holds="set %s" % H(pa.sets[(X.HUB, R.peer_id)]["set_no"]), A_log=pa.log)


def r7_8_own_state_erases():
    """§7 (draft 12): a peer erases its ids, and sends RELAY_CLOSE for the set to the hub, when its own admit for the other
    peer on a relayed path stops being yes (removed, suspended, the relayed lease run out) or its state stops letting them
    talk."""
    I, R, hub, hub_addr, pa, pb = RN.world()
    frames = hub.on_open(I.peer_id, hub.peers[I.peer_id].current(), RL.f_open(8, RN.C_PID, 1), 1.0)
    for to, ct, b in frames:
        if to == I.peer_id:
            pa.on_frame(X.HUB, "normal", ct, b, 1.0)
    set_c = pa.sets[(X.HUB, RN.C_PID)]["set_no"]
    assert set(pa.sets) == {(X.HUB, R.peer_id), (X.HUB, RN.C_PID)}
    state = {"admit": {R.peer_id: "yes", RN.C_PID: "yes"}, "talk": {R.peer_id: True, RN.C_PID: True}}
    pa.admit_relayed = lambda p: state["admit"].get(p, "no")
    pa.may_talk = lambda p: state["talk"].get(p, False)
    nothing = pa.state_changed(2.0)
    state["admit"][R.peer_id] = "no"
    c1 = pa.state_changed(3.0)
    state["talk"][RN.C_PID] = False
    c2 = pa.state_changed(4.0)
    v, _ = verdict(lambda: pa.receive(RL.envelope(X.ID_BA, RN.tx()), hub_addr))
    assert nothing == [] and not pa.sets and not pa.paths
    assert c1 == [(X.HUB, RL.RELAY_CLOSE, RL.f_close(R.peer_id, X.SET_NO))], c1
    assert c2 == [(X.HUB, RL.RELAY_CLOSE, RL.f_close(RN.C_PID, set_c))], c2
    assert v.startswith("dropped at relay 4/2"), v
    told = hub.on_frame(I.peer_id, hub.peers[I.peer_id].current(), RL.RELAY_CLOSE, c1[0][2], 3.0)
    assert [(to, ct) for to, ct, _b in told] == [(R.peer_id, RL.RELAY_CLOSE)] and hub.set_of(I.peer_id, R.peer_id) is None
    # the relayed lease runs out: the same
    I2, R2, hub2, hub_addr2, pa2, pb2 = RN.world()
    pa2.lease_armed = False
    c3 = pa2.state_changed(5.0)
    assert c3 == [(X.HUB, RL.RELAY_CLOSE, RL.f_close(R2.peer_id, X.SET_NO))] and not pa2.sets, c3
    return rec("R7.8", ["R7.8 (§7, relay draft 12: a peer erases its ids for a set, and sends RELAY_CLOSE for it to the hub, "
                        "when its own admit for the other peer on a relayed path stops being yes (removed, suspended, or "
                        "the relayed lease run out) or its state stops letting them talk)"],
               "A holds its set with B (42.../43...) and one with C (A opened at t=1, req 8); at t=2 nothing changes; at "
               "t=3 A's own state stops admitting B; at t=4 A's policy stops letting A and C talk; then an envelope from "
               "the hub under 43..., B's old id toward A; the hub given A's close for B's set. In a second run, A's "
               "relayed lease runs out at t=5 while it holds its set with B",
               "nothing at t=2; at t=3 B's set erased and RELAY_CLOSE (B, its set_no) sent to the hub, which deletes the "
               "set and tells B; at t=4 C's set erased and its RELAY_CLOSE sent; the envelope dropped at peer step 2; the "
               "lease running out erases the set and sends its RELAY_CLOSE the same way",
               erased_at_2=[], closes_at_3=hub_frames([(X.HUB,) + c[1:] for c in c1]),
               the_hub_on_that_close=hub_frames(told), closes_at_4=hub_frames([(X.HUB,) + c[1:] for c in c2]),
               envelope_under_the_old_id=v, lease_runs_out=hub_frames([(X.HUB,) + c[1:] for c in c3]), A_log=pa.log)


def r8_1_peer_drops_sub():
    """§8: a peer drops every envelope whose sub is not 0x00."""
    I, R, hub, hub_addr, pa, pb = RN.world()
    out = []
    for sub in (0x01, 0x02, 0x80, 0xFF):
        d = RL.envelope(X.ID_BA, RN.tx(), sub=sub)
        v, _ = verdict(lambda: pa.receive(d, hub_addr))
        assert v.startswith("dropped at relay 4/2"), (sub, v)
        out.append(OrderedDict([("sub", "%02x" % sub), ("envelope", H(d)), ("verdict", v)]))
    v0, got = verdict(lambda: pa.receive(RL.envelope(X.ID_BA, RN.tx()), hub_addr))
    assert v0 == "taken" and got[1] == R.peer_id
    return rec("R8.1", ["R8.1 (§8: sub 0x01 is reserved; a hub and a peer drop every envelope whose sub is not 0x00; the "
                        "hub's side is EN1)"],
               "envelopes from the hub's address under 43... (B's id toward A), sub 01, 02, 80 and ff; then sub 00",
               "each with sub other than 00 dropped at A; sub 00 taken (from B, lane 0)", envelopes=out,
               sub_00="taken: from B, lane 0")


# ---------------------------------------------------------------------------------------------------- group B

def r2_4_fresh_ids():
    """§2: a new id differs from every id in the live table (drawn again)."""
    I, R, hub, hub_addr, pa, pb = RN.world()
    hub._ids = [X.ID_AB, rep(0x47, 8), rep(0x48, 8)]
    frames = hub.on_open(RN.C_PID, hub.peers[RN.C_PID].current(), RL.f_open(5, R.peer_id, 1), 1.0)
    g_c = RL.parse_grant(next(b for to, _c, b in frames if to == RN.C_PID))
    assert g_c["ids"] == [(rep(0x47, 8), rep(0x48, 8))], g_c["ids"]
    assert hub.table[X.ID_AB][:3] == (I.peer_id, 0, R.peer_id)
    a = hub.receive(RL.envelope(X.ID_AB, RN.tx()), X.A_ADDR, 2.0)
    c = hub.receive(RL.envelope(rep(0x47, 8), RN.tx()), RN.C_ADDR, 2.0)
    sent = hub.flush()
    assert a == ("queued", 0) and c == ("queued", 0) and [s[0] for s in sent] == [R.peer_id, R.peer_id], (a, c)
    return rec("R2.4", ["R2.4 (§2: a new id MUST differ from every id in the hub's live table, drawn again if not; an id is "
                        "never given to another pair while its set lives)"],
               "A's set with B lives (42... A to B, 43... B to A); the hub's randomness then gives 42..., 47..., 48...; C "
               "opens to B (req 5, 1 lane); then an envelope from A under 42... and one from C under 47...",
               "42... is drawn again: C's set has 47... (C to B) and 48... (B to C); 42... still names A to B, and both "
               "envelopes go to B",
               C_grant=hub_frames([f for f in frames if f[0] == RN.C_PID]), A_under_42="forwarded to B",
               C_under_47="forwarded to B", hub_log=hub.log)


def r3_24_one_repeat_a_second():
    """§3 step 5: at most one repeated grant per set per second."""
    I, R, hub, hub_addr, pa, pb = X._world()
    out = []
    for t in (0.0, 0.5, 0.9, 1.5, 1.6, 2.5):
        frames = hub.on_open(I.peer_id, hub.peers[I.peer_id].current(), RL.f_open(X.REQ, R.peer_id, 1), t)
        out.append((t, [(to, ct) for to, ct, _b in frames]))
    both = [(I.peer_id, RL.RELAY_GRANT), (R.peer_id, RL.RELAY_GRANT)]
    assert [x[1] for x in out] == [both, both, [], both, [], both], out
    assert len(hub.sets) == 1
    return rec("R3.24", ["R3.24 (§3 step 5: a set that exists: its RELAY_GRANT again, to A and to B; at most one such repeat "
                         "per set per second)"],
               "A's RELAY_OPEN naming B (1 lane) at t = 0, 0.5, 0.9, 1.5, 1.6 and 2.5",
               "t=0 makes the set and grants to both; t=0.5 repeats the grant to both; t=0.9 sends nothing; t=1.5 repeats; "
               "t=1.6 nothing; t=2.5 repeats; one set throughout",
               answers=[OrderedDict([("t", t), ("frames", ["%s to %s" % (RL.FRAME_NAMES[ct], to.hex()[:8]) for to, ct in f])])
                        for t, f in out], hub_log=hub.log)


def r4_6_no_path_to_receiver():
    """§4 step 6: no Validated or Suspect path to B: dropped and counted."""
    I, R, hub, hub_addr, pa, pb = RN.world()
    out = []
    for label, paths in (("B's path at the hub in Probing", {0: [X.B_ADDR, "Probing"]}), ("no path to B", {}),
                         ("B's path Suspect", {0: [X.B_ADDR, "Suspect"]})):
        hub.peers[R.peer_id].paths = OrderedDict(paths)
        r = hub.receive(RL.envelope(X.ID_AB, RN.tx()), X.A_ADDR, 1.0)
        sent = hub.flush()
        out.append(OrderedDict([("case", label), ("verdict", r[0] if r[0] == "queued" else r[1]),
                                ("sent to", [to.hex()[:8] for to, _a, _d, _n in sent])]))
        if label == "B's path Suspect":
            assert r == ("queued", 0) and len(sent) == 1, r
        else:
            assert r == ("dropped", "step 6: no Validated or Suspect path to the receiver") and sent == [], (label, r)
    counts = dict(hub.set_of(I.peer_id, R.peer_id).counts)
    assert counts == {"step 6: no Validated or Suspect path to the receiver": 2}, counts
    return rec("R4.6", ["R4.6 (§4 step 6: if the hub has no Validated or Suspect path to B, it drops and counts)"],
               "an envelope from A under 42... while the hub's path to B is Probing; while it has none; while it is Suspect",
               "dropped and counted the first two times, nothing sent; forwarded while Suspect", cases=out,
               counted_on_the_set=counts)


def r6_1_byte_bucket():
    """§4 step 4, §6: a token bucket in bytes per path set per direction: 100 Mbit/s, 2 MB (2,000,000 bytes) deep."""
    I, R, hub, hub_addr, pa, pb = RN.world()
    hub.peers[I.peer_id].size = 1472
    inner = b"\x06" + bytes(1389)
    d_ab, d_ba = RL.envelope(X.ID_AB, inner), RL.envelope(X.ID_BA, inner)
    assert len(d_ab) == 1400

    def burst(d, src, n, t):
        res = [hub.receive(d, src, t)[0] for _ in range(n)]
        return res.count("queued"), res.index("dropped") if "dropped" in res else None

    ab = burst(d_ab, X.A_ADDR, 1430, 1.0)
    ba = burst(d_ba, X.B_ADDR, 1430, 1.0)
    later = burst(d_ab, X.A_ADDR, 10, 1.001)
    hub.flush()
    counts = dict(hub.set_of(I.peer_id, R.peer_id).counts)
    assert ab == (1428, 1428) and ba == (1428, 1428) and later == (9, 9), (ab, ba, later)
    assert counts == {"step 4: over the set's limit": 5}, counts
    return rec("R6.1", ["R6.1 (§4 step 4 and §6: per path set, per direction, a token bucket in bytes; default 100 Mbit/s, 2 "
                        "MB deep; over it the hub drops and counts)"],
               "envelopes of 1,400 bytes on A and B's set: 1,430 from A under 42... at t=1; 1,430 from B under 43... at "
               "t=1; 10 more from A at t=1.001",
               "the bucket is 2,000,000 bytes deep and refills at 12,500,000 bytes a second: at t=1 the first 1,428 of each "
               "direction pass (1,999,200 bytes) and the 1,429th is dropped, each direction on its own; at t=1.001 A's "
               "bucket holds 800 + 12,500 bytes, so 9 more pass and the 10th is dropped; each drop is counted on the set",
               A_to_B_at_1=OrderedDict([("passed", ab[0]), ("first dropped", ab[1] + 1)]),
               B_to_A_at_1=OrderedDict([("passed", ba[0]), ("first dropped", ba[1] + 1)]),
               A_to_B_at_1_001=OrderedDict([("passed", later[0]), ("first dropped", later[1] + 1)]),
               counted_on_the_set=counts)


def r3_18_refusal_waits():
    """§3: after code 3 or 4 a pair is asked again at the next need, not sooner than 10 seconds later, doubling to 10
    minutes."""
    def run(code, until, b_back=None):
        I, R, hub, hub_addr, pa, pb = X._world()
        if code == RL.REFUSE_NO_SESSION:
            hub.peers[R.peer_id].sessions[0]["alive"] = False
        else:
            hub.per_peer = 0
        opens, answers = [], []
        for t in range(0, until + 1):
            if b_back is not None and t == b_back:
                hub.peers[R.peer_id].sessions[0]["alive"] = True
            if (X.HUB, R.peer_id) in pa.sets:
                continue
            f = pa.want(X.HUB, R.peer_id, 1, X.REQ, now=float(t))       # it needs the path at every second
            if f is None:
                continue
            opens.append(t)
            for to, ct, b in hub.on_open(I.peer_id, hub.peers[I.peer_id].current(), f[2], float(t)):
                if to == I.peer_id:
                    pa.on_frame(X.HUB, "normal", ct, b, float(t))
                    answers.append((t, RL.FRAME_NAMES[ct]))
        return opens, answers, pa
    o3, a3, p3 = run(RL.REFUSE_NO_SESSION, 1900, b_back=1300)
    assert o3 == [0, 10, 30, 70, 150, 310, 630, 1230, 1830], o3
    assert [a for _t, a in a3] == ["RELAY_REFUSE"] * 8 + ["RELAY_GRANT"] and not p3.waits
    o4, a4, _p4 = run(RL.REFUSE_LIMIT, 80)
    assert o4 == [0, 10, 30, 70], o4
    return rec("R3.18", ["R3.18 (§3: a RELAY_REFUSE with code 3 or 4 is asked again at the next need, not sooner than 10 "
                         "seconds later and doubling to 10 minutes)"],
               "A needs a relayed path to B at every second from t=0. Case code 3: B has no session with the hub until "
               "t=1300. Case code 4: the hub's per-peer limit is 0",
               "code 3: opens at 0, 10, 30, 70, 150, 310, 630 and 1230 s (waits 10, 20, 40, 80, 160, 320, 600, 600), each "
               "refused; the open at 1830 is granted and the waits end. Code 4: opens at 0, 10, 30 and 70 s, each refused",
               code_3=OrderedDict([("opens at", o3), ("answers", ["t=%d %s" % x for x in a3])]),
               code_4=OrderedDict([("opens at", o4), ("answers", ["t=%d %s" % x for x in a4])]))


def r3_13_open_cap():
    """§3: at most one Probing-case open for a set in any 10 seconds (relayclock's driver)."""
    I, R, hub, hub_addr, pa, pb, da, db = RC.world()
    sim = RC.RelaySim(hub, {I.peer_id: da, R.peer_id: db})
    RC.first_open(sim, I, R)
    sim.probe_lost = lambda pid, t: pid == I.peer_id and (t in (5, 6) or 8 <= t <= 20)
    sim.hand(5, lambda t: sim.to_probing(da, t, "its measurement went unanswered"))
    sim.hand(8, lambda t: sim.to_probing(da, t, "its measurement went unanswered again"))
    sim.run(20)
    opens = [e["t"] for e in sim.trace if e.get("from") == "A" and e["frame"] == "RELAY_OPEN" and e["t"] >= 5]
    valid_7 = any(l.startswith("t=7 relayed path") for l in pa.log)
    assert valid_7 and opens == [5, 15], (opens, valid_7)
    return rec("R3.13", ["R3.13 (§3: at most one such open for a set in any 10 seconds, so a path that goes up and down asks "
                         "no more often than it did before)"],
               "A's relayed path to B, Validated since its grant at t=0, goes to Probing at t=5 (its probes lost at 5 and "
               "6), is Validated again at t=7, and goes to Probing again at t=8 (its probes lost to t=20); A's path to the "
               "hub stays Validated",
               "an open at t=5 (at once); none at t=8, which is within 10 seconds of it; the next at t=15",
               opens=opens, account=RC.account(sim, I, R))


def r3_20_b_equal_a():
    """§3 step 2: B is not A."""
    I, R, hub, hub_addr, pa, pb = X._world()
    frames = hub.on_open(I.peer_id, hub.peers[I.peer_id].current(), RL.f_open(X.REQ, I.peer_id, 1), 1.0)
    assert [(to, ct, b[4]) for to, ct, b in frames] == [(I.peer_id, RL.RELAY_REFUSE, RL.REFUSE_NOT_MEMBER)] and not hub.sets
    return rec("R3.20", ["R3.20 (§3 step 2: B is a member in the hub's working state with admit(B) yes, and B is not A; else "
                         "refuse, code 1)"],
               "A's RELAY_OPEN (req 7) naming A itself", "refused with code 1; no set", answer=hub_frames(frames))


def r3_26_limits():
    """§3 step 7: A's per-peer limit, B's, and the hub's total."""
    out = []
    for label, per_peer, total, opener in (("A at its per-peer limit (1): A holds a set with C", 1, 65536, "A-C"),
                                          ("B at its per-peer limit (1): B holds a set with C", 1, 65536, "C-B"),
                                          ("the hub at its total (1): the set of C and B", 1024, 1, "C-B")):
        I, R, hub, hub_addr, pa, pb = _bare()
        a, b = (I.peer_id, RN.C_PID) if opener == "A-C" else (RN.C_PID, R.peer_id)
        hub.on_open(a, hub.peers[a].current(), RL.f_open(5, b, 1), 0.0)
        hub.per_peer, hub.total = per_peer, total
        frames = hub.on_open(I.peer_id, hub.peers[I.peer_id].current(), RL.f_open(X.REQ, R.peer_id, 1), 1.0)
        assert [(to, ct, bd[4]) for to, ct, bd in frames] == [(I.peer_id, RL.RELAY_REFUSE, RL.REFUSE_LIMIT)], (label, frames)
        assert hub.set_of(I.peer_id, R.peer_id) is None
        out.append(OrderedDict([("case", label), ("A's open naming B", "refused, code 4")]))
    return rec("R3.26", ["R3.26 (§3 step 7, §6: A holds fewer path sets at this hub than the per-peer limit, B too, and the "
                         "hub fewer than its total; else refuse, code 4)"],
               "A's RELAY_OPEN naming B (req 7), with one set already made (req 5) and the limits configured small: A at "
               "its per-peer limit; B at its; the hub at its total",
               "refused with code 4 each time; no set for A and B", cases=out)


def _bare():
    """§9's world with C at the hub and no set yet."""
    I, R, hub, hub_addr, pa, pb = X._world()
    hub._ids += [rep(0x60 + k, 8) for k in range(16)]
    hub.add_peer(RL.HubPeer(RN.C_PID, RN.C_ADDR, lanes=4, size=1472))
    return I, R, hub, hub_addr, pa, pb


def pair_hash3(hub_pid, pid):
    return HASH(b"k5p relay pair", hub_pid, pid)[:3]


def r5_6_prefix_buckets():
    """§5: the name's /48 and /32 are shorter prefixes of the pair's hash: each holds one pair, deeper than the pair's
    own, so they never run dry before it."""
    name_a = RL.source_name(X.HUB, ST.state("a member's peer_id, any one the vectors do not use (16 bytes)", rep(0xA1, 16)),
                            rep(0x42, 8))[0]
    name_c = RL.source_name(X.HUB, RN.C_PID, ST.state("C's lane 0 id toward B (relay §9: 70...) (8 bytes)", rep(0x70, 8)))[0]
    assert name_a[:4] != name_c[:4] and name_a[:6] != name_c[:6], "a /32 or /48 shared by two pairs"
    sb = SourceBudget(100000)
    took = [sb.take(name_c, 0.0) for _ in range(1000)]
    depth = {"v6/64": 20, "v6/48": 80, "v6/32": 320}

    def lv(name, lvl, n, now, budget=None):
        """A level's tokens; a bucket that is full is forgotten (K5P §4.6), so none held is its depth."""
        x = (budget or sb).tokens((lvl, name[:n]), now)
        return depth[lvl] if x is None else x
    at0 = OrderedDict([("C's /64", lv(name_c, "v6/64", 8, 0.0)), ("C's /48", lv(name_c, "v6/48", 6, 0.0)),
                       ("C's /32", lv(name_c, "v6/32", 4, 0.0))])
    assert took.count(True) == 20 and at0["C's /64"] < 1 and at0["C's /48"] == 60 and at0["C's /32"] == 300, at0
    low48 = low32 = None
    for k in range(1, 601):                       # C tries 10 times every 0.1 s for 60 s
        t = k / 10.0
        for _ in range(10):
            sb.take(name_c, t)
        a48, a32 = lv(name_c, "v6/48", 6, t), lv(name_c, "v6/32", 4, t)
        low48 = a48 if low48 is None else min(low48, a48)
        low32 = a32 if low32 is None else min(low32, a32)
    assert low48 >= 59 and low32 >= 299, (low48, low32)
    assert sb.take(name_a, 60.0)
    # two pairs whose hashes agree in their first 24 bits share the "/32" (320 deep); neither drains it at 10 a second
    seen = {}
    k = 0
    while True:
        pid = b"\x71" + k.to_bytes(15, "little")
        h = pair_hash3(X.HUB, pid)
        if h in seen:
            px, py = seen[h], pid
            break
        seen[h] = pid
        k += 1
    nx, ny = RL.source_name(X.HUB, px, rep(0x42, 8))[0], RL.source_name(X.HUB, py, rep(0x43, 8))[0]
    assert nx[:4] == ny[:4] and nx[:8] != ny[:8]
    sb2 = SourceBudget(100000)
    low_shared = None
    for k2 in range(0, 601):
        t = k2 / 10.0
        for _ in range(10):
            sb2.take(nx, t)
        s = lv(nx, "v6/32", 4, t, sb2)
        low_shared = s if low_shared is None else min(low_shared, s)
    y_took = [sb2.take(ny, 60.0) for _ in range(25)].count(True)
    assert low_shared >= 299 and y_took == 20, (low_shared, y_took)
    return rec("R5.6", ["R5.6 (§5: the first 6 and the first 4 bytes, K5P's /48 and /32, are shorter prefixes of the pair's "
                        "hash; they name no wider group and their buckets are deeper than the pair's own; the stated limit: "
                        "two pairs agreeing in 24 bits share the /32)"],
               "the names of A's pair (a1... at hub 41..., path 42...) and C's (4c..., path 70...); C tries 1,000 "
               "handshakes at t=0 and then 10 every 0.1 s for 60 s against K5P's source budget; then A once. Then the "
               "first two peer_ids 71 ‖ k (k little-endian over 15 bytes, from 0) whose pair hashes at hub 41... agree in "
               "their first 3 bytes: the first floods the same way for 60 s, then the second tries 25 at once",
               "A's and C's /32 and /48 differ (one pair each). C gets its /64's 20 at t=0, leaving its /48 at 60 and /32 "
               "at 300; through the flood its /48 never falls below 59 and its /32 below 299, so they never run dry before "
               "the pair's /64; A's handshake is taken. The two colliding pairs share a /32 that never falls below 299, "
               "and the second gets its full 20",
               names=OrderedDict([("A's pair", H(name_a)), ("C's pair", H(name_c))]), C_at_0=at0,
               C_lowest_through_the_flood=OrderedDict([("/48", low48), ("/32", low32)]),
               colliding_pairs=OrderedDict([("peer_ids", [H(px), H(py)]), ("names", [H(nx), H(ny)]),
                                            ("tries before the collision", k + 1),
                                            ("shared /32's lowest", low_shared), ("second pair's takes at t=60", y_took)]))


RECORDS = (r0_1_hub_reads_nothing, r2_6_device_key_replaced, r4_17_data_with_lease_out, r8_2_unused_ctypes,
           r3_1_normal_sessions_only, r3_19_open_from_unadmitted, r3_30_grants_after_a_start, r7_8_own_state_erases,
           r8_1_peer_drops_sub, r2_4_fresh_ids, r3_24_one_repeat_a_second, r4_6_no_path_to_receiver, r6_1_byte_bucket,
           r3_18_refusal_waits, r3_13_open_cap, r3_20_b_equal_a, r3_26_limits, r5_6_prefix_buckets)


def relay_audit_rows():
    return OrderedDict([("what", "the relay rows job 76's audit found unexercised (k5p-relay-v1.md draft 11): group A, and "
                                 "nine rows of group B"),
                        ("rows", [HG.run_stating(f) for f in RECORDS])])


SETS = [("relay-audit-rows", relay_audit_rows)]
