"""Relay vectors (k5p-relay-v1.md draft 10, §9), positive rows EV1 to EV7.

Fixed inputs of §9 (draft 7's full list): K5P's set 1 (A its initiator, B its responder);
hub peer_id 41...; lane 0's path ids 42... (A to B) and 43... (B to A), lane 1's 45... and 46...;
set_no 44... (the next 44444444 45444444); req 7 for A's request, 9 for B's own (EV5); EV4's other
peer 4D... with id 47...; the addresses; the hub's ids in the order 42, 43, 45, 46, 47, 48, 60, 61, ...
"""

from collections import OrderedDict

from . import handgiven as HG
from . import fixtures as F
from . import relay as RL
from . import vectors as V
from .fragments import FragmentResponder, RespReassembly
from .handshake import cookie_value
from .wire import rep

SUITE = 2
HUB = rep(0x41, 16)
ID_AB, ID_BA = rep(0x42, 8), rep(0x43, 8)
ID_AB1, ID_BA1 = rep(0x45, 8), rep(0x46, 8)      # lane 1's ids (§9)
SET_NO = rep(0x44, 8)
REQ = 7                                          # A's request (§9)
REQ_B = 9                                        # B's own request (§9, EV5)
OTHER_PEER = rep(0x4D, 16)                       # EV4's other peer (§9)
A_ADDR, B_ADDR, HUB_ADDR = F.src, F.other_src, (F.parse_addr("198.18.0.10") if hasattr(F, "parse_addr") else None, 5000)


H = bytes.hex


def _world(lanes=2, size_a=1472, size_b=1472):
    from .wire import parse_addr
    I, R = V.identities()
    hub = RL.Hub(HUB, [ID_AB, ID_BA, ID_AB1, ID_BA1, rep(0x47, 8), rep(0x48, 8)], SET_NO)
    hub_addr = (parse_addr("198.18.0.10"), 5000)
    hub.add_peer(RL.HubPeer(I.peer_id, A_ADDR, lanes=4, size=size_a))
    hub.add_peer(RL.HubPeer(R.peer_id, B_ADDR, lanes=4, size=size_b))
    pa, pb = RL.RelayPeer(I.peer_id), RL.RelayPeer(R.peer_id)
    pa.add_hub(HUB, hub_addr)
    pb.add_hub(HUB, hub_addr)
    return I, R, hub, hub_addr, pa, pb


def _deliver(frames, peers, now):
    for to, ct, body in frames:
        if ct == RL.RELAY_GRANT:
            peers[to].on_grant(HUB, "normal", body, now)
        elif ct == RL.RELAY_CLOSE:
            peers[to].on_close(HUB, body, now)
        elif ct == RL.RELAY_SIZE:
            peers[to].on_size(HUB, body, now)


def _open(I, R, hub, pa, pb, lanes, now=0.0):
    frames = hub.on_open(I.peer_id, hub.peers[I.peer_id].current(), RL.f_open(REQ, R.peer_id, lanes), now)
    _deliver(frames, {I.peer_id: pa, R.peer_id: pb}, now)
    return frames


def _hop(hub, d, src, now):
    """A datagram through the hub: received, then its lane's batch flushed."""
    r = hub.receive(d, src, now)
    assert r[0] == "queued", r
    (to, addr, out, note), = hub.flush()
    assert out == d                          # §1: the same bytes arrive
    return out, note


def frame_rec(ct, body):
    return OrderedDict([("ctype", "0x%02x" % ct), ("frame", RL.FRAME_NAMES[ct]), ("body", H(body)), ("length", len(body))])


def ev1():
    I, R, hub, hub_addr, pa, pb = _world()
    _open(I, R, hub, pa, pb, 2)
    x = V.chain_run(SUITE)
    si2, sr2 = x["si2"], x["sr2"]
    inner = si2.seal(F.ip_packet, lane=0)
    d, name_a = pa.send(HUB, R.peer_id, 0, inner)
    out, _ = _hop(hub, d, A_ADDR, 1.0)
    hub_, other, lane, inner_b, name_b = pb.receive(out, hub_addr)
    kind, pt = sr2.open(inner_b)
    assert other == I.peer_id and lane == 0 and kind == "ip" and pt[:len(F.ip_packet)] == F.ip_packet   # padded (§6)
    return OrderedDict([
        ("what", "an enveloped transport packet, whole: §10's IP packet sealed by A on V2's session, under A's send_id for lane 0"),
        ("inner (the transport packet as sent direct)", H(inner)), ("envelope", H(d)), ("length", len(d)),
        ("fields", OrderedDict([("type", "08"), ("sub", "00"), ("path_id", H(ID_AB)), ("inner", "%d bytes" % len(inner))])),
        ("forwarded by the hub", "the same bytes, to B"),
        ("at B", "path_id %s is the recv_id the hub granted for A, lane 0; opened under V2's session: the IP packet" % H(ID_AB))])


def ev2():
    I, R, hub, hub_addr, pa, pb = _world(size_a=1472, size_b=1472)
    _open(I, R, hub, pa, pb, 2)
    direct = V.run_handshake(SUITE, I, R)[0]
    resp = V.make_responder(R, V.roster_of(I, R))
    ini = V.make_initiator(SUITE, I, R.S)
    init = ini.init_packet()
    d1, _ = pa.send(HUB, R.peer_id, 0, init)
    o1, _ = _hop(hub, d1, A_ADDR, 0.0)
    _h, other, _l, inner, name_b = pb.receive(o1, hub_addr)
    (rp, _src), = resp.handle_init(inner, name_b, 0.0, relayed=True, expect=I.peer_id)
    d2, _ = pb.send(HUB, I.peer_id, 0, rp)
    o2, _ = _hop(hub, d2, B_ADDR, 0.0)
    _h, _o, _l, rinner, _n = pa.receive(o2, hub_addr)
    sess_i, conf = ini.process_resp(rinner)
    d3, _ = pa.send(HUB, R.peer_id, 0, conf)
    o3, _ = _hop(hub, d3, A_ADDR, 0.1)
    _h, _o, _l, cinner, name_b2 = pb.receive(o3, hub_addr)
    (ack, _s), = resp.handle_conf(cinner, name_b2, 0.1, relayed=True, expect=I.peer_id)
    d4, _ = pb.send(HUB, I.peer_id, 0, ack)
    o4, _ = _hop(hub, d4, B_ADDR, 0.1)
    _h, _o, _l, ainner, _n = pa.receive(o4, hub_addr)
    kind, _pt = ini.on_session_packet(ainner, 0.1)
    assert kind == "empty" and len(d1) == 1410
    assert init == direct["INIT"]["bytes"] and rp == direct["RESP"]["bytes"] and conf == direct["CONF"] and ack == direct["ACK"]
    return OrderedDict([
        ("what", "set 1's INIT, RESP, CONF and ACK (V1's, byte for byte), each enveloped, forwarded by a hub whose confirmed size "
                 "toward each peer is 1472. B processes the inner packets under the name of §5 (relayed=True), and its RESP and "
                 "ACK go back in envelopes under its send_id for lane 0 (§5: replies go back the way the packet came)"),
        ("hub's confirmed sizes", OrderedDict([("toward A", 1472), ("toward B", 1472)])),
        ("INIT envelope", H(d1)), ("INIT envelope length", len(d1)),
        ("RESP envelope", H(d2)), ("RESP envelope length", len(d2)),
        ("CONF envelope", H(d3)), ("CONF envelope length", len(d3)),
        ("ACK envelope", H(d4)), ("ACK envelope length", len(d4)),
        ("inner packets", "V1's INIT, RESP, CONF and ACK unchanged: none of them depends on the address"),
        ("B's name for A's path (the source K5P keys by)", H(name_b[0]) + " port 0")])


def ev3():
    I, R, hub, hub_addr, pa, pb = _world(size_a=1232, size_b=1232)
    opn = RL.f_open(REQ, R.peer_id, 2)
    frames = hub.on_open(I.peer_id, hub.peers[I.peer_id].current(), opn, 0.0)
    ga, gb = frames
    _deliver(frames, {I.peer_id: pa, R.peer_id: pb}, 0.0)
    hub.peers[I.peer_id].size = hub.peers[R.peer_id].size = 1472
    sizes = hub.sizes_changed(1.0)
    _deliver(sizes, {I.peer_id: pa, R.peer_id: pb}, 1.0)
    _to, _ct, close_a = pa.close(HUB, R.peer_id, 2.0)
    assert close_a == RL.f_close(R.peer_id, SET_NO)
    closes = hub.on_close(I.peer_id, hub.peers[I.peer_id].current(), close_a, 2.0)
    _deliver(closes, {I.peer_id: pa, R.peer_id: pb}, 2.0)
    assert ga[0] == I.peer_id and gb[0] == R.peer_id and pa.sets == {} and pb.sets == {}
    return OrderedDict([
        ("what", "RELAY_OPEN from A (req 7, B, 2 lanes); both RELAY_GRANTs for 2 lanes (made while both legs are at 1232: size "
                 "1232); RELAY_SIZE 1440 to both when both legs confirm 1472; RELAY_CLOSE from A, and the hub's to B; each with set_no"),
        ("RELAY_OPEN (A to the hub)", frame_rec(RL.RELAY_OPEN, opn)),
        ("RELAY_GRANT (to A: req 7)", frame_rec(ga[1], ga[2])),
        ("RELAY_GRANT (to B: req 0)", frame_rec(gb[1], gb[2])),
        ("the ids", OrderedDict([("lane 0 A to B", H(ID_AB)), ("lane 0 B to A", H(ID_BA)),
                                 ("lane 1 A to B", H(ID_AB1)), ("lane 1 B to A", H(ID_BA1))])),
        ("RELAY_SIZE (to A)", frame_rec(sizes[0][1], sizes[0][2])), ("RELAY_SIZE (to B)", frame_rec(sizes[1][1], sizes[1][2])),
        ("RELAY_CLOSE (A to the hub)", frame_rec(RL.RELAY_CLOSE, close_a)),
        ("RELAY_CLOSE (the hub to B)", frame_rec(closes[0][1], closes[0][2]))])


def ev4():
    I, R, hub, hub_addr, pa, pb = _world()
    at_b = RL.source_name(HUB, I.peer_id, ID_AB)
    at_a = RL.source_name(HUB, R.peer_id, ID_AB)
    lane1 = RL.source_name(HUB, I.peer_id, ID_AB1)
    other = RL.source_name(HUB, OTHER_PEER, rep(0x47, 8))
    assert at_b[0][:8] == lane1[0][:8] and at_b[0][:8] != other[0][:8] and at_b[0][8:] == at_a[0][8:]
    cookie = cookie_value(F.rk, at_b[0], 0)
    return OrderedDict([
        ("what", "the source name for EV1's path (§5): at the receiver B (the peer named: A; the id it arrived under: 42...) and "
                 "at the sender A (the peer named: B; its send_id: 42...); the same first 8 bytes for lane 1's path of the pair "
                 "(id 45...) and other ones for another peer (4D..., id 47...); and the cookie B derives "
                 "from the name"),
        ("hub peer_id", H(HUB)),
        ("at B", OrderedDict([("addr", H(at_b[0])), ("addr[0]", "ff"), ("addr[1..8] = HASH(\"k5p relay pair\" ‖ hub ‖ A)[0..7]", H(at_b[0][1:8])),
                              ("addr[8..16] = HASH(\"k5p relay source\" ‖ hub ‖ 42...)[0..8]", H(at_b[0][8:])), ("port", 0)])),
        ("at A", OrderedDict([("addr", H(at_a[0])), ("addr[1..8] (the pair, with B)", H(at_a[0][1:8])),
                              ("addr[8..16] (the same id)", H(at_a[0][8:])), ("port", 0)])),
        ("lane 1's path of the pair, at B", H(lane1[0])),
        ("another peer's path, at B", H(other[0])),
        ("the cookie B derives from the name at B = MAC(rk, addr ‖ port 0)", H(cookie)),
        ("rk", H(F.rk))])


def ev5():
    I, R, hub, hub_addr, pa, pb = _world()
    first = _open(I, R, hub, pa, pb, 2, now=0.0)
    second = hub.on_open(R.peer_id, hub.peers[R.peer_id].current(), RL.f_open(REQ_B, I.peer_id, 2), 1.0)
    _deliver(second, {I.peer_id: pa, R.peer_id: pb}, 1.0)
    g = {to: RL.parse_grant(b) for to, _c, b in second}
    f = {to: RL.parse_grant(b) for to, _c, b in first}
    assert g[I.peer_id]["set_no"] == g[R.peer_id]["set_no"] == SET_NO
    assert g[I.peer_id]["ids"] == f[I.peer_id]["ids"] and g[R.peer_id]["ids"] == f[R.peer_id]["ids"]
    assert g[R.peer_id]["req"] == REQ_B and g[I.peer_id]["req"] == 0
    return OrderedDict([
        ("what", "a second RELAY_OPEN for the same pair, from B (its own req 9) at 1 s: the same ids and set_no come back, to both "
                 "(the grant to B carries its req, the one to A carries 0)"),
        ("RELAY_OPEN (B to the hub)", frame_rec(RL.RELAY_OPEN, RL.f_open(REQ_B, I.peer_id, 2))),
        ("RELAY_GRANT (to B: req 9)", frame_rec(second[1][1], second[1][2]) if second[1][0] == R.peer_id else frame_rec(second[0][1], second[0][2])),
        ("RELAY_GRANT (to A: req 0)", frame_rec(second[0][1], second[0][2]) if second[0][0] == I.peer_id else frame_rec(second[1][1], second[1][2])),
        ("the same as the first grants", "set_no %s and every id" % H(SET_NO))])


def ev6():
    I, R, hub, hub_addr, pa, pb = _world(size_a=1232, size_b=1232)
    _open(I, R, hub, pa, pb, 2)
    size = pa.sets[(HUB, R.peer_id)]["size"]
    assert size == 1232
    resp = V.make_responder(R, V.roster_of(I, R))
    fr = FragmentResponder(resp)
    ini = V.make_initiator(SUITE, I, R.S)
    small = size < 1400                      # §5: below 1400 a whole INIT doesn't fit: small_path for the name
    (desc, creq), = ini.timer_send("start", small_path=True)
    d1, name_a = pa.send(HUB, R.peer_id, 0, creq)
    o1, _ = _hop(hub, d1, A_ADDR, 0.0)
    _h, _o, _l, inner, name_b = pb.receive(o1, hub_addr)
    (crep, _s), = resp.handle_cookie_request(inner, name_b, 0.0, relayed=True)
    d2, _ = pb.send(HUB, I.peer_id, 0, crep)
    o2, _ = _hop(hub, d2, B_ADDR, 0.0)
    _h, _o, _l, rinner, _n = pa.receive(o2, hub_addr)
    which, cookie = ini.on_cookie_reply(rinner)
    frags = ini.send_fragments(2)
    envs, replies = [], []
    for _desc, fpk in frags:
        d, _ = pa.send(HUB, R.peer_id, 0, fpk)
        o, note = _hop(hub, d, A_ADDR, 0.1)
        _h, _o, _l, finner, fname = pb.receive(o, hub_addr)
        replies += fr.handle(finner, fname, 0.1, relayed=True, expect=I.peer_id)
        envs.append(d)
    assert small and which == "request" and len(envs) == 2 and cookie == cookie_value(F.rk, name_b[0], 0)
    assert all(len(e) <= RL.FLOOR for e in envs) and replies
    return OrderedDict([
        ("what", "a relayed path of size 1232 (the hub's figure with both legs at 1232): small_path is set for the path's name at A "
                 "(K5P §4.8, relay §5); with no cookie held, A sends a cookie request; B's cookie reply carries the cookie B "
                 "derives from the name at B; A sends the INIT in two enveloped fragments (total 2); B joins them and answers"),
        ("the path's size", size), ("small_path set", small),
        ("A's name for the path (where the cookie and small_path are kept)", H(name_a[0])),
        ("cookie request envelope", H(d1)), ("cookie reply envelope", H(d2)),
        ("the cookie (= MAC(rk, B's name ‖ port 0))", H(cookie)),
        ("INIT fragment envelopes", [H(e) for e in envs]), ("their lengths", [len(e) for e in envs]),
        ("B's answer", "%d RESP fragment(s), sent back enveloped under its send_id" % len(replies))])


def ev7():
    table = [((1472, 1472), RL.hub_figure(1472, 1472)), ((1472, 1232), RL.hub_figure(1472, 1232)),
             ((8944, 1472), RL.hub_figure(8944, 1472)), ((1232, 1232), RL.hub_figure(1232, 1232))]
    assert [f for _s, f in table] == [1440, 1232, 1440, 1232]
    I, R, hub, hub_addr, pa, pb = _world(size_a=1232, size_b=1232)
    g = _open(I, R, hub, pa, pb, 2)
    grant_size = RL.parse_grant(g[0][2])["size"]
    hub.peers[I.peer_id].size = 1472
    none_yet = hub.sizes_changed(1.0)
    hub.peers[R.peer_id].size = 1472
    sizes = hub.sizes_changed(2.0)
    assert grant_size == 1232 and none_yet == [] and [int.from_bytes(b[16:18], "little") for _t, _c, b in sizes] == [1440, 1440]
    return OrderedDict([
        ("what", "the hub's figure (§5) for confirmed leg sizes; and for two legs just validated (1232, 1232), before the hub's size "
                 "probes are answered: 1232 in the grant, then RELAY_SIZE 1440 to both when both legs confirm 1472"),
        ("figures (toward A, toward B) -> size", [OrderedDict([("legs", list(s)), ("size", f)]) for s, f in table]),
        ("the grant at (1232, 1232)", grant_size), ("after A's leg confirms 1472 (B's still 1232)", "no RELAY_SIZE: the figure is still 1232"),
        ("after both confirm 1472", OrderedDict([("RELAY_SIZE to A", H(sizes[0][2])), ("RELAY_SIZE to B", H(sizes[1][2])),
                                                 ("size", 1440)]))])


def relay_positive():
    return OrderedDict([
        ("what", "relay draft 10, §9's positive rows. Fixed inputs (§9): K5P's set 1 (A its initiator, B its responder); hub "
                 "peer_id 41...; path ids 42... (A to B) and 43... (B to A) for lane 0, 45... and 46... for lane 1; set_no 44...; "
                 "req 7 for A's request, 9 for B's own (EV5); EV4's other peer 4D..., id 47...; addresses A 192.0.2.1:51820, B "
                 "198.18.0.2:40000, the hub 198.18.0.10:5000. Suite 2"),
    ] + [(k, HG.run_stating(f)) for k, f in (("EV1", ev1), ("EV2", ev2), ("EV3", ev3), ("EV4", ev4), ("EV5", ev5),
                                            ("EV6", ev6), ("EV7", ev7))])


SETS = [("relay-ev", relay_positive)]
