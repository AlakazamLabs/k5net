"""Paths draft 24's row PN55: IP that arrives on a direct path whose lease is out (§5), on pathsm and K5P's sessions.

A and B are members with a normal session (K5P's V1 handshake, suite 1, here normal at both ends), a Validated direct path
(A at 198.18.0.1:51820, B at 198.18.0.2:51820) and a Validated relayed path (through a hub H). Times are in ms of a
common clock. At 0 ms B's direct-path lease for A goes out and its relayed-path lease holds; A's clock is 2 seconds
behind, so A's direct lease for B goes out at 2,000 ms. At 100 ms A sends an IP packet on the direct path, and the same
packet is delivered again at 150 ms (a copy); at 200 ms a HEAD; at 300 ms a path probe request. At 400 ms B has an IP
packet for A. At 1,000 ms B sends A a REPORT. At 2,500 ms A has another IP packet for B. (b) A run in which A's first
IP packet comes from 198.18.0.9:51820, an address for which B's table holds no path. (c) A run in which B's direct
lease for A holds again at 1,500 ms (A's still holds), and A sends an IP packet on the direct path at 1,600 ms."""

from collections import OrderedDict

from . import handgiven as HG
from . import stated as ST
from .wire import rep
from . import pathsm as PM
from . import pathsrest as PR
from . import scenarios as SC
from .control import frame
from .n80n81 import head_body
from .transport import FLAG_PROBE
from .wire import Drop

A_ADDR = ("198.18.0.1", 51820)
B_ADDR = ("198.18.0.2", 51820)
OTHER = ("198.18.0.9", 51820)
RELAYED = "relayed via H"
def ip():
    """The IP packet A and B send: an IPv4 packet's first bytes, then zeros (28 bytes)."""
    return ST.state("the IP packet A and B send (28 bytes)", ST.made(bytes.fromhex("4500001c000000004011") + bytes(18)))
TAG_A = bytes([0x55]) * 4                                       # A's tag for its direct path to B (§7.2)
def token():
    """The probe request's token (stated in the record)."""
    return ST.state("the probe request's token (8 bytes)", rep(0x56, 8))


class Rand:
    def __init__(self, k):
        self.k = k

    def __call__(self, n):
        self.k += 1
        v = rep(self.k & 0xFF, n)
        return ST.state("the machine's random bytes, draw %d (%d bytes)" % (self.k, n), v) if n >= ST.MIN_LEN else v


def world():
    from . import vectors as V
    _I, _R, _ini, _resp, si, sr = V.v1_session(1)
    si.kind = sr.kind = "normal"
    la, lb = [], []
    A = PM.Machine("A", [A_ADDR[0]], log=la, rand=Rand(0x60))
    B = PM.Machine("B", [B_ADDR[0]], log=lb, rand=Rand(0x70))
    da = A.create(0, "B", "pair", "direct", B_ADDR, 0, "a candidate record", rank=1)
    ra = A.create(0, "B", "pair", "relayed", RELAYED, 0, "a relayed grant", rank=3)
    db = B.create(0, "A", "pair", "direct", A_ADDR, 0, "a candidate record", rank=1)
    rb = B.create(0, "A", "pair", "relayed", RELAYED, 0, "a relayed grant", rank=3)
    da.tag = TAG_A
    for m, p in ((A, da), (A, ra), (B, db), (B, rb)):
        m.validate(0, p)
    A.leases["B"] = {"direct": True, "relayed": True}
    B.leases["A"] = {"direct": False, "relayed": True}     # at 0 ms: B's direct lease for A goes out
    B.emit(0, "LEASE direct for A out; relayed holds")
    return si, sr, A, B, da, ra, db, rb


def arrive(m, sess, t, peer, pkt, src=None, relayed=None):
    """What the receiving machine does with a packet: the replay window (§0), then paths §5."""
    try:
        what, pt = sess.open(pkt)
    except Drop as e:                            # a replay (§0): for this file it never arrived
        m.emit(t, "NEVER ARRIVED", "(K5P drops it: %s)" % e.args[0])
        return "never arrived (K5P: %s)" % e.args[0], None
    return m.on_authenticated(t, peer, what, len(pkt), src=src, relayed=relayed), (what, pt)


def run(case="a"):
    si, sr, A, B, da, ra, db, rb = world()
    ev = OrderedDict()
    first_src = OTHER if case == "b" else A_ADDR

    # 100 ms: A's IP packet on the direct path (A's lease holds), and its copy at 150 ms
    p = A.choose_for_data(100, "B")
    assert A.send(100, p, "data")
    ip1 = si.seal(ip())
    ev["100 ms: A's IP packet, sent on"] = p.id
    ev["100 ms: at B"] = arrive(B, sr, 100, "A", ip1, src=first_src)[0]
    ev["150 ms: the same bytes again, at B"] = arrive(B, sr, 150, "A", ip1, src=first_src)[0]
    # 200 ms: a HEAD on the direct path
    assert A.send(200, da, "control")
    head = si.seal(frame(SC.HEAD, 0, 0, 1, head_body()))
    how, got = arrive(B, sr, 200, "A", head, src=A_ADDR)
    ev["200 ms: A's HEAD at B"] = [how, got[0] if got else None]
    # 300 ms: a path probe request on the direct path; B answers it
    assert A.send(300, da, "probe")
    req = si.seal(PM.request(token(), TAG_A), flags=FLAG_PROBE)
    how, got = arrive(B, sr, 300, "A", req, src=A_ADDR)
    ans = B.on_request(300, "A", A_ADDR, "s0", got[1], len(req)) if got and got[0] == "probe" else None
    ev["300 ms: A's probe request at B"] = [how, got[0] if got else None, "answered to %s:%d" % ans[0] if ans else None]
    # 400 ms: B's IP packet for A
    q = B.choose_for_data(400, "A")
    assert B.send(400, q, "data")
    ip_b = sr.seal(ip())
    ev["400 ms: B's IP packet, sent on"] = q.id
    ev["400 ms: at A"] = arrive(A, si, 400, "B", ip_b, relayed=ra.id)[0] if q is rb else None
    # 1,000 ms: B's REPORT; A's loss rule over what it sent on the direct path
    rx = B.rx.get(db.id, [0, 0])
    body = PR.report_body([(TAG_A, rx[0], rx[1], 0)], [])
    tags, _lanes = PR.report_parse(body)
    reports = PR.Reports(A.log)
    taken = reports.tag_record(1000, tags[0][0], tags[0][1], 1)
    sent_direct = len([x for x in A.sent_to if x[3] == da.id and x[2] != "probe"])
    ranked = reports.loss_rule(1000, da.id, sent_direct, tags[0][1])
    ev["1,000 ms: B's REPORT for A's tag of the direct path (tag, rx_packets, rx_bytes)"] = [tags[0][0].hex(), tags[0][1],
                                                                                            tags[0][2]]
    ev["1,000 ms: the REPORT (bytes)"] = body.hex()
    ev["1,000 ms: at A: the record, non-probe packets A sent on the direct path, ranked down"] = [taken, sent_direct,
                                                                                                 ranked]
    if case == "c":
        B.leases["A"] = {"direct": True, "relayed": True}
        B.emit(1500, "LEASE direct for A holds again")
        p = A.choose_for_data(1600, "B")
        assert A.send(1600, p, "data")
        ev["1,600 ms: A's IP packet, sent on"] = p.id
        ev["1,600 ms: at B"] = arrive(B, sr, 1600, "A", si.seal(ip()), src=A_ADDR)[0]
    else:
        A.leases["B"] = {"direct": False, "relayed": True}
        A.emit(2000, "LEASE direct for B out; relayed holds")
        p = A.choose_for_data(2500, "B")
        assert A.send(2500, p, "data")
        ev["2,500 ms: A's second IP packet, sent on"] = p.id
        ev["2,500 ms: at B"] = arrive(B, sr, 2500, "A", si.seal(ip()), relayed=rb.id)[0] if p is ra else None
    ev["IP packets at B's TUN (t, peer, kind, path)"] = [list(x) for x in B.tun]
    ev["IP packets at A's TUN (t, peer, kind, path)"] = [list(x) for x in A.tun]
    ev["B's counters"] = OrderedDict(sorted(B.counters.items()))
    ev["B's paths to A (id, kind, remote, state)"] = [[x.id, x.kind, "%s:%d" % x.remote if x.kind == "direct" else x.remote,
                                                       x.state] for x in B.paths.values()]
    ev["B's direct path to A last heard (ms)"] = db.last_heard
    ev["lines at A"], ev["lines at B"] = A.log, B.log
    check(case, ev, da, ra, db, rb)
    return ev


def check(case, ev, da, ra, db, rb):
    drop = "dropped and counted"
    assert ev["100 ms: A's IP packet, sent on"] == da.id, ev
    assert ev["100 ms: at B"] == drop, ev
    assert ev["150 ms: the same bytes again, at B"].startswith("never arrived"), ev      # its counter was taken
    assert ev["200 ms: A's HEAD at B"] == ["delivered (on %s)" % db.id, "control"], ev
    assert ev["300 ms: A's probe request at B"] == ["delivered (on %s)" % db.id, "probe", "answered to %s:%d" % A_ADDR], ev
    assert ev["400 ms: B's IP packet, sent on"] == rb.id and ev["400 ms: at A"].startswith("delivered"), ev
    rep = ev["1,000 ms: B's REPORT for A's tag of the direct path (tag, rx_packets, rx_bytes)"]
    assert ev["1,000 ms: at A: the record, non-probe packets A sent on the direct path, ranked down"] == [
        "taken", 2, False], ev
    counters = ev["B's counters"]
    assert counters.get("IP on a direct path whose lease is out: dropped after it authenticated") == 1, ev
    assert not [x for x in ev["IP packets at B's TUN (t, peer, kind, path)"] if x[0] < 1500], ev
    assert len(ev["B's paths to A (id, kind, remote, state)"]) == 2, ev                   # no path for 198.18.0.9 (b)
    if case == "b":
        assert rep[1] == 1, ev                       # only the HEAD came on the path; the IP packet came on none
        assert "%s:%d" % OTHER not in str(ev["B's paths to A (id, kind, remote, state)"]), ev
    else:
        assert rep[1] == 2, ev                       # the IP packet (dropped) and the HEAD: both counted for the tag
    if case == "c":
        assert ev["1,600 ms: A's IP packet, sent on"] == da.id and ev["1,600 ms: at B"] == "delivered (on %s)" % db.id, ev
        assert [x[:3] for x in ev["IP packets at B's TUN (t, peer, kind, path)"]] == [[1600, "A", "direct"]], ev
    else:
        assert ev["2,500 ms: A's second IP packet, sent on"] == ra.id, ev
        assert ev["2,500 ms: at B"].startswith("delivered"), ev
        assert [x[:3] for x in ev["IP packets at B's TUN (t, peer, kind, path)"]] == [[2500, "A", "relayed"]], ev
    assert [x[:3] for x in ev["IP packets at A's TUN (t, peer, kind, path)"]] == [[400, "B", "relayed"]], ev


def pn55():
    doc = __doc__.split("\n\n", 1)[1].replace("\n", " ")
    return OrderedDict([
        ("record", "pn55-ip-lease-out"),
        ("spec rows", ["PN55 (paths draft 24, §5: what arrives is taken as data only while admit for that kind of path "
                       "is yes)"]),
        ("what", doc),
        (HG.KEY, [HG.given(200, "A", SC.HEAD, head_body(), "its session with B (V1's), on the direct path", unit="ms",
                           case=c, msg_no=0, frame=frame(SC.HEAD, 0, 0, 1, head_body())) for c in ("(a)", "(b)", "(c)")]),
        ("required (§11)", "(a) A's first IP packet authenticates at B and is dropped and counted: nothing reaches B's TUN; "
                           "its counter is taken (the copy is a replay), the direct path is marked alive and the packet is "
                           "in rx_packets for that path's tag in B's next REPORT. The HEAD is delivered and the probe is "
                           "answered on the direct path. B's own IP packet goes on the relayed path and is delivered at A. "
                           "A's second IP packet goes on the relayed path and is delivered; A never ranks the direct path "
                           "down for it. (b) dropped and counted the same; no path is created for that address. (c) "
                           "delivered"),
        ("readings", ["B's counts for A's tag of the direct path are from 0 ms here (B first saw the tag in the probes that "
                      "validated the path, before 0 ms); a probe is not in rx_packets (§7.3: non-probe)",
                      "K5P's session is V1's, made normal at both ends: on a restricted one K5P §6 drops IP already"]),
        ("(a)", run("a")), ("(b) A's first IP packet from an address with no path", run("b")),
        ("(c) B's direct lease holds again", run("c")),
    ])


RECORDS = (pn55,)
