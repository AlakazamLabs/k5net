"""Paths group C (spec/k5p-paths-v1.md draft 18): the liveness, failover and interoperability rows job 69's audit left
"none" or "partial", as clocked records (job 77). Each rule is a method or function of its own, so a test can put a
mutation in place of each. Times are whole milliseconds unless a record says seconds. Addresses are the benchmarking
range 198.18.0.0/15 (no real network's)."""

import ipaddress
from collections import OrderedDict

from . import fixtures as F
from . import stated as ST
from .wire import rep
from . import pathsclock as C
from . import pathsm as PM
from . import pathsrest as PR
from . import vectors as V
from .wire import Drop


def rec(rid, rows, what, required, body):
    r = OrderedDict([("record", rid), ("spec rows", rows), ("what", what), ("required", required)])
    r.update(body)
    return r


def fixed_rand(seed):
    n = [0]

    def rand(k):
        n[0] += 1
        return bytes([(seed + n[0]) & 0xFF]) * k
    return rand


HUB_IP, HUB_PORT = "198.18.0.10", 5000


# ---------------------------------------------------------------------------------------------- §1: a hub runs this file
class Role:
    """§1: a hub answers probes, takes each peer's list, validates the address it sends to; it sends no list of its own and
    no reports."""

    def __init__(self, is_hub):
        self.is_hub = is_hub

    def sends_list(self):
        return not self.is_hub

    def sends_reports(self):
        return not self.is_hub


def pa1_6_hub():
    log = []
    hub = PM.Machine("hub", [HUB_IP], log=log, rand=fixed_rand(0x30))
    role, member = Role(True), Role(False)
    m_addr = ("198.18.3.2", 40000)
    req = PM.request(ST.state("M's request token (8 bytes)", rep(0x11, 8)), b"\x22" * 4)
    answered = hub.on_request(0, "M", m_addr, 0, req, 80, from_hub_session=False)
    assert answered is not None and answered[0] == m_addr
    took = hub.on_cand(10, "M", "s1", True, "pair", 1, [(2, 0, m_addr)], lanes=1)
    (p, token), = hub.probe_round(10)
    ok = hub.on_response(50, p.id, PM.response(token, b"\0" * 4, PM.addr18(HUB_IP, HUB_PORT), 80), m_addr)
    assert took == "applied" and ok and p.state == "Validated" and p.remote == m_addr
    assert not role.sends_list() and not role.sends_reports() and member.sends_list() and member.sends_reports()
    return rec("pa1-6-a-hub-runs-paths", ["PA1.6 (§1: a hub runs this file for its sessions with peers: it answers probes, "
                                         "takes each peer's list, validates the address it sends to; it sends no candidate "
                                         "list of its own and no reports)"],
               "a hub (198.18.0.10:5000): a member's probe request from 198.18.3.2:40000 at t=0; the member's list (one "
               "reflexive record, that address) at 10 ms; the hub's probe; the member's response at 50 ms",
               "the hub answers the request; takes the list (a path in Probing); probes it and validates it on the "
               "response; and has no list and no report of its own to send, where a member has both",
               OrderedDict([("hub answers to", "%s:%d" % answered[0]), ("list", took), ("hub's path", p.id + " Validated"),
                            ("a hub sends a list / reports", [role.sends_list(), role.sends_reports()]),
                            ("a member sends a list / reports", [member.sends_list(), member.sends_reports()]),
                            ("lines", log)]))


# ---------------------------------------------------------------------------------------------- §1: ranks
def rank_of(kind, record_kind=None):
    """§1's table: direct to a host candidate 1, direct to a reflexive candidate 2, relayed 3."""
    if kind == "relayed":
        return 3
    return 1 if record_kind == "host" else 2


def pa1_8_ranks():
    paths = [("host", "direct", "host", 30), ("reflexive", "direct", "reflexive", 10), ("relayed", "relayed", None, 5)]
    ranks = OrderedDict((n, rank_of(k, r)) for n, k, r, _ in paths)
    log = []
    sim = C.Sim(log)
    for n, k, r, rtt in paths:
        sim.add(0, n, k, ranks[n], rtt, samples=(rtt,) * 4)
    sim.run(0, 0)
    first = sim.in_use.id
    sim.run(1, 4000, [(1000, lambda t: sim.net["host"].update(up=False, inbound=False))])
    after = sim.in_use.id
    assert ranks == {"host": 1, "reflexive": 2, "relayed": 3} and first == "host" and after == "reflexive", (ranks, first, after)
    return rec("pa1-8-ranks", ["PA1.8 (§1's rank table: host 1, reflexive 2, relayed 3; §5: the lowest rank first, srtt only "
                              "within a rank)"],
               "three Validated paths: to a host candidate (srtt 30 ms), to a reflexive one (10 ms), relayed (5 ms); the "
               "host path fails at 1 s",
               "ranks 1, 2 and 3; the host path is chosen though it is the slowest; when it fails sending moves to the "
               "reflexive path, not the faster relayed one",
               OrderedDict([("ranks", ranks), ("in use first", first), ("in use after the host path fails", after),
                            ("lines", log)]))


# ---------------------------------------------------------------------------------------------- §3: probing only with traffic
class Gated(PM.Machine):
    """§3: probing runs only while the session has traffic (§6) or has a control frame waiting and no Validated path."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.last_ip = {}           # peer -> the last IP packet sent or received
        self.control_waiting = {}   # peer -> bool

    def probing_allowed(self, peer, t):
        traffic = peer in self.last_ip and t - self.last_ip[peer] < PR.TRAFFIC_MS
        valid = any(p.peer == peer and p.state == "Validated" for p in self.paths.values())
        return traffic or (self.control_waiting.get(peer, False) and not valid)

    def due(self, p, t):
        return super().due(p, t) and self.probing_allowed(p.peer, t)


def pa3_4_probing_gate():
    log = []
    m = Gated("M", ["198.18.1.2"], log=log, rand=fixed_rand(0x40))
    rec_q = (2, 0, ("198.18.2.7", 41000))
    m.on_cand(0, "Q", "s1", True, "pair", 1, [rec_q], lanes=1)
    script = {10000: lambda: m.last_ip.__setitem__("Q", 10000),
              100000: lambda: m.control_waiting.__setitem__("Q", True),
              125000: lambda: m.on_cand(125000, "Q", "s1", True, "pair", 2, [], lanes=1)}
    for t in range(0, 140001, 100):
        if t in script:
            script[t]()
        m.probe_round(t)
    sends = [t for t, ip, what, pid in m.sent_to if what == "probe"]
    assert sends == [10000, 10300, 10600, 11600, 13600, 17600, 25600, 41600, 100000], sends
    assert not m.paths
    return rec("pa3-4-probing-gate", ["PA3.4 (§3: probing runs only while the session has traffic or has a control frame "
                                     "waiting and no Validated path; it stops when the path's candidate leaves the list)"],
               "a peer's list with one reflexive record (198.18.2.7:41000) at t=0, no traffic; an IP packet at 10 s and none "
               "after; a control frame waiting from 100 s (no path Validated: no response ever comes); at 125 s a new list "
               "without the record",
               "no request before 10 s; from 10 s the probing schedule (gaps 0.3, 0.3, 1, 2, 4, 8, 16 s as sent); the next, "
               "due at 73.6 s, waits: traffic ended at 70 s; it goes at 100 s, when the control frame is waiting; at 125 s "
               "the path is erased (Probing, its record gone) and nothing more is sent",
               OrderedDict([("requests at (ms)", sends), ("paths after 125 s", len(m.paths)), ("lines", log)]))


# ---------------------------------------------------------------------------------------------- §5: a relayed path kept warm
class Warm:
    """§5: a relayed path is always kept warm on at least one hub while a session with the peer has traffic."""

    def __init__(self, hubs, log):
        self.hubs, self.log = hubs, log
        self.relayed = OrderedDict()    # hub -> path state
        self.last_ip = None
        self.opens = []

    def traffic(self, t):
        return self.last_ip is not None and t - self.last_ip < PR.TRAFFIC_MS

    def needs_open(self, t):
        return self.traffic(t) and not any(s in ("Validated", "Suspect", "Probing", "asked") for s in self.relayed.values())

    def tick(self, t):
        if self.needs_open(t):
            hub = self.hubs[0]
            self.relayed[hub] = "asked"
            self.opens.append((t, hub))
            self.log.append("%7d > RELAY_OPEN to %s (no relayed path, the session has traffic)" % (t, hub))


def pa5_6_warm():
    log = []
    w = Warm(["H1", "H2"], log)
    w.relayed["H1"] = "Validated"
    events = {0: lambda t: setattr(w, "last_ip", 0), 10000: lambda t: w.relayed.pop("H1"),
              80000: lambda t: w.relayed.clear(), 100000: lambda t: setattr(w, "last_ip", 100000)}
    for t in range(0, 120001, 1000):
        if t in events:
            events[t](t)
        w.tick(t)
        if w.relayed.get("H1") == "asked" and t >= w.opens[-1][0]:
            w.relayed["H1"] = "Validated"          # granted and validated within the second
    assert w.opens == [(10000, "H1"), (100000, "H1")], w.opens
    return rec("pa5-6-relayed-kept-warm", ["PA5.6 (§5: a relayed path is always kept warm on at least one hub while a session "
                                          "with the peer has traffic)"],
               "a pair with an IP packet at 0 s and a relayed path through H1; H1's set closes at 10 s; again at 80 s, after "
               "traffic ended (60 s after the last IP packet); an IP packet at 100 s",
               "a RELAY_OPEN at 10 s (traffic, no relayed path); none at 80 s (no traffic); one at 100 s, when traffic "
               "starts again",
               OrderedDict([("opens", [OrderedDict([("t (ms)", t), ("hub", h)]) for t, h in w.opens]), ("lines", log)]))


# ---------------------------------------------------------------------------------------------- §5: lanes without a path
def lane_send(lane, own_validated, lane0_kind, hub_session_lanes, lanes_agreed):
    """§5: a lane with no Validated path of its own sends on lane 0's path choice: from lane 0's socket if that path is
    direct; if it is relayed, from its own socket when its number is below the lane count of the machine's session with
    that hub, else from lane 0's. A lane at or above lanes_agreed is not used or probed."""
    if lane >= lanes_agreed:
        return "not used, not probed"
    if own_validated:
        return "its own path, its own socket"
    if lane0_kind == "direct":
        return "lane 0's path, lane 0's socket"
    return "lane 0's relayed path, " + ("its own socket" if lane < hub_session_lanes else "lane 0's socket")


def pa5_7_lanes():
    cases = [(1, True, "direct", 4, 4), (2, False, "direct", 4, 4), (2, False, "relayed", 4, 4), (3, False, "relayed", 2, 4),
             (3, False, "relayed", 4, 3)]
    out = [OrderedDict([("lane", l), ("own Validated path", o), ("lane 0's choice", k), ("hub session lanes", h),
                        ("lanes_agreed", a), ("sends", lane_send(l, o, k, h, a))]) for l, o, k, h, a in cases]
    assert [x["sends"] for x in out] == ["its own path, its own socket", "lane 0's path, lane 0's socket",
                                        "lane 0's relayed path, its own socket", "lane 0's relayed path, lane 0's socket",
                                        "not used, not probed"], out
    return rec("pa5-7-lanes-without-a-path", ["PA5.7 (§5: a lane with no Validated path of its own sends on lane 0's choice; "
                                             "the socket rules; a lane above lanes_agreed is not used or probed)"],
               "five lanes: with its own Validated path; none, lane 0 direct; none, lane 0 relayed through a hub whose "
               "session has 4 lanes; lane 3, lane 0 relayed through a hub whose session has 2; lane 3 with lanes_agreed 3",
               "own path; lane 0's path from lane 0's socket; lane 0's relayed path from its own socket; from lane 0's "
               "socket; not used and not probed", OrderedDict([("cases", out)]))


# ---------------------------------------------------------------------------------------------- §5: no path, sending stops
class DeadSim(C.Sim):
    """pathsclock's machine with K5P's DEAD_AFTER (15 s from the first non-empty packet sent after the last one that
    authenticated) watched, for §5's last rule."""

    def __init__(self, log):
        super().__init__(log)
        self.last_auth_any = 0
        self.dead_from = None
        self.handshake_at = None

    def inbound(self, t):
        before = [p.last_auth for p in self.paths.values()]
        super().inbound(t)
        if [p.last_auth for p in self.paths.values()] != before:
            self.last_auth_any, self.dead_from = t, None

    def send_data(self, t):
        if not self.traffic or t % C.DATA_EVERY:
            return
        super().send_data(t)
        if self.dead_from is None:
            self.dead_from = t
        if self.handshake_at is None and t - self.dead_from >= 15000:
            self.handshake_at = t
            self.emit(t, "DEAD_AFTER: a new handshake (no path Validated or Suspect; 15 s after %d)" % self.dead_from)


def pa5_10_sending_stops():
    log = []
    sim = DeadSim(log)
    sim.add(0, "d", "direct", 1, 20, samples=(20,) * 4)
    sim.run(0, 30000, [(1000, lambda t: sim.net["d"].update(up=False, inbound=False))])
    probing_at = next(int(l.split()[0]) for l in log if "-> Probing" in l)
    after = sim.data_on(probing_at, 30000)
    assert after == [] and sim.handshake_at == sim.dead_from + 15000, (after, sim.handshake_at, sim.dead_from)
    return rec("pa5-10-sending-stops", ["PA5.10 (§5: if no path is Validated or Suspect, sending stops and K5P's DEAD_AFTER "
                                       "starts a new handshake)"],
               "one direct path, Validated (rtt 20 ms); the pair sends an IP packet every 100 ms; the path stops carrying "
               "anything at 1 s",
               "the path goes Suspect, then Probing; from then nothing is sent on any path; K5P's DEAD_AFTER starts a "
               "handshake 15 s after the first packet sent with nothing authenticated since",
               OrderedDict([("Probing at (ms)", probing_at), ("data sent on, after that", after),
                            ("first packet with nothing authenticated since (ms)", sim.dead_from),
                            ("handshake at (ms)", sim.handshake_at), ("lines", log)]))


# ---------------------------------------------------------------------------------------------- §5: a receiver takes any path
def accepts(path_state):
    """§5: a receiver accepts an authenticated packet on any path, whatever its state; path state governs sending only."""
    return True


def pa5_11_any_path():
    x = V.chain_run(2)
    si2, sr2 = x["si2"], x["sr2"]
    log = []
    m = PM.Machine("B", ["198.18.1.2"], log=log, rand=fixed_rand(0x50))
    pv = m.create(0, "A", "pair", "direct", ("198.18.2.1", 40000), 0, "a candidate record", rank=1)
    pv.state = "Validated"
    pp = m.create(0, "A", "pair", "direct", ("198.18.2.2", 40000), 0, "a candidate record", rank=1)
    ps = m.create(0, "A", "pair", "direct", ("198.18.2.3", 40000), 0, "a candidate record", rank=1)
    ps.state = "Suspect"
    pk = m.create(0, "A", "pair", "direct", ("198.18.2.4", 40000), 0, "a candidate record", rank=1)
    pk.state, pk.kept = "Validated", True
    out = []
    for label, src, state in (("on a Validated path", pv.remote, "Validated"), ("on a path in Probing", pp.remote, "Probing"),
                              ("on a Suspect path", ps.remote, "Suspect"), ("on a kept path", pk.remote, "Validated (kept)"),
                              ("from an address with no path", ("198.18.2.9", 40000), None)):
        pkt = si2.seal(F.ip_packet, lane=0)
        kind, pt = sr2.open(pkt)
        took = kind == "ip" and accepts(state)
        what = m.on_packet_from(10, "A", src)
        assert took, (label, kind)
        out.append(OrderedDict([("case", label), ("from", "%s:%d" % src), ("packet", pkt.hex()), ("K5P", kind),
                                ("delivered", took), ("paths", what)]))
    assert len(m.paths) == 4
    return rec("pa5-11-any-path", ["PA5.11 (§5: a receiver accepts an authenticated packet on any path, whatever its state)"],
               "B has four paths to A: Validated, Probing, Suspect, kept; A's IP packets (V3's test packet, set 2's chain "
               "run normal session) arrive on each, and from an address with no path",
               "each is delivered; no path is made from the last", OrderedDict([("cases", out), ("lines", log)]))


# ---------------------------------------------------------------------------------------------- §6: when traffic starts again
class Restart:
    """§6: when traffic starts again inside the session's life, a direct path silent for 30 s is not trusted: the first
    packets go on it and on the relayed path together until a request on it is answered. A kept path is erased instead."""

    def __init__(self, log):
        self.log = log
        self.last_auth = {"d": 0}
        self.kept = {"k": True}
        self.untrusted_until_answer = False

    def trusted(self, t, path):
        return t - self.last_auth[path] < 30000

    def traffic_again(self, t):
        if not self.trusted(t, "d"):
            self.untrusted_until_answer = True
            self.log.append("%7d > NOT TRUSTED d (silent %d ms): request on it; packets on d and the relayed path" %
                            (t, t - self.last_auth["d"]))
        for k in list(self.kept):
            del self.kept[k]
            self.log.append("%7d > ERASE %s (a kept path, at traffic again)" % (t, k))

    def answered(self, t):
        self.untrusted_until_answer = False
        self.last_auth["d"] = t
        self.log.append("%7d > ANSWERED on d: packets on d alone" % t)

    def send_on(self):
        return ["d", "relayed"] if self.untrusted_until_answer else ["d"]


def pa6_6_traffic_again():
    out = []
    for quiet in (100000, 20000):
        log = []
        r = Restart(log)
        sent = []
        r.traffic_again(quiet)
        for t in range(quiet, quiet + 100, 10):
            if t == quiet + 40:
                if r.untrusted_until_answer:
                    r.answered(t)
            sent.append((t, r.send_on()))
        out.append((quiet, sent, dict(r.kept), log))
    q1, q2 = out
    assert [s for t, s in q1[1] if t < 100040] == [["d", "relayed"]] * 4 and all(s == ["d"] for t, s in q1[1] if t >= 100040)
    assert all(s == ["d"] for _t, s in q2[1]) and q1[2] == {} and q2[2] == {}
    return rec("pa6-6-traffic-again", ["PA6.6 (§6: when traffic starts again, a direct path silent for 30 s is not trusted: "
                                      "the first packets go on it and on the relayed path until a request is answered; a kept "
                                      "path is erased instead)"],
               "a pair whose last packet authenticated at 0; traffic starts again at 100 s (the direct path silent 100 s), "
               "and in a second run at 20 s; a request on the direct path is answered 40 ms later; a kept path k",
               "at 100 s the packets go on the direct path and the relayed path until the answer, then on the direct path "
               "alone; at 20 s on the direct path alone; the kept path is erased at traffic again",
               OrderedDict([("after 100 s quiet", [OrderedDict([("t (ms)", t), ("on", s)]) for t, s in q1[1]]),
                            ("after 20 s quiet", [OrderedDict([("t (ms)", t), ("on", s)]) for t, s in q2[1]]),
                            ("lines", q1[3] + q2[3])]))


# ---------------------------------------------------------------------------------------------- §6: a hub's size probes
def size_probes(end_is_hub, peer_is_hub, has_traffic):
    """§6, §8: a member size-probes a path with traffic, but never its path to a hub; a hub probes upward on its Validated
    path to each member (a hub session counts as traffic for this, at the hub's end only)."""
    if end_is_hub:
        return True
    return has_traffic and not peer_is_hub


def run_pmtu(log, net, probes, until=6000):
    p = PR.Pmtu(log, lambda t: net)
    for t in range(0, until + 1, 1000):
        if probes:
            p.tick(t)
    return p.size


def pa6_7_hub_size_probes():
    log_h, log_m = [], []
    hub_side = run_pmtu(log_h, 1472, size_probes(True, False, True))
    member_side = run_pmtu(log_m, 1472, size_probes(False, True, True))
    assert hub_side == 1472 and member_side == 1232, (hub_side, member_side)
    return rec("pa6-7-hub-size-probes", ["PA6.7 (§6: a hub session counts as traffic for keepalives and probing only; size "
                                        "probing is the exception at the hub's end: a hub probes upward on its path to each "
                                        "member; a member does not size-probe its path to a hub)"],
               "a path that carries 1472 bytes, between a hub and a member, for 6 s: at the hub's end; at the member's end",
               "the hub's end climbs to 1472; the member's stays at 1232 and sends no size probe",
               OrderedDict([("hub's size", hub_side), ("member's size", member_side), ("hub's lines", log_h),
                            ("member's lines", log_m)]))


# ---------------------------------------------------------------------------------------------- §7.1: for one peer only
class Lists:
    """§7.1: a reflexive candidate for one peer only: the address that peer reported in observed on a response this machine
    accepted, in the list sent to that peer and no one else, on the session of the table it belonged to (on a limited
    session only when the peer is a hub)."""

    def __init__(self, hub_reported=None):
        self.observed = {}          # (peer, table) -> address

    def accepted_response(self, peer, table, observed):
        self.observed[(peer, table)] = observed

    def one_peer_records(self, peer, table, peer_is_hub):
        if table != "pair" and not peer_is_hub:
            return None             # two members on a restricted session exchange no lists
        a = self.observed.get((peer, table))
        return [] if a is None else [a]


def pa7_4_one_peer():
    L = Lists()
    L.accepted_response("P", "pair", ("198.19.0.7", 61000))
    L.accepted_response("Q", "pair", ("198.19.0.8", 62000))
    L.accepted_response("H", "limited", ("198.19.0.9", 63000))
    L.accepted_response("R", "limited", ("198.19.0.6", 64000))
    got = OrderedDict([("to P (normal session)", L.one_peer_records("P", "pair", False)),
                       ("to Q (normal session)", L.one_peer_records("Q", "pair", False)),
                       ("to H, a hub (limited session)", L.one_peer_records("H", "limited", True)),
                       ("to R, a member (restricted session)", L.one_peer_records("R", "limited", False))])
    assert list(got.values()) == [[("198.19.0.7", 61000)], [("198.19.0.8", 62000)], [("198.19.0.9", 63000)], None], got
    return rec("pa7-4-one-peer-only", ["PA7.4 (§7.1: a reflexive candidate for one peer only, sent to that peer and no one "
                                      "else, on the session of the table its response belonged to; on a limited session "
                                      "only when the peer is a hub)"],
               "responses accepted: from P and Q on normal sessions (each observed this machine at another address); from "
               "hub H on a limited session; from member R on a restricted session",
               "P's list has P's address only, Q's has Q's only; H's (limited) has H's; R gets no list at all",
               OrderedDict([("one-peer records in each list", OrderedDict((k, None if v is None else ["%s:%d" % a for a in v])
                                                                          for k, v in got.items()))]))


# ---------------------------------------------------------------------------------------------- §7.1: sending a list
class CandSender:
    """§7.1 sending: CAND once Established and whenever the list changes, at most once every 5 s; resent 1, 3 and 7 s
    after sending, then every 60 s while the session has traffic, until a CAND_ACK with that gen. Seconds."""

    def __init__(self, log):
        self.log = log
        self.gen = 0
        self.sent_new = None        # when the last new list was sent
        self.pending_change = False
        self.cur = None             # (gen, sent at)
        self.acked = set()
        self.sends = []
        self.traffic = True

    def resend_offsets(self):
        return (1, 3, 7)

    def resend_due(self, t):
        g, at = self.cur
        d = t - at
        return d in self.resend_offsets() or (d > 7 and (d - 7) % 60 == 0 and self.traffic)

    def send(self, t, why):
        self.sends.append((t, self.cur[0], why))
        self.log.append("%4d s > CAND gen %d (%s)" % (t, self.cur[0], why))

    def change(self, t):
        self.pending_change = True

    def tick(self, t):
        if self.pending_change and (self.sent_new is None or t - self.sent_new >= 5):
            self.gen += 1
            self.cur, self.sent_new, self.pending_change = (self.gen, t), t, False
            self.send(t, "a new list")
            return
        if self.cur is not None and self.cur[0] not in self.acked and self.resend_due(t):
            self.send(t, "resent")


def pa7_6_cand_sending():
    log = []
    s = CandSender(log)
    events = {0: lambda: s.change(0), 130: lambda: s.change(130), 140: lambda: s.acked.add(2), 150: lambda: s.change(150),
              152: lambda: s.change(152), 156: lambda: s.acked.add(4), 200: lambda: setattr(s, "traffic", False),
              210: lambda: s.change(210)}
    for t in range(0, 301):
        if t in events:
            events[t]()
        s.tick(t)
    got = [(t, g) for t, g, _w in s.sends]
    want = [(0, 1), (1, 1), (3, 1), (7, 1), (67, 1), (127, 1), (130, 2), (131, 2), (133, 2), (137, 2), (150, 3), (151, 3),
            (153, 3), (155, 4), (210, 5), (211, 5), (213, 5), (217, 5)]
    assert got == want, got
    return rec("pa7-6-cand-sending", ["PA7.6 (§7.1: a CAND once Established, again whenever the list changes, at most once "
                                     "every 5 s; resent 1, 3 and 7 s after sending, then every 60 s while the session has "
                                     "traffic, until a CAND_ACK with that gen)"],
               "seconds: Established at 0 (gen 1), no CAND_ACK for it; the list changes at 130 (gen 2, acked at 140), at 150 "
               "(gen 3) and at 152 (gen 4, acked at 156); traffic ends at 200; the list changes at 210 (gen 5, never acked)",
               "gen 1 at 0, resent at 1, 3, 7, 67 and 127; gen 2 at 130, resent 131, 133, 137, then no more (acked); gen 3 "
               "at 150, resent 151, 153; gen 4 waits to 155 (5 s after 150), acked at 156; gen 5 at 210, resent 211, 213, "
               "217, and no 60-s resend without traffic",
               OrderedDict([("sends (s, gen)", [list(x) for x in got]), ("lines", log)]))


# ---------------------------------------------------------------------------------------------- §7.1: how a hub learns a NAT
def pa7_8_hub_learns_nat():
    log = []
    nat_pub = ("198.19.0.7", 61000)
    m = PM.Machine("M", ["198.18.5.2"], hubs=[("H", (HUB_IP, HUB_PORT))], log=log, rand=fixed_rand(0x60))
    h = PM.Machine("H", [HUB_IP], log=log, rand=fixed_rand(0x70))
    p = m.create(0, "H", "pair", "direct", (HUB_IP, HUB_PORT), 0, "a hub's roster address")
    (pp, token), = m.probe_round(0)                                             # (1) M probes the hub's roster address
    req = PM.request(token, b"\0" * 4)
    dst, resp = h.on_request(20, "M", nat_pub, 0, req, 80, from_hub_session=True)   # (2) observed = the NAT's address
    hub_paths_before = [q for q in h.paths.values() if q.peer == "M"]
    ok = m.on_response(40, pp.id, resp, (HUB_IP, HUB_PORT), hub="H")             # validates M's path; the hub's report
    lst = m.candidates("H", [("198.18.5.2", "lan")], [40000], observed_by_peer=PM.parse_addr18(resp[16:34]))
    refl = [r for r in lst if r[0] == 2]
    took = h.on_cand(60, "M", "s1", True, "pair", 1, refl, lanes=1)              # (3) the CAND
    (hp, htoken), = h.probe_round(60)                                            # (4) the hub probes it
    hresp = PM.response(htoken, b"\0" * 4, PM.addr18(HUB_IP, HUB_PORT), 80)
    hok = h.on_response(100, hp.id, hresp, nat_pub)
    assert dst == nat_pub and not hub_paths_before and ok and p.state == "Validated"
    assert refl == [(2, 0, nat_pub)] and took == "applied" and hok and hp.state == "Validated" and hp.remote == nat_pub
    return rec("pa7-8-hub-learns-a-nat", ["PA7.8 (§7.1: how a hub learns where to send to a machine behind a NAT, in four "
                                         "steps)"],
               "M at 198.18.5.2:40000 behind a NAT that maps it to 198.19.0.7:61000; the hub at 198.18.0.10:5000. (1) M "
               "probes the roster address at 0; (2) the hub answers at 20 ms, observed 198.19.0.7:61000; (3) M's path is "
               "Validated at 40 ms and M lists that address to the hub as a reflexive candidate (CAND at 60 ms); (4) the hub "
               "probes it and validates it at 100 ms",
               "the hub's answer goes to where the request came from, and the hub has no path to M until the CAND: none is "
               "made from the request's source; after step 4 the hub has one Validated path, to 198.19.0.7:61000",
               OrderedDict([("hub's paths to M before the CAND", len(hub_paths_before)),
                            ("M's list to the hub (reflexive)", ["%s:%d" % r[2] for r in refl]),
                            ("hub's path after step 4", "%s Validated to %s:%d" % ((hp.id,) + nat_pub)), ("lines", log)]))


# ---------------------------------------------------------------------------------------------- §7.3: reports
class ReportEffect:
    """§7.3: in this file a report is measurement: it changes no path's state; its only effect is ranking (§5)."""

    def __init__(self, log):
        self.log = log
        self.reports = PR.Reports(log)

    def on_report(self, t, path, sent_3s, received_3s):
        return self.reports.loss_rule(t, path["id"], sent_3s, received_3s)


def pa7_23_report_no_state():
    log = []
    eff = ReportEffect(log)
    d = {"id": "d", "state": "Validated"}
    ranked = []
    for t in range(3000, 63001, 500):
        ranked.append(eff.on_report(t, d, 30, 0))
        assert d["state"] == "Validated"
    assert all(ranked) and eff.reports.below_until["d"] == 63000 + 60000
    sim = C.Sim(log)
    sim.add(0, "d", "direct", 1, 20, samples=(20,) * 4)
    sim.run(0, 5000)
    assert sim.in_use.id == "d" and sim.data_on(0, 5000) == ["d"]
    return rec("pa7-23-a-report-changes-no-state", ["PA7.23 (§7.3: a report is measurement; it changes no path's state and "
                                                   "never makes the path rules withhold a packet or stop using a path)"],
               "reports twice a second for 60 s saying none of the 30 packets sent on path d in the last 3 s arrived",
               "d is ranked below every other Validated path (for 60 s from each such report) and stays Validated; with no "
               "other path it is still the one used and carries every packet",
               OrderedDict([("d's state after every report", "Validated"), ("ranked below until (ms)", 123000),
                            ("sent on, with d the only path", ["d"])]))


class ReportClock:
    """§7.3: while a normal session has traffic, each side sends a REPORT twice a second."""

    def __init__(self):
        self.last = None
        self.sends = []

    def every_ms(self):
        return 500

    def tick(self, t, traffic):
        if not traffic:
            self.last = None
            return
        if self.last is None or t - self.last >= self.every_ms():
            self.last = t
            self.sends.append(t)


def pa7_17_reports_twice():
    c = ReportClock()
    for t in range(0, 75001, 100):
        c.tick(t, t <= 3000 or t >= 70000)
    assert c.sends == [0, 500, 1000, 1500, 2000, 2500, 3000] + list(range(70000, 75001, 500)), c.sends
    return rec("pa7-17-reports-twice-a-second", ["PA7.17 (§7.3: while a normal session has traffic each side sends a REPORT "
                                                "twice a second; the body length exact is r1-tags-reports)"],
               "a session with traffic from 0 to 3 s, none from then to 70 s, and traffic from 70 s",
               "a REPORT every 500 ms while there is traffic and none while there is none",
               OrderedDict([("REPORTs at (ms)", c.sends)]))


class LaneNoter:
    """§7.3: a receiver notes the highest counter of each lane at least every 50 ms; settled is the newest noted counter
    such that 250 ms have passed since, or the window has since moved past it (more than 8191 below the present highest)."""

    def __init__(self):
        self.notes = []

    def every_ms(self):
        return 50

    def run(self, rate_per_ms, until):
        for t in range(0, until + 1, self.every_ms()):
            self.notes.append((t, t * rate_per_ms))

    def settled(self, t, highest):
        ok = [c for at, c in self.notes if at <= t and (t - at >= 250 or c < highest - 8191)]
        return max(ok) if ok else None


def pa7_19_settled():
    out = OrderedDict()
    for label, rate in (("a lane at 1,000 packets a second", 1), ("a lane at 100,000 packets a second", 100)):
        n = LaneNoter()
        n.run(rate, 1040)
        out[label] = n.settled(1040, 1040 * rate)
    assert out == {"a lane at 1,000 packets a second": 750, "a lane at 100,000 packets a second": 95000}, out
    return rec("pa7-19-settled", ["PA7.19 (§7.3: a receiver notes the highest counter of each lane at least every 50 ms; "
                                 "settled is the newest counter noted such that 250 ms have passed since, or the window has "
                                 "since moved past it)"],
               "two lanes, counters rising steadily from 0 at t=0: 1,000 packets a second, and 100,000; noted every 50 ms; a "
               "REPORT at 1,040 ms",
               "the slow lane's settled is 750 (the newest noted at least 250 ms before: at 750 ms); the fast lane's is "
               "95,000 (noted at 950 ms, already more than 8,191 below the highest, 104,000), which noting every 50 ms "
               "makes so", OrderedDict([("settled at 1,040 ms", out)]))


def report_on(session_kind):
    """§7.3: reports are not acknowledged and not resent; a REPORT on a limited session is dropped."""
    if session_kind != "normal":
        raise Drop("paths 7.3", "a REPORT on a limited session")
    return []                       # nothing is sent back


def pa7_28_reports_not_acked():
    out = []
    for kind in ("normal", "restricted", "control-only", "join"):
        try:
            back = report_on(kind)
            out.append(OrderedDict([("session", kind), ("taken", True), ("sent back", back)]))
        except Drop as d:
            out.append(OrderedDict([("session", kind), ("taken", False), ("dropped", d.reason)]))
    assert [x["taken"] for x in out] == [True, False, False, False] and out[0]["sent back"] == []
    c = ReportClock()
    for t in range(0, 2001, 100):
        c.tick(t, True)
    assert c.sends == [0, 500, 1000, 1500, 2000]          # a lost report (at 500) is not sent again: the next is due
    return rec("pa7-28-reports-not-acked", ["PA7.28 (§7.3: reports are not acknowledged and not resent; a REPORT on a limited "
                                           "session is dropped; an unknown tag is r1-tags-reports)"],
               "a REPORT on a normal, restricted, control-only and join session; a sender whose REPORT at 500 ms is lost",
               "on the normal session it is taken and nothing is sent back; on each limited session it is dropped; the lost "
               "report is not resent: the next goes at 1,000 ms as it would have",
               OrderedDict([("received", out), ("REPORTs sent (ms)", c.sends)]))


# ---------------------------------------------------------------------------------------------- §8: DF, ICMP, watching
def dont_fragment(what, size, ipv4=True):
    """§8: on IPv4 every probe above the smallest and every data packet above 1312 bytes is sent with 'don't fragment'."""
    if not ipv4:
        return None
    return size > 1232 if what == "probe" else size > 1312


class Watched(PR.Pmtu):
    """§8: an ICMP message from the outer network about packet size is ignored; only probes change a size."""

    def on_outer_icmp(self, t, mtu):
        self.emit(t, "IGNORED outer ICMP size message (%d)" % mtu)


def pa8_3_df_and_icmp():
    table = [("probe", 1232), ("probe", 1408), ("probe", 8944), ("data", 1312), ("data", 1313), ("data", 1472)]
    df = [OrderedDict([("what", w), ("size", s), ("don't fragment", dont_fragment(w, s))]) for w, s in table]
    assert [x["don't fragment"] for x in df] == [False, True, True, False, True, True]
    log = []
    p = Watched(log, lambda t: 1472)
    for t in (0, 1000, 2000):
        p.tick(t)
    before = p.size
    p.on_outer_icmp(2500, 576)
    assert before == p.size == 1472
    return rec("pa8-3-dont-fragment-and-icmp", ["PA8.3 (§8: on IPv4 every probe above the smallest and every data packet above "
                                               "1312 bytes goes with 'don't fragment'; an ICMP message from the outer network "
                                               "about packet size is ignored)"],
               "probes of 1232, 1408 and 8944 bytes and data packets of 1312, 1313 and 1472 on IPv4; a path confirmed at "
               "1472 that then gets an outer ICMP message saying 576",
               "'don't fragment' on every probe but 1232 and on data above 1312; the size stays 1472",
               OrderedDict([("don't fragment", df), ("size after the ICMP message", p.size), ("lines", log)]))


class SizeWatch:
    """§8 watching the current size, seconds: the 5-second measurement on the path in use goes at the current size; if it is
    unanswered a smallest request goes at once; if that is answered the size probe was a miss: repeated twice 1 s apart,
    and three misses drop the size to the next lower value, probed at once."""

    def __init__(self, log, size, net):
        self.log, self.size, self.net = log, size, net
        self.misses = 0
        self.repeat_at = []
        self.liveness = []

    def misses_to_drop(self):
        return 3

    def carried(self, t, n):
        return self.net(t) is not None and n <= self.net(t)

    def probe(self, t, n, why):
        ok = self.carried(t, n)
        self.log.append("%4d s > probe %d (%s): %s" % (t, n, why, "answered" if ok else "unanswered"))
        return ok

    def measure(self, t):
        if self.probe(t, self.size, "the 5-second measurement"):
            self.misses = 0
            return
        if not self.probe(t, PR.LADDER[0], "smallest, at once"):
            self.liveness.append(t)
            return
        self.misses = 0
        self.repeat_at = [t + 1, t + 2]
        self.missed(t)

    def missed(self, t):
        """A miss: three of them drop the size to the next lower value, which is probed at once."""
        self.misses += 1
        if self.misses >= self.misses_to_drop():
            lower = max(s for s in PR.LADDER if s < self.size)
            self.log.append("%4d s > three misses: %d drops to %d" % (t, self.size, lower))
            self.size, self.misses, self.repeat_at = lower, 0, []
            self.probe(t, lower, "the lower size, at once")

    def tick(self, t):
        if t % 5 == 0 and t > 0:
            self.measure(t)
        if t in self.repeat_at:
            if self.probe(t, self.size, "repeated"):
                self.misses, self.repeat_at = 0, []
                return
            self.missed(t)


def pa8_4_watching():
    runs = OrderedDict()
    for label, net in (("the network carries 1440 from 3 s", lambda t: 1472 if t < 3 else 1440),
                       ("the path carries nothing from 3 s", lambda t: 1472 if t < 3 else None),
                       ("1440 from 3 s, 1472 again from 6 s", lambda t: 1440 if 3 <= t < 6 else 1472)):
        log = []
        w = SizeWatch(log, 1472, net)
        for t in range(0, 13):
            w.tick(t)
        runs[label] = (w.size, w.liveness, log)
    assert runs["the network carries 1440 from 3 s"][0] == 1440
    assert [l for l in runs["the network carries 1440 from 3 s"][2] if "drops to" in l] == \
        ["   7 s > three misses: 1472 drops to 1440"]
    assert runs["the path carries nothing from 3 s"][:2] == (1472, [5, 10])
    assert runs["1440 from 3 s, 1472 again from 6 s"][0] == 1472
    return rec("pa8-4-watching-the-size", ["PA8.4 (§8: watching the current size: a miss is repeated twice 1 s apart; three "
                                          "misses drop the size to the next lower value, probed at once; a smallest request "
                                          "unanswered is the liveness rule's)"],
               "a path in use at 1472, measured every 5 s (seconds): the network carries only 1440 from 3 s; carries nothing "
               "from 3 s; carries 1440 from 3 s and 1472 again from 6 s",
               "first: misses at 5, 6 and 7, the size drops to 1440 at 7 and 1440 is confirmed at once; second: the smallest "
               "request is unanswered at 5 and 10, the size is left as it is, for the liveness rule; third: misses at 5 and "
               "the repeat at 6 is answered, the size stays 1472",
               OrderedDict((k, OrderedDict([("size at 12 s", s), ("left to the liveness rule at (s)", lv), ("lines", lg)]))
                           for k, (s, lv, lg) in runs.items()))


# ---------------------------------------------------------------------------------------------- §9: the hint in the key store
class HintStore(PR.Hint):
    """§9: the hint is kept in the key store, written when the path becomes Validated from Probing, when it is no longer
    Validated or Suspect, or when the pair table is erased; erased when the peer leaves the roster."""

    def __init__(self, log):
        super().__init__(log)
        self.store = {}

    def write(self, t, peer, addr):
        self.store[peer] = (addr, t)

    def pair_table_erased(self, t, peer):
        if peer in self.store:
            self.write(t, peer, self.store[peer][0])

    def peer_left_roster(self, t, peer):
        self.store.pop(peer, None)


def pa9_4_hint_store():
    log = []
    h = HintStore(log)
    h.write(1000, "P", ("198.18.4.4", 40000))
    a = dict(h.store)
    h.pair_table_erased(5000, "P")
    b = dict(h.store)
    h.peer_left_roster(9000, "P")
    c = dict(h.store)
    assert a == {"P": (("198.18.4.4", 40000), 1000)} and b == {"P": (("198.18.4.4", 40000), 5000)} and c == {}, (a, b, c)
    return rec("pa9-4-hint-in-the-key-store", ["PA9.4 (§9: the hint is kept in the key store; written again when the pair "
                                              "table is erased; erased when the peer leaves the roster)"],
               "P's path Validated at 1 s (198.18.4.4:40000); the pair table erased at 5 s; P leaves the roster at 9 s",
               "the key store holds P's hint from 1 s, written again at 5 s (its age counts from then), and holds none "
               "after 9 s",
               OrderedDict([("at 1 s", "198.18.4.4:40000 written at 1000"), ("at 5 s", "written again at 5000"),
                            ("after 9 s", "none")]))


RECORDS = (pa1_6_hub, pa1_8_ranks, pa3_4_probing_gate, pa5_6_warm, pa5_7_lanes, pa5_10_sending_stops, pa5_11_any_path,
           pa6_6_traffic_again, pa6_7_hub_size_probes, pa7_4_one_peer, pa7_6_cand_sending, pa7_8_hub_learns_nat,
           pa7_23_report_no_state, pa7_17_reports_twice, pa7_19_settled, pa7_28_reports_not_acked, pa8_3_df_and_icmp,
           pa8_4_watching, pa9_4_hint_store)
