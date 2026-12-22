"""Paths (spec/k5p-paths-v1.md) §0 to §3 and §7.1, from the spec alone: the probe and its rules, validation, what may be
sent before it and the budget per destination, the two tables, the causes of a path, and candidates (the host list, the
hub majority, limited sessions' lists, the list in force, kept paths, the skip rules and private ranges).

Times are whole milliseconds of the machine's continuous clock. Addresses are (ip string, port). Each rule is a method of
its own, so a test can put a mutation in place of each."""

import ipaddress
import os
from collections import OrderedDict

SCHEDULE_MS = [0, 300, 600, 1600, 3600, 7600, 15600, 31600, 63600]   # §3: 0, 0.3, 0.6 s, then gaps of 1, 2, 4, 8, 16, 32 s
EVERY_MS = 60000                                                    # then once every 60 s
GAPS_MS = [300, 300, 1000, 2000, 4000, 8000, 16000, 32000]          # paths draft 17: each a gap from the request before it
OUTSTANDING_MS = 3000
BUDGET, NEWCOMER_SHARE, NEWCOMER_UNDER = 64, 8, 3
MAX_DIRECT, LIMITED_DIRECT = 32, 4
REQ_MIN = 48
LIST_EVERY_MS = 5000
KEPT_SILENCE_MS = 30000
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]


def addr18(ip, port):
    """§0: an address is addr[16] (IPv4 as ::ffff:a.b.c.d) then port[2], little-endian."""
    a = ipaddress.ip_address(ip)
    raw = (b"\0" * 10 + b"\xff\xff" + a.packed) if a.version == 4 else a.packed
    return raw + port.to_bytes(2, "little")


def parse_addr18(b):
    a = ipaddress.IPv6Address(b[:16])
    ip = str(a.ipv4_mapped) if a.ipv4_mapped else str(a)
    return ip, int.from_bytes(b[16:18], "little")


def request(token, tag, size_pt=REQ_MIN):
    """§2: kind 1, reserved, token[8], tag[4], padding zeros to the size wanted (at least 48, a multiple of 16)."""
    assert size_pt >= REQ_MIN and size_pt % 16 == 0
    return bytes([1, 0, 0, 0]) + token + tag + b"\0" * (size_pt - 16)


def response(token, tag, observed, req_len):
    """§2: kind 2, reserved, token, tag, observed[18], req_len[2], reserved[12]: 48 bytes."""
    return bytes([2, 0, 0, 0]) + token + tag + observed + req_len.to_bytes(2, "little") + b"\0" * 12


def schedule_ms(i):
    """The i-th request's time when none is held back (from the path's creation)."""
    return SCHEDULE_MS[i] if i < len(SCHEDULE_MS) else SCHEDULE_MS[-1] + EVERY_MS * (i - len(SCHEDULE_MS) + 1)


def gap_ms(i):
    """Paths draft 17, §3: the gap from request i-1, as sent, to request i (i >= 1)."""
    return GAPS_MS[i - 1] if i - 1 < len(GAPS_MS) else EVERY_MS


class Path:
    def __init__(self, pid, peer, table, kind, remote, lane, cause, created, local=None, rank=None, record=None):
        self.id, self.peer, self.table, self.kind, self.remote, self.lane = pid, peer, table, kind, remote, lane
        self.cause, self.created, self.local, self.rank, self.record = cause, created, local, rank, record
        self.state = "Probing"
        self.sent = 0                       # requests sent on the probing schedule
        self.next_due = created             # when its next request falls due (paths draft 17: from the last as sent)
        self.outstanding = {}               # token -> (sent at, the size)
        self.tag = None
        self.kept = False
        self.last_heard = None
        self.rtt = None                     # its round-trip time in ms, once measured
        self.hint_pending = False           # paths draft 19: moved in by a promotion; the hint waits for a round trip


class Machine:
    def __init__(self, name, interfaces, hubs=(), tunnel=(), log=None, rand=None):
        self.name = name
        self.interfaces = [ipaddress.ip_address(x) for x in interfaces]     # its own interface addresses
        self.prefixes = []                                                  # its interfaces' prefixes
        self.hubs = OrderedDict(hubs)                                       # hub name -> (ip, port) roster address
        self.tunnel = [ipaddress.ip_network(n) for n in tunnel]
        self.log = [] if log is None else log
        self.rand = rand or (lambda n: os.urandom(n))
        self.paths = OrderedDict()                                          # id -> Path
        self.n = 0
        self.hub_reports = OrderedDict()                                    # hub -> (ip, port) its report
        self.hub_reported = None                                            # (ip, port) or None
        self.sent_to = []                                                   # (time, ip, what, path id or None)
        self.budget_log = []                                                # (time, ip, peer) requests on Probing paths
        self.turn = OrderedDict()                                           # ip -> the peers in turn order
        self.lists = {}                                                     # (peer, table) -> list in force info
        self.waiting_list = {}
        self.listed_to = {}                                                 # peer -> the candidates it lists to it
        self.leases = {}                                                    # peer -> {"direct": bool, "relayed": bool}
        self.counters = {}
        self.peer_ids = {}                                                  # peer -> its peer_id bytes
        self.sends_by_path = OrderedDict()                                  # path id -> its schedule's send times
        self.budget_sends = []                                              # (t, peer, path id) on paths in Probing
        self.turn_log = []                                                  # each pick: (t, ip, candidates, chosen)
        self.hint_writes = []                                               # (t, peer, address) each write of the hint
        self.req_tags = []                                                  # (t, path, tag hex) each request's tag
        self.lists_sent = []                                                # (t, peer, why) each list sent (§7.1)
        self.rx = OrderedDict()                                             # path id -> [rx_packets, rx_bytes] (§7.3)
        self.tun = []                                                       # (t, peer, kind, path id) IP to its TUN
        self.as_listed = set()                                              # (peer, table): a door's (paths draft 32)

    def emit(self, t, *w):
        self.log.append("%7d > %s %s" % (t, self.name, " ".join(str(x) for x in w)))

    def count(self, why):
        self.counters[why] = self.counters.get(why, 0) + 1

    # ------------------------------------------------------------------ §1: paths and their causes
    def create(self, t, peer, table, kind, remote, lane, cause, local=None, rank=None, record=None):
        if kind == "direct":
            n_direct = sum(1 for p in self.paths.values() if p.peer == peer and p.table == table and p.kind == "direct")
            cap = MAX_DIRECT if table == "pair" else LIMITED_DIRECT
            if n_direct >= cap:
                self.emit(t, "NO PATH", peer, remote, "(the table holds %d direct paths)" % cap)
                return None
        self.n += 1
        p = Path("p%d" % self.n, peer, table, kind, remote, lane, cause, t, local, rank, record)
        self.paths[p.id] = p
        self.emit(t, "PATH", p.id, peer, table, kind, "%s:%d" % remote if kind == "direct" else remote, "lane", lane,
                  "Probing", "(%s)" % cause)
        return p

    def on_packet_from(self, t, peer, src, table="pair"):
        """§1: a packet that authenticates from an address with no path creates no path; it is delivered, and that is
        all. A packet from a path's own remote address marks it alive (and is what a kept path lives on)."""
        for p in self.paths.values():
            if p.peer == peer and p.table == table and p.kind == "direct" and p.remote == src:
                p.last_heard = t
                return "delivered (on %s)" % p.id
        self.path_from_source(t, peer, src, table)
        return "delivered (no path from its address)"

    def path_from_source(self, t, peer, src, table):
        """No path is made from where a packet came from."""
        return None

    # ------------------------------------------------------------------ §2: the probe
    def answers(self, src_ip, from_hub_session):
        """§2: every request that authenticates is answered, except one whose source IP is one of the machine's own
        interface addresses (counted). A hub's IP is answered like any other."""
        return ipaddress.ip_address(src_ip) not in self.interfaces

    def respond_to(self, src, socket):
        """The response goes to the address the request came from, from the socket it arrived on."""
        return src

    def response_bytes(self, req_pt, observed, req_len):
        return response(req_pt[4:12], req_pt[12:16], addr18(*observed), req_len)

    def on_request(self, t, peer, src, socket, req_pt, udp_len, table="pair", from_hub_session=False):
        """A request that authenticated (§0: a replay never arrives here)."""
        if len(req_pt) < REQ_MIN or req_pt[0] != 1 or req_pt[1:4] != b"\0\0\0":
            self.count("a malformed probe")
            self.emit(t, "DROP probe from", "%s:%d" % src, "(malformed: kind %d, %d bytes)" % (req_pt[0], len(req_pt)))
            return None
        if not self.answers(src[0], from_hub_session):
            self.count("a request from one of its own interface addresses")
            self.emit(t, "NO ANSWER to", "%s:%d" % src, "(its source IP is one of this machine's interface addresses)")
            return None
        dst = self.respond_to(src, socket)
        resp = self.response_bytes(req_pt, src, udp_len)
        self.sent_to.append((t, dst[0], "response", None))
        self.emit(t, "RESPONSE to", "%s:%d" % dst, "from socket", socket, "(%d bytes on the wire)" % (len(resp) + 32),
                  "table", table)
        self.on_packet_from(t, peer, src, table)
        return dst, resp

    def address_ok(self, observed_ip, from_hub):
        """§2's address check: an interface address, or the hub-reported address. With none: skipped for a hub's
        response, and only an interface address for others."""
        ip = ipaddress.ip_address(observed_ip)
        if ip in self.interfaces:
            return True
        if self.hub_reported is not None:
            return ip == ipaddress.ip_address(self.hub_reported[0])
        return from_hub

    def on_response(self, t, path_id, resp_pt, src, hub=None):
        """§2, §3: matched by token against the requests outstanding on that path (3 s); the address check; a match
        validates. A response from a hub is that hub's report, whether or not it passes the check."""
        p = self.paths.get(path_id)
        if len(resp_pt) != 48 or resp_pt[0] != 2 or resp_pt[1:4] != b"\0\0\0":
            self.count("a malformed probe")
            self.emit(t, "DROP response", "(malformed)")
            return False
        token = resp_pt[4:12]
        sent = p.outstanding.get(token) if p else None
        if sent is None or t - sent[0] > OUTSTANDING_MS:
            self.count("a response that matches no outstanding request")
            self.emit(t, "DROP response", "(its token matches no request outstanding on %s)" % path_id)
            return False
        observed = parse_addr18(resp_pt[16:34])
        ok = p.kind != "direct" or self.address_ok(observed[0], hub is not None)   # before this response's report
        if hub is not None:
            self.hub_report(t, hub, observed)
        if not ok:
            self.count("a response that fails the address check")
            self.emit(t, "DROP response", "(observed %s:%d is neither an interface nor the hub-reported address)"
                      % observed, "its request stays outstanding")
            return False
        del p.outstanding[token]
        p.last_heard = t if src == p.remote else p.last_heard
        if p.state != "Validated":
            self.validate(t, p)
        elif p.table == "pair" and p.tag is None:
            self.tag_late(t, p)
        if p.hint_pending and p.table == "pair":
            self.write_hint(t, p, "the next token round trip on a path a promotion moved in (paths draft 19, §1)")
        return True

    def write_hint(self, t, p, why):
        p.hint_pending = False
        self.hint_writes.append((t, p.peer, p.remote))
        self.emit(t, "HINT", p.peer, "%s:%d" % p.remote if p.kind == "direct" else p.remote, "(%s)" % why)

    # ------------------------------------------------------------------ paths draft 19, §1: a limited table taken
    def takes_table(self, kind):
        """Only a control-only session's table made so by the lease is ever taken into the pair table; never a
        restricted session's, a join session's or a hub's session with a suspended member (the door)."""
        return kind == "control-only"

    def promoted(self, t, peer, table, kind):
        """K5P draft 69: the limited session of `table` became normal (or, for any other kind, ended). Paths draft 19,
        §1: each path of its table goes into the pair table where the pair table has none for that address on lane 0
        (state, round-trip time and tags kept); where the pair table has one not Validated and this one is Validated,
        the pair table's takes its state and round-trip time; else it is dropped. No relayed path moves (draft 23). The 32
        limit holds. Then the table is gone; nothing is probed; the hint is not written by the move; for §7.1 it is a
        normal session becoming Established (the list is sent)."""
        mine = [p for p in self.paths.values() if p.peer == peer and p.table == table]
        if not self.takes_table(kind):
            for p in mine:
                del self.paths[p.id]
                self.emit(t, "ERASE", p.id, "(the %s session's table is never taken: it goes with its session)" % kind)
            return
        for p in mine:
            if p.kind == "relayed":
                # paths draft 23 (§1): no relayed path moves; the pair's comes back by a grant once the relayed lease
                # holds again, and its own probe
                del self.paths[p.id]
                self.emit(t, "DROP", p.id, "(no relayed path moves: paths draft 23, §1)")
                continue
            twin = next((q for q in self.paths.values() if q.peer == peer and q.table == "pair" and q.kind == "direct"
                         and q.remote == p.remote and q.lane == 0), None)
            if twin is None:
                n_direct = sum(1 for q in self.paths.values() if q.peer == peer and q.table == "pair" and q.kind == "direct")
                if p.kind == "direct" and n_direct >= MAX_DIRECT:
                    del self.paths[p.id]
                    self.emit(t, "DROP", p.id, "(the pair table holds %d direct paths)" % MAX_DIRECT)
                    continue
                p.table = "pair"
                p.tag = None                # paths draft 21: a limited table's path has no tag (it had none)
                p.hint_pending = p.kind == "direct" and p.lane == 0
                self.emit(t, "MOVE", p.id, "into the pair table", p.state, "(paths draft 19, §1)")
            elif twin.state != "Validated" and p.state == "Validated":
                self.take_state(twin, p)
                del self.paths[p.id]
                self.emit(t, "TAKE", twin.id, "Validated from", p.id, "(paths draft 19, §1)")
            else:
                del self.paths[p.id]
                self.emit(t, "DROP", p.id, "(the pair table's own is kept)")
        self.lists_sent.append((t, peer, "a normal session with the peer became Established (§7.1): the promotion"))
        self.emit(t, "SEND CAND", peer, "(§7.1: the promotion counts as a normal session becoming Established)")

    def take_state(self, twin, p):
        """Paths draft 19, §1: the pair table's path takes the limited path's Validated state and round-trip time. Paths
        draft 25: its last-heard time becomes the later of its own and the limited path's (so the state holds, and a later
        time is never moved back), and it keeps the later of the two next-request times (nothing goes because of the
        move). A path that moves in whole keeps all of these as they are."""
        twin.state, twin.rtt = "Validated", p.rtt
        heard = [x for x in (twin.last_heard, p.last_heard) if x is not None]
        twin.last_heard = max(heard) if heard else None
        twin.next_due = max(twin.next_due, p.next_due)

    def validate(self, t, p):
        p.state = "Validated"
        if p.tag is None and p.table == "pair":
            p.tag = self.rand(4)            # paths draft 21 (§4, §7.2): tags are the pair table's; a limited path has none
        self.emit(t, "VALIDATED", p.id, "(a token round trip)")

    def tag_late(self, t, p):
        """Paths draft 21 (§1, §4): a path Validated in the pair table with no tag (moved from a control-only session's
        table) is given its tag at its next accepted response, and the request that tells the peer goes then (§7.2)."""
        p.tag = self.rand(4)
        self.emit(t, "TAG", p.id, p.tag.hex(), "(its next accepted response after the move; a request with it at once)")
        self.request_on(t, p, False)

    # ------------------------------------------------------------------ §0: a replay never arrives
    def open_wire(self, sess, pkt):
        """§0: a packet authenticates only if its tag verifies and the replay window takes it as new; a replay is
        dropped, and for this file it never arrived. Returns the plaintext, or None."""
        from .wire import Drop
        try:
            kind, pt = sess.open(pkt)
        except Drop:
            return None
        return pt

    # ------------------------------------------------------------------ §1, §3: a relayed path
    def grant(self, t, peer, table, hub):
        """§1 cause 2: a relayed path, granted, is created in Probing; §3: it is validated by a probe through it."""
        p = self.create(t, peer, table, "relayed", hub, 0, "a relayed grant", rank=3)
        self.on_grant(t, p)
        return p

    def on_grant(self, t, p):
        """A grant validates nothing."""

    def on_relayed_request(self, t, peer, req_pt, k5p_len, table="pair"):
        """§2: on a relayed path the response goes back along the same relayed path, observed zeros, req_len the K5P
        packet's length."""
        if len(req_pt) < REQ_MIN or req_pt[0] != 1 or req_pt[1:4] != b"\0\0\0":
            self.count("a malformed probe")
            return None
        resp = response(req_pt[4:12], req_pt[12:16], b"\0" * 18, k5p_len)
        self.emit(t, "RESPONSE back along the relayed path", "(%d bytes on the wire)" % (len(resp) + 32), "table", table)
        return resp

    # ------------------------------------------------------------------ §7.1: what a machine lists
    def candidates(self, peer, interfaces, lane_ports, observed_by_peer=None):
        """§7.1 'What a machine lists': host candidates (its interface addresses, each lane's port; not loopback,
        link-local, the tunnel's own addresses, other tunnels or point-to-point interfaces); reflexive ones from hubs
        (its hub-reported address); one for this peer only (the address it observed for this machine); nothing else."""
        out = []
        for ip, kind in interfaces:
            a = ipaddress.ip_address(ip)
            if kind in ("tunnel", "other-tunnel", "point-to-point") or a.is_loopback or a.is_link_local:
                continue
            for lane, port in enumerate(lane_ports):
                out.append((1, lane, (ip, port)))
        if self.hub_reported is not None:
            out.append((2, 0, self.hub_reported))
        if observed_by_peer is not None and all(r[2] != observed_by_peer for r in out):
            out.append((2, 0, observed_by_peer))
        self.listed_to[peer] = [r[2] for r in out if r[0] == 2]
        return out

    def door_list(self, full, observed):
        """Paths draft 32, §7.1 'Sending': while the suspension is in force at the member itself, its list for a hub is a
        limited session's whatever kind of session it goes on: lane 0 only, at most 4 records, the address that hub
        observed first among them. `full` is the list it would send that hub on a normal session; the other lane-0 records
        follow in that list's order (a reading: the text fixes only the first)."""
        lane0 = [r for r in full if r[1] == 0]
        first = [r for r in lane0 if r[2] == observed][:1]
        if not first and observed is not None:
            first = [(2, 0, observed)]
        return (first + [r for r in lane0 if r[2] != observed])[:LIMITED_DIRECT]

    @staticmethod
    def same_list(a, b):
        """Paths draft 32, §7.1: a list that holds the same records as the one last sent is not a new list, whatever
        their order."""
        return b is not None and sorted(a) == sorted(b)

    # ------------------------------------------------------------------ §3: what may be sent, the schedule, the budget
    def may_send(self, p, what):
        """§3, §4: on a path that is not Validated or Suspect, nothing but probes."""
        return what == "probe" or p.state in ("Validated", "Suspect")

    def send(self, t, p, what):
        if not self.may_send(p, what):
            self.count("refused by its own check: not a probe on a path not yet Validated")
            self.emit(t, "REFUSE", what, "on", p.id, "(%s: only probes)" % p.state)
            return False
        if p.kind == "direct" and what != "probe" and not self.lease_allows(p):
            self.emit(t, "REFUSE", what, "on", p.id, "(its lease does not allow data on a direct path)")
            return False
        self.sent_to.append((t, p.remote[0] if p.kind == "direct" else p.remote, what, p.id))
        self.emit(t, "SEND", what, "on", p.id)
        return True

    def lease_allows(self, p):
        return self.leases.get(p.peer, {}).get(p.kind, True)

    # ------------------------------------------------------------------ paths draft 24, §5: what arrives
    def takes_ip(self, peer, kind):
        """§5 (draft 24): what arrives is taken as data only while this machine's admit for the peer on that kind of
        path is yes; each end judges by its own lease."""
        return self.leases.get(peer, {}).get(kind, True)

    def on_authenticated(self, t, peer, what, size, src=None, relayed=None, table="pair"):
        """A packet that authenticated (its counter taken in the replay window: a replay never arrives here), from `src`
        on a direct path, or through the relayed path `relayed`. It marks its path alive and is counted for its tag
        (rx_packets: non-probe) whatever it carries; IP that arrived on a kind of path whose admit is not yes is then
        dropped and counted. Control frames and probes are not touched."""
        kind = "direct" if relayed is None else "relayed"
        if kind == "direct":
            how = self.on_packet_from(t, peer, src, table)
            p = next((q for q in self.paths.values() if q.peer == peer and q.table == table and q.kind == "direct"
                      and q.remote == src), None)
        else:
            p = self.paths[relayed]
            p.last_heard = t
            how = "delivered (on %s)" % p.id
        if p is not None and what != "probe":
            r = self.rx.setdefault(p.id, [0, 0])
            r[0] += 1
            r[1] += size
        if what == "ip" and not self.takes_ip(peer, kind):
            self.count("IP on a %s path whose lease is out: dropped after it authenticated" % kind)
            self.emit(t, "DROP IP from", peer, "on", p.id if p is not None else "%s:%d (no path)" % src,
                      "(paths §5: its %s lease is out here; authenticated, counted)" % kind)
            return "dropped and counted"
        if what == "ip":
            self.tun.append((t, peer, kind, p.id if p is not None else None))
            self.emit(t, "TUN IP from", peer, "on", p.id if p is not None else "%s:%d (no path)" % src)
        return how

    def choose_for_data(self, t, peer):
        """§5 (the part §3 needs): data only on a path whose lease allows it and that is Validated."""
        best = None
        for p in self.paths.values():
            if p.peer == peer and p.table == "pair" and p.state == "Validated" and self.lease_allows(p):
                if best is None or (p.rank or 3) < (best.rank or 3):
                    best = p
        return best

    def on_session(self, t, peer, conf_src):
        """§3: the handshake validates no path. The responder takes no address from it (K5P's ACK goes where K5P says,
        and nothing else does)."""
        self.emit(t, "SESSION", peer, "(its CONF came from %s:%d; K5P's ACK goes there; no path is made from it)" % conf_src)

    def due(self, p, t):
        return p.state == "Probing" and p.next_due <= t

    def next_time(self, p, sent_at):
        """Paths draft 17, §3: after the first, each time is a gap from the request before it as sent."""
        return sent_at + gap_ms(p.sent)

    def pick(self, waiting, ip, t):
        """Paths draft 17, §3: the next to go: its peer has sent the fewest requests to that IP in the last 60 s; then the
        one waiting longest since it fell due; then the smaller peer_id (bytes); then that peer's path created first."""
        return min(waiting, key=lambda p: (len(self.in_window(ip, t, p.peer)), p.next_due, self.peer_id(p.peer),
                                           int(p.id[1:])))

    def peer_id(self, peer):
        return self.peer_ids.get(peer, peer.encode())

    def in_window(self, ip, t, peer=None):
        return [x for x in self.budget_log if x[1] == ip and t - x[0] < 60000 and (peer is None or x[2] == peer)]

    def budget_allows(self, ip, peer, t):
        """§3: at most 64 requests in any 60 s to one IP on paths in Probing; the last 8 only for a peer that sent fewer
        than 3 to that IP in those 60 s."""
        n = len(self.in_window(ip, t))
        if n >= BUDGET:
            return False
        if n >= BUDGET - NEWCOMER_SHARE:
            return self.newcomer(ip, peer, t)
        return True

    def newcomer(self, ip, peer, t):
        return len(self.in_window(ip, t, peer)) < NEWCOMER_UNDER

    def probe_round(self, t, deliver=None):
        """Every request due now on a path in Probing, served by destination IP, one peer at a time in turn."""
        due = [p for p in self.paths.values() if p.kind == "direct" and self.due(p, t)]
        hubs = {ip for ip, _port in self.hubs.values()}
        out = []
        by_ip = OrderedDict()
        for p in due:
            by_ip.setdefault(p.remote[0], []).append(p)
        for ip, ps in by_ip.items():
            if ip in hubs:                                     # a hub's roster address is outside the budget
                for p in ps:
                    out.append(self.request_on(t, p, budgeted=False))
                continue
            waiting = list(ps)
            while waiting:
                p = self.pick(waiting, ip, t)
                self.turn_log.append((t, ip, [(q.id, len(self.in_window(ip, t, q.peer)), q.next_due, self.peer_id(q.peer),
                                               int(q.id[1:])) for q in waiting], p.id))
                if not self.budget_allows(ip, p.peer, t):
                    break                                      # if that request may not go, none goes
                out.append(self.request_on(t, p, budgeted=True))
                waiting.remove(p)
        return [x for x in out if x]

    def request_on(self, t, p, budgeted):
        token = self.rand(8)
        p.outstanding[token] = (t, REQ_MIN + 32)
        p.sent += 1
        p.next_due = self.next_time(p, t)
        self.sends_by_path.setdefault(p.id, []).append(t)
        if budgeted:
            self.budget_log.append((t, p.remote[0], p.peer))
            self.budget_sends.append((t, p.peer, p.id))
        self.sent_to.append((t, p.remote[0], "probe", p.id))
        self.req_tags.append((t, p.id, (p.tag or bytes(4)).hex()))      # §2, §7.2: the tag a request carries (zeros: none)
        self.emit(t, "REQUEST on", p.id, "to", "%s:%d" % p.remote, "(80 bytes)")
        return p, token

    # ------------------------------------------------------------------ §7.1: hub reports and the majority
    def hub_report(self, t, hub, observed):
        self.hub_reports[hub] = observed
        before = self.hub_reported
        self.hub_reported = self.majority()
        if self.hub_reported != before:
            self.emit(t, "HUB-REPORTED", "%s:%d" % self.hub_reported if self.hub_reported else "none")

    def majority(self, peer_ids=None):
        """§7.1: one IP reported by more hubs than any other, by at least two, is the hub-reported address (with one
        hub, its report); a tie, or all different: none. Ports differing: the agreeing hub with the smallest peer_id."""
        reps = list(self.hub_reports.items())
        if not reps:
            return None
        if len(reps) == 1:                                     # only one hub exists or answers: its report is taken
            return reps[0][1]
        by_ip = OrderedDict()
        for hub, (ip, port) in reps:
            by_ip.setdefault(ip, []).append((hub, port))
        counts = sorted(((len(v), ip) for ip, v in by_ip.items()), reverse=True)
        top = counts[0][0]
        if top < 2 or (len(counts) > 1 and counts[1][0] == top):
            return None
        ip = counts[0][1]
        agree = by_ip[ip]
        ports = {port for _h, port in agree}
        if len(ports) == 1:
            return (ip, agree[0][1])
        hub = min(agree, key=lambda hp: (peer_ids or {}).get(hp[0], hp[0]))
        return (ip, hub[1])

    # ------------------------------------------------------------------ §7.1: receiving a CAND
    def skip_reason(self, rec, peer, lanes, own_listed, hub_ips, list_has_receiver_ip):
        kind, lane, (ip, port) = rec
        a = ipaddress.ip_address(ip)
        if kind not in (1, 2):
            return "an unknown kind"
        if lane >= lanes:
            return "a lane not below the session's count"
        if port == 0:
            return "a zero port"
        if a.is_unspecified or a.is_multicast or a.is_loopback or a.is_link_local:
            return "unspecified, multicast, loopback or link-local"
        if a.version == 4 and (a == ipaddress.ip_address("255.255.255.255") or a in ipaddress.ip_network("0.0.0.0/8")
                               or a in ipaddress.ip_network("240.0.0.0/4")):
            return "broadcast, 0.0.0.0/8 or 240.0.0.0/4"
        if any(a in n for n in self.tunnel):
            return "inside the tunnel's own ranges"
        if a in self.interfaces:
            return "the receiver's own interface address"
        if (ip, port) in own_listed:
            return "an address the receiver itself lists as a candidate"
        if ip in hub_ips:
            return "a hub's IP"
        if self.private_skipped(a, list_has_receiver_ip):
            return "a private range, with no prefix of the receiver's and no claim of one NAT"
        return None

    def private_skipped(self, a, list_has_receiver_ip):
        """§7.1: a private or unique-local record is skipped unless it is inside one of the receiver's own prefixes, or
        a reflexive record of the same list has the receiver's hub-reported IP."""
        if not any(a in n for n in PRIVATE if n.version == a.version):
            return False
        if any(a in n for n in self.prefixes):
            return False
        return not list_has_receiver_ip

    def on_cand_body(self, t, peer, session, newest, table, body, lanes, **kw):
        """§7.1's CAND body: gen[4], n[1] (0..32), reserved[3] zeros, n records of 20 bytes (kind, lane, address[18]). A
        body that is not exactly that long, or whose reserved bytes are not zero, is malformed: dropped and counted, not
        acknowledged (PN64 (c)). n above 32 is §7.1's 33 records (refused, PN6)."""
        if len(body) < 8 or body[5:8] != b"\0\0\0" or len(body) != 8 + 20 * body[4]:
            self.count("a malformed CAND")
            self.emit(t, "DROP CAND", "(malformed: %d bytes; dropped and counted, not acknowledged)" % len(body))
            return "dropped and counted (malformed)"
        gen = int.from_bytes(body[:4], "little")
        records = [(body[8 + 20 * i], body[9 + 20 * i], parse_addr18(body[10 + 20 * i:28 + 20 * i]))
                   for i in range(body[4])]
        return self.on_cand(t, peer, session, newest, table, gen, records, lanes, **kw)

    def trim_door(self, records):
        """Paths draft 32, §7.1 'Receiving': at a hub's end of the door, of a list's records only those of lane 0 are used,
        the reflexive ones first and then the host ones, each kind in the list's order, an address (IP and port) listed
        twice once, at most 4. The others are nothing to it and are not kept."""
        out, seen = [], set()
        for kind in (2, 1):
            for r in records:
                if r[0] == kind and r[1] == 0 and r[2] not in seen and len(out) < LIMITED_DIRECT:
                    seen.add(r[2])
                    out.append(r)
        return out

    def on_cand(self, t, peer, session, newest, table, gen, records, lanes, limited=False, observed_for_me_limited=(),
                members_restricted=False, door=False):
        """§7.1 receiving. `records`: [(kind, lane, (ip, port))]. `door`: the session is this hub's end of the door (K5P
        §2, paths draft 32): the list is judged as on a normal session and trimmed. Returns what it did."""
        if members_restricted:
            self.count("a CAND between two members on a restricted session")
            self.emit(t, "DROP CAND", "gen", gen, "(two members on a restricted session exchange no lists; counted)")
            return "dropped"
        if limited and not door and (len(records) > LIMITED_DIRECT or any(r[1] != 0 for r in records)):
            self.count("a limited session's list over 4 records or not lane 0")
            self.emit(t, "DROP CAND", "gen", gen, "(a limited session's list over 4 records or not lane 0: dropped whole; "
                                                 "no CAND_ACK; its gen not taken; counted)")
            return "dropped whole"
        if len(records) > 32:
            self.emit(t, "REFUSE CAND", "gen", gen, "(33 records or more)")
            return "refused"
        self.emit(t, "CAND_ACK", gen, "to", peer)
        key = (peer, table)
        cur = self.lists.get(key)
        if not newest or (cur is not None and cur["session"] == session and gen <= cur["gen"]):
            self.emit(t, "IGNORE CAND", "gen", gen, "(acknowledged; not the newest session, or gen not above the last)")
            return "acknowledged and ignored"
        if door:
            kept = self.trim_door(records)
            self.emit(t, "TRIM CAND", "gen", gen, "(the hub's end of the door: lane 0, reflexive first, then host, an "
                      "address once, at most 4):", ", ".join("%s:%d" % r[2] for r in kept) or "nothing")
            records = kept
            self.as_listed.add(key)
        if cur is not None and t - cur["applied"] < LIST_EVERY_MS:
            self.waiting_list[key] = (session, gen, records, lanes)
            self.emit(t, "WAIT CAND", "gen", gen, "(at most one list applied per 5 s: kept, the newest waiting)")
            return "waiting"
        return self.apply_list(t, peer, session, table, gen, records, lanes, observed_for_me_limited)

    def apply_list(self, t, peer, session, table, gen, records, lanes, observed_for_me_limited=()):
        own = set(self.listed_to.get(peer, ())) | ({self.hub_reported} if self.hub_reported else set())
        hub_ips = {ip for ip, _p in self.hubs.values()}
        claim = self.hub_reported is not None and any(r[0] == 2 and r[2][0] == self.hub_reported[0] for r in records)
        keep, skipped = [], []
        for r in records:
            why = self.skip_reason(r, peer, lanes, own, hub_ips, claim)
            if why:
                skipped.append((r, why))
                self.emit(t, "SKIP", "%s:%d" % r[2], "lane", r[1], "(%s)" % why)
            else:
                keep.append(r)
        self.lists[(peer, table)] = {"session": session, "gen": gen, "applied": t, "records": keep}
        self.replace(t, peer, table, keep)
        return "applied"

    def replace(self, t, peer, table, keep):
        """§7.1: a path whose record is in both lists keeps its state; one whose record is gone is erased if Probing,
        kept until it fails if Validated or Suspect; each new record gets a path, host candidates first."""
        names = {(r[1], r[2]) for r in keep}
        for p in list(self.paths.values()):
            if p.peer == peer and p.table == table and p.kind == "direct" and p.cause == "a candidate record":
                if (p.lane, p.remote) not in names:
                    if p.state == "Probing":
                        del self.paths[p.id]
                        self.emit(t, "ERASE", p.id, "(its record left the list; it was Probing)")
                    else:
                        p.kept = True
                        self.emit(t, "KEEP", p.id, "(its record left the list; Validated: kept while packets arrive "
                                                   "from its own address)")
        have = {(p.lane, p.remote) for p in self.paths.values() if p.peer == peer and p.table == table and p.kind == "direct"}
        # host candidates first, then the others, each kind in the list's order; at a hub's end of the door the trimmed
        # list's own order (paths draft 32)
        order = keep if (peer, table) in self.as_listed else sorted(keep, key=lambda r: r[0])
        for r in order:
            if (r[1], r[2]) not in have:
                self.create(t, peer, table, "direct", r[2], r[1], "a candidate record", rank=r[0])

    def tick_lists(self, t):
        """§7.1: a list that waited is applied when its 5 s are up."""
        for key, (session, gen, records, lanes) in list(self.waiting_list.items()):
            if t - self.lists[key]["applied"] >= LIST_EVERY_MS:
                del self.waiting_list[key]
                self.emit(t, "APPLY waiting CAND", "gen", gen)
                self.apply_list(t, key[0], session, key[1], gen, records, lanes)

    def admit_changed(self, t, peer, admit, relayed=()):
        """§4: admit no erases every path to the peer (K5P erases its sessions and the lists go with them); yes again
        brings back the roster's (a hub's) and the relayed paths; the candidates' come with the next session's list."""
        if not admit:
            for p in [p for p in self.paths.values() if p.peer == peer]:
                del self.paths[p.id]
                self.emit(t, "ERASE", p.id, "(admit is no)")
            self.lists = {k: v for k, v in self.lists.items() if k[0] != peer}
            return
        if peer in self.hubs:
            self.create(t, peer, "pair", "direct", self.hubs[peer], 0, "a hub's roster address")
        for hub in relayed:
            self.create(t, peer, "pair", "relayed", hub, 0, "a relayed grant", rank=3)

    def tick_kept(self, t):
        """§4, §7.1: a kept path is erased once nothing has authenticated on it from its own address for 30 s."""
        for p in list(self.paths.values()):
            if p.kept and p.last_heard is not None and t - p.last_heard >= KEPT_SILENCE_MS:
                del self.paths[p.id]
                self.emit(t, "ERASE", p.id, "(kept, and 30 s since the last packet from its own address)")
