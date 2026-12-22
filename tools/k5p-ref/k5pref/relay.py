"""The relay of k5p-relay-v1.md (draft 10), from that file alone: the envelope (§1), path ids and
path sets (§2), the control frames and the hub's open steps (§3), forwarding at the hub and the
peer's checks (§4), a relayed source's name and the path's size (§5), the hub's limits (§6), and
when path ids die (§7).

The hub's sessions with its members are modelled by what §3 and §4 read of them: each session's
kind, lanes, whether it is current and whether it counts (K5P §8.4), and the hub's pair table for
each member (the remote address and state of each lane's path, Paths §1). The packets between the
two members are real K5P (set 1's identities and sessions), carried whole as the inner packet.
"""

from collections import OrderedDict

from .primitives import HASH
from .wire import Drop

T_RELAY = 0x08
SUB_K5P, SUB_RESERVED = 0x00, 0x01
RELAY_OPEN, RELAY_GRANT, RELAY_REFUSE, RELAY_CLOSE, RELAY_SIZE = 0x38, 0x39, 0x3A, 0x3B, 0x3C
FRAME_NAMES = {RELAY_OPEN: "RELAY_OPEN", RELAY_GRANT: "RELAY_GRANT", RELAY_REFUSE: "RELAY_REFUSE",
               RELAY_CLOSE: "RELAY_CLOSE", RELAY_SIZE: "RELAY_SIZE"}
ENVELOPE = 10                        # §1: 10 bytes more than the packet sent direct
MIN_ENVELOPE = 26                    # §4 step 1
SIZES = (1232, 1408, 1440, 1472, 4000, 8944)   # Paths §8's list
FLOOR = 1322                         # §4 step 5 (Paths §8's floor, relayed)
MIN_GRANT_SIZE = 548                 # §3: a size below this is refused
MAX_LANES = 4
SMALL_BELOW = 1400                   # §3 (L148): a size below this sets K5P's small_path mark for the path's name
WANT_RULE = "yes"                    # relay draft 22: no want, and no RELAY_OPEN by any case, unless its own admit on a
                                     # relayed path is yes ("no": draft 21's CQ-R21-1 only; None: neither; mutations)
FORGET_MARK = True                   # relay draft 20 (CQ-R19-1): a removed relayed path's small_path mark is forgotten
REPEAT_EVERY = 1.0                   # §3 step 5: at most one repeat per set per second
IDLE_SET, NO_SESSION = 300.0, 30.0   # §7
BUCKET_RATE, BUCKET_DEPTH = 100e6 / 8, 2e6     # §6: 100 Mbit/s, 2 MB deep, per set per direction
LINK_RATE = 10 ** 9                  # §6 (draft 23): the hub's setting link-rate, in bits per second, 1 Gbit/s unless set
QUEUE_FULL = "§6: the hub's queue toward its link is full (dropped from the peer with the most queued)"
PER_PEER_SETS, TOTAL_SETS = 1024, 65536        # §6 tables
REFUSE_NOT_MEMBER, REFUSE_NO_RULE, REFUSE_NO_SESSION, REFUSE_LIMIT = 1, 2, 3, 4
REFUSE_WAIT_FIRST, REFUSE_WAIT_MAX = 10.0, 600.0   # §3: code 3 or 4 asked again not sooner than 10 s, doubling to 10 min
HUB_TAKES = (RELAY_OPEN, RELAY_CLOSE)              # §3's direction column: peer -> hub, and RELAY_CLOSE either way
PEER_TAKES = (RELAY_GRANT, RELAY_REFUSE, RELAY_CLOSE, RELAY_SIZE)
RELAY_CTYPES = range(0x38, 0x40)                   # the relay's range (K5P §8.1); 0x3D-0x3F unused (§8)


def le(n, k):
    return n.to_bytes(k, "little")


# ---------------------------------------------------------------- §1, §5

def envelope(path_id, inner, sub=SUB_K5P):
    """§1: type 0x08, sub, path_id[8], the whole inner K5P packet."""
    assert len(path_id) == 8
    return bytes([T_RELAY, sub]) + path_id + inner


def source_name(hub_pid, peer_pid, path_id):
    """§5: the 16-byte name given to K5P in place of an address, and port 0. `peer_pid` is the peer the
    path set names (the sender, at the receiver; the receiver, at the sender); `path_id` is the id the
    packet arrived under (at the receiver) or the send_id it is sent under (at the sender)."""
    addr = (b"\xff" + HASH(b"k5p relay pair", hub_pid, peer_pid)[:7]
            + HASH(b"k5p relay source", hub_pid, path_id)[:8])
    assert len(addr) == 16
    return addr, 0


def hub_figure(size_a, size_b):
    """§5: the largest size in Paths §8's list that is at most min(the two confirmed sizes) - 10, and at
    least 1232, the smallest in the list."""
    m = min(size_a, size_b) - ENVELOPE
    fit = [s for s in SIZES if s <= m]
    return max(fit) if fit else SIZES[0]


# ---------------------------------------------------------------- §3 frames

def f_open(req, peer_id, lanes):
    return le(req, 4) + peer_id + bytes([lanes]) + bytes(3)


def f_grant(req, peer_id, lanes, size, set_no, ids):
    """ids: [(send_id, recv_id)] for each lane, as this receiver sees them."""
    return le(req, 4) + peer_id + bytes([lanes, 0]) + le(size, 2) + set_no + b"".join(s + r for s, r in ids)


def f_refuse(req, code):
    return le(req, 4) + bytes([code])


def f_close(peer_id, set_no):
    return peer_id + set_no


def f_size(peer_id, size, set_no):
    return peer_id + le(size, 2) + bytes(2) + set_no


def parse_grant(b):
    req, pid, lanes, size, set_no = int.from_bytes(b[:4], "little"), b[4:20], b[20], int.from_bytes(b[22:24], "little"), b[24:32]
    ids = [(b[32 + 16 * i:40 + 16 * i], b[40 + 16 * i:48 + 16 * i]) for i in range(lanes)]
    assert len(b) == 32 + 16 * lanes
    return dict(req=req, peer_id=pid, lanes=lanes, size=size, set_no=set_no, ids=ids)


# ---------------------------------------------------------------- the hub

class HubPeer:
    """What the hub holds of one member: its admission, its sessions (kind, lanes, current, counts), its
    pair table (lane -> [remote address, state]) and the size the hub has confirmed toward it."""

    def __init__(self, pid, addr, lanes=4, size=1232):
        self.pid = pid
        self.admit = "yes"
        self.member = True
        self.sessions = [dict(kind="normal", lanes=lanes, current=True, counts=True, alive=True)]
        self.paths = OrderedDict((lane, [addr, "Validated"]) for lane in range(1))
        self.copy = OrderedDict()       # lane -> [addr, state]: the next-best path, the copy's while the path is Suspect
        self.size = size
        self.last_session = 0.0

    def normal_sessions(self):
        """§3: the current normal session or any previous normal session still alive."""
        return [s for s in self.sessions if s["kind"] == "normal" and s["alive"]]

    def current(self):
        return next((s for s in self.normal_sessions() if s["current"]), None)

    def valid_addrs(self):
        return {a for a, st in self.paths.values() if st in ("Validated", "Suspect")}


class PathSet:
    def __init__(self, a, b, lanes, set_no, ids):
        self.a, self.b, self.lanes, self.set_no = a, b, lanes, set_no
        self.ids = ids                  # {(sender, lane): path_id}
        self.last_forward = None
        self.last_repeat = None
        self.size = None
        self.buckets = {}               # direction (sender) -> [tokens, t]
        self.counts = OrderedDict()     # drop reason -> count, for status only

    def grant_for(self, me, req):
        other = self.b if me == self.a else self.a
        ids = [(self.ids[(me, lane)], self.ids[(other, lane)]) for lane in range(self.lanes)]
        return f_grant(req, other, self.lanes, self.size, self.set_no, ids)

    def count(self, why):
        self.counts[why] = self.counts.get(why, 0) + 1


class Shaper:
    """§6 (relay drafts 23 to 26): the hub's own shaper to its setting link-rate, and its send queue toward its link,
    which is what the shaper has not yet let through (draft 26: a datagram it has let through is not in the queue,
    whether or not its time at link-rate has passed).

    - Every datagram the hub forwards enters the queue, and only if it fits: the queue holds at most 1 ms of link-rate,
      and never less than one datagram of the largest size the hub forwards (Hub.largest_forwarded).
    - Full, it drops from the peer with the most queued (draft 26): the bytes queued are counted for each sending peer,
      the arriving datagram with its sender's; if its sender then has the most, or as many as the most, the arriving one
      is dropped; otherwise the newest of the peer with the most, and so again until the arriving one fits (of two other
      peers tied for the most, the first in the queue's order: the hub's choice). Each drop is counted against its set;
      nothing is sent to its sender.
    - The shaper lets a datagram through once the time at link-rate of the one before it has passed, serving the sending
      peers in turn: deficit round-robin by bytes, a quantum of one datagram of the largest size the hub forwards.
    - At one instant, what is due to be let through goes before a datagram that arrives then."""

    def __init__(self, hub, link_rate=LINK_RATE):
        self.hub, self.link_rate = hub, link_rate
        self.q = OrderedDict()          # sender -> [(arrived, n, ps, (to, addr, d, note))], oldest first
        self.active = []                # senders with a datagram queued, in their turn
        self.deficit = {}
        self.turn_given = False         # the head of `active` has had its quantum this turn
        self.free_at = None             # when the time at link-rate of the datagram last let through passes
        self.out = []                   # (t, to, addr, d, note): let through, in order

    def limit(self):
        return max(self.link_rate // 8 // 1000, self.hub.largest_forwarded())

    def queued(self):
        return sum(n for items in self.q.values() for _a, n, _p, _i in items)

    def link_time(self, n):
        from fractions import Fraction
        return Fraction(8 * n, self.link_rate)

    def offer(self, sender, ps, item, now):
        """A datagram the hub forwards (§4 step 7's batch), to the queue; then what is due is let through."""
        self.run(now)
        n = len(item[2])
        while self.queued() + n > self.limit():
            by = OrderedDict((s, sum(x[1] for x in items)) for s, items in self.q.items() if items)
            by[sender] = by.get(sender, 0) + n                 # the arriving datagram with its sender's
            most = max(by.values())
            if by[sender] >= most:
                ps.count(QUEUE_FULL)
                return "dropped"
            victim = next(s for s, b in by.items() if b == most)
            _a, _n, vps, _i = self.q[victim].pop()
            vps.count(QUEUE_FULL)
            if not self.q[victim]:
                self._leave(victim)
        if sender not in self.q or not self.q[sender]:
            self.q[sender] = []
            self.active.append(sender)
            self.deficit[sender] = 0
        self.q[sender].append((now, n, ps, item))
        self.run(now)
        return "queued"

    def _leave(self, s):
        if self.active and self.active[0] == s:
            self.turn_given = False
        self.active.remove(s)
        self.deficit[s] = 0

    def _next(self):
        """Deficit round-robin by bytes: the next datagram to let through."""
        quantum = max(self.hub.largest_forwarded(), 1)
        while True:
            s = self.active[0]
            if not self.turn_given:
                self.deficit[s] += quantum
                self.turn_given = True
            arrived, n, ps, item = self.q[s][0]
            if n <= self.deficit[s]:
                self.q[s].pop(0)
                self.deficit[s] -= n
                if not self.q[s]:
                    self._leave(s)
                return arrived, n, ps, item
            self.active.append(self.active.pop(0))
            self.turn_given = False

    def run(self, now):
        """Lets through every datagram due by now: each once the one before has had its time at link-rate."""
        while self.active:
            first = min(items[0][0] for items in self.q.values() if items)
            t = first if self.free_at is None else max(self.free_at, first)
            if t > now:
                return
            arrived, n, ps, item = self._next()
            t = arrived if self.free_at is None else max(self.free_at, arrived)
            self.free_at = t + self.link_time(n)
            to, addr, d, note = item
            if self.hub.set_of(ps.a, ps.b) is not ps:
                self.hub.log.append("discarded a queued datagram of deleted set %s (§4 step 7)" % ps.set_no.hex())
                continue
            self.hub.sent.append(item)
            self.out.append((t, to, addr, d, note))


class Hub:
    def __init__(self, pid, ids, set_no_first, may_talk=lambda a, b: True, heads=()):
        """ids: the path ids the hub's randomness gives, in order (a vector's fixed inputs);
        set_no_first: the set number of the first set (4 random bytes, then the counter; the hub's choice, §2);
        heads: the 4-byte random draws it makes when the counter is used up, in order."""
        self.pid = pid
        self.peers = OrderedDict()
        self.sets = OrderedDict()       # frozenset({a, b}) -> PathSet
        self.table = {}                 # path_id -> (sender, lane, receiver, PathSet)
        self._ids = list(ids)
        self._set_no = set_no_first
        self._heads = list(heads)
        self.may_talk = may_talk
        self.queues = OrderedDict()     # lane -> [(set, datagram, to address)]
        self.sent = []                  # (to pid, to address, datagram, note)
        self.log = []
        self.drops = OrderedDict()      # reason -> count (drops with no set to count against)
        self.per_peer, self.total = PER_PEER_SETS, TOTAL_SETS     # §6: configuration
        self.bucket_rate, self.bucket_depth = BUCKET_RATE, BUCKET_DEPTH   # §6: configuration (the depth as set)
        self.shaper = None              # §6: a Shaper once shape() is called (a driver that gives time to flush)

    # ---- tables
    def add_peer(self, hp):
        self.peers[hp.pid] = hp

    def _new_id(self):
        while True:
            x = self._ids.pop(0)
            if x not in self.table:             # §2: never an id in the live table
                return x

    def _next_set_no(self):
        sn = self._set_no
        head, ctr = sn[:4], int.from_bytes(sn[4:], "little")
        if ctr == 0xFFFFFFFF:
            # §2 (draft 6): the counter's last value used, the hub draws 4 new random bytes before its next set
            self._set_no = self._heads.pop(0) + le(0, 4)
        else:
            self._set_no = head + le(ctr + 1, 4)
        return sn

    def _delete(self, ps, why, now, tell):
        """§7: delete a path set; from that instant nothing is forwarded on its ids."""
        for (sender, lane), pid_ in ps.ids.items():
            self.table.pop(pid_, None)
        self.sets.pop(frozenset((ps.a, ps.b)), None)
        self.log.append("t=%g deleted set %s of %s/%s: %s" % (now, ps.set_no.hex(), ps.a.hex()[:8], ps.b.hex()[:8], why))
        out = []
        for to in tell:
            other = ps.b if to == ps.a else ps.a
            out.append((to, RELAY_CLOSE, f_close(other, ps.set_no)))
        return out

    def set_of(self, a, b):
        return self.sets.get(frozenset((a, b)))

    # ---- §3, the hub on RELAY_OPEN
    def on_open(self, a_pid, session, body, now):
        """Returns [(to pid, ctype, body)] or a drop (Drop)."""
        req, b_pid, lanes = int.from_bytes(body[:4], "little"), body[4:20], body[20]
        A = self.peers.get(a_pid)
        # 1
        if not self.opener_ok(A, session):
            raise Drop("relay 3/1", "not on a normal session with an admitted peer")
        refuse = lambda code: [(a_pid, RELAY_REFUSE, f_refuse(req, code))]
        B = self.peers.get(b_pid)
        # 2
        if not self.named_ok(a_pid, B, b_pid):
            return refuse(REFUSE_NOT_MEMBER)
        # 3
        if not self.may_talk(a_pid, b_pid):
            return refuse(REFUSE_NO_RULE)
        # 4
        if B.current() is None:
            return refuse(REFUSE_NO_SESSION)
        # 5
        n = min(lanes, MAX_LANES, A.current()["lanes"], B.current()["lanes"])
        ps = self.set_of(a_pid, b_pid)
        if ps is not None and ps.lanes >= n:
            if ps.last_repeat is not None and now - ps.last_repeat < REPEAT_EVERY:
                self.log.append("t=%g open from %s: a repeat within a second of the last; nothing sent" % (now, a_pid.hex()[:8]))
                return []
            ps.last_repeat = now
            self.log.append("t=%g open from %s: set %s exists: its grant again, to both" % (now, a_pid.hex()[:8], ps.set_no.hex()))
            return [(a_pid, RELAY_GRANT, ps.grant_for(a_pid, req)), (b_pid, RELAY_GRANT, ps.grant_for(b_pid, 0))]
        # 6
        if ps is not None:
            self._delete(ps, "a RELAY_OPEN asks for more lanes (§3 step 6)", now, tell=())
        # 7
        if self.limit_reached(a_pid, b_pid):
            return refuse(REFUSE_LIMIT)
        # 8
        ids = {}
        for lane in range(n):
            ids[(a_pid, lane)] = self._new_id()
            ids[(b_pid, lane)] = self._new_id()
        ps = PathSet(a_pid, b_pid, n, self._next_set_no(), ids)
        ps.size = hub_figure(A.size, B.size)
        ps.last_forward = now
        self.sets[frozenset((a_pid, b_pid))] = ps
        for (sender, lane), pid_ in ids.items():
            self.table[pid_] = (sender, lane, b_pid if sender == a_pid else a_pid, ps)
        self.log.append("t=%g made set %s, %d lane(s), size %d" % (now, ps.set_no.hex(), n, ps.size))
        return [(a_pid, RELAY_GRANT, ps.grant_for(a_pid, req)), (b_pid, RELAY_GRANT, ps.grant_for(b_pid, 0))]

    def close_applies(self, ps, set_no):
        """§3: RELAY_CLOSE applies only to the set whose set_no it carries; any other is ignored."""
        return ps is not None and ps.set_no == set_no

    def opener_ok(self, A, session):
        """§3 step 1: the frame came on a normal session with A (current or a live previous one), and admit(A) is yes."""
        return (A is not None and session is not None and session.get("kind") == "normal" and session.get("alive", True)
                and A.admit == "yes")

    def named_ok(self, a_pid, B, b_pid):
        """§3 step 2: B is a member in the hub's working state with admit(B) yes, and B is not A."""
        return B is not None and B.member and B.admit == "yes" and b_pid != a_pid

    def on_close(self, a_pid, session, body, now):
        """§3: RELAY_CLOSE from a peer applies only to the set whose set_no it carries."""
        b_pid, set_no = body[:16], body[16:24]
        ps = self.set_of(a_pid, b_pid)
        if not self.close_applies(ps, set_no):
            self.log.append("t=%g RELAY_CLOSE for set %s: not the set held; ignored" % (now, set_no.hex()))
            return []
        return self._delete(ps, "RELAY_CLOSE from a peer", now, tell=(b_pid,))

    def sizes_changed(self, now):
        """§5: RELAY_SIZE to both peers of each set whose figure changed."""
        out = []
        for ps in self.sets.values():
            f = hub_figure(self.peers[ps.a].size, self.peers[ps.b].size)
            if f != ps.size:
                ps.size = f
                out += [(ps.a, RELAY_SIZE, f_size(ps.b, f, ps.set_no)), (ps.b, RELAY_SIZE, f_size(ps.a, f, ps.set_no))]
        return out

    # ---- §7
    def admit_changed(self, pid, now):
        """§7 row 1: the working state stops admitting `pid`: every set with it at either end is deleted in the
        same step, RELAY_CLOSE to the other peer."""
        out = []
        for ps in [p for p in self.sets.values() if pid in (p.a, p.b)]:
            other = ps.b if pid == ps.a else ps.a
            out += self._delete(ps, "the working state stops admitting %s (§7)" % pid.hex()[:8], now, tell=(other,))
        return out

    def policy_changed(self, now):
        """§7 row 2: may_talk becomes false: RELAY_CLOSE to both."""
        out = []
        for ps in list(self.sets.values()):
            if not self.may_talk(ps.a, ps.b):
                out += self._delete(ps, "may_talk is false (§7)", now, tell=(ps.a, ps.b))
        return out

    def tick(self, now):
        """§7 rows 5 and 6: a peer with no session of any kind for 30 s; a set unused for 300 s."""
        out = []
        for ps in list(self.sets.values()):
            for pid in (ps.a, ps.b):
                hp = self.peers[pid]
                if not any(s["alive"] for s in hp.sessions) and now - hp.last_session >= NO_SESSION:
                    other = ps.b if pid == ps.a else ps.a
                    out += self._delete(ps, "%s has had no session with the hub for 30 s (§7)" % pid.hex()[:8], now, tell=(other,))
                    break
            else:
                if ps.last_forward is not None and now - ps.last_forward >= IDLE_SET:
                    out += self._delete(ps, "nothing forwarded for 300 s (§7)", now, tell=(ps.a, ps.b))
        return out

    def limit_reached(self, a_pid, b_pid):
        """§3 step 7, §6: A holds fewer sets at this hub than the per-peer limit, B too, and the hub fewer than its total."""
        def held(pid):
            return sum(1 for k in self.sets if pid in k)
        return held(a_pid) >= self.per_peer or held(b_pid) >= self.per_peer or len(self.sets) >= self.total

    def key_replaced(self, old_pid, new_hp, now):
        """§2, §7 row 1: a machine's device key is replaced (Control §3.4, change 0x04): the old peer_id is no longer
        admitted, so every set naming it dies in that step (RELAY_CLOSE to the other peer); the new peer_id is a member
        of its own, with no set until it opens one."""
        self.peers[old_pid].admit = "no"
        out = self.admit_changed(old_pid, now)
        self.add_peer(new_hp)
        return out

    def on_frame(self, from_pid, session, ctype, body, now):
        """§3: a relay control frame at the hub. Only on a normal session (current or a live previous one), and only
        the frames a peer sends to a hub; an unused ctype of the range (0x3D-0x3F, §8) is dropped and counted."""
        if ctype not in HUB_TAKES:
            self.drops["a relay frame the hub does not take (0x%02X)" % ctype] = \
                self.drops.get("a relay frame the hub does not take (0x%02X)" % ctype, 0) + 1
            raise Drop("relay 3/frame", "ctype 0x%02X is not a frame a hub takes" % ctype)
        if session is None or not self.session_ok(session.get("kind")) or not session.get("alive", True):
            self.drops["a relay frame on a session that is not normal"] = \
                self.drops.get("a relay frame on a session that is not normal", 0) + 1
            raise Drop("relay 3/session", "a relay frame on a %s session" % (session or {}).get("kind"))
        if ctype == RELAY_OPEN:
            return self.on_open(from_pid, session, body, now)
        return self.on_close(from_pid, session, body, now)

    def session_ok(self, kind):
        """§3: the relay's frames travel only on a normal session."""
        return kind == "normal"

    # ---- §5, §6: the floors, the shaper and the status
    def shape(self, link_rate=LINK_RATE):
        """§6 (draft 23): what the hub forwards goes through its own shaper to link-rate. A driver that calls this gives
        flush() the time; the records before draft 23 give it none, and send nothing near any link's rate."""
        self.shaper = Shaper(self, link_rate)
        return self.shaper

    def largest_forwarded(self):
        """§5, §6 (draft 26): one datagram of the largest size the hub forwards, max(the set's figure + 10, 1322), the
        largest over its live sets."""
        return max((self.largest_on(ps) for ps in self.sets.values() if ps.size is not None), default=0)

    def largest_on(self, ps):
        """§5 (draft 26): the largest size the hub forwards on a set, max(its figure + 10, 1322)."""
        return max(ps.size + ENVELOPE, FLOOR)

    def bucket_depth_in_use(self, ps):
        """§5 (drafts 24, 26), §6: a set's bucket is never shallower than one datagram of the largest size the hub
        forwards on the set (largest_on); a depth set below it gives way."""
        return max(self.bucket_depth, self.largest_on(ps) if ps.size is not None else 0)

    def status(self):
        """§5 (draft 25): each setting the hub has raised to a floor, with the value set and the value in use, for as
        long as the two differ. The bucket's depth is the one setting with a floor (draft 26: the queue's bound is no
        setting; link-rate is, and no floor changes it)."""
        def num(x):
            return int(x) if x == int(x) else x
        raised = [OrderedDict([("setting", "the per-set bucket's depth (bytes, each direction)"),
                               ("set", num(self.bucket_depth)), ("in use", num(self.bucket_depth_in_use(ps))),
                               ("for", "set " + ps.set_no.hex())])
                  for ps in self.sets.values() if self.bucket_depth_in_use(ps) != self.bucket_depth]
        return OrderedDict([("settings raised to a floor (§5)", raised)])

    # ---- §4, forwarding
    def sub_ok(self, sub):
        """§1, §8: sub 0x00 is a K5P packet; 0x01 is reserved, and every other value is dropped."""
        return sub == SUB_K5P

    def bucket_allows(self, ps, sender, n, now):
        """§4 step 4, §6: a token bucket in bytes per path set per direction (100 Mbit/s, 2,000,000 bytes deep unless
        set), its depth never below one datagram of the set's figure + 10 (bucket_depth_in_use)."""
        depth = self.bucket_depth_in_use(ps)
        tok, t0 = ps.buckets.get(sender, [depth, now])
        tok = min(depth, tok + (now - t0) * self.bucket_rate)
        if tok < n:
            ps.buckets[sender] = [tok, now]
            return False
        ps.buckets[sender] = [tok - n, now]
        return True

    def path_to(self, R, lane):
        """§4 step 6: the hub's path to the receiver for lane L, lane 0's if it has none for L; only a Validated or
        Suspect one (else the datagram is dropped and counted)."""
        path = R.paths.get(lane) or R.paths.get(0)
        if path is None or path[1] not in ("Validated", "Suspect"):
            return None
        return path

    def copy_path(self, R, lane, path):
        """§4 step 6, Paths §5: while the hub's path to B is Suspect the datagram is also sent, the same bytes, on the
        next-best Validated path (the copy's)."""
        if path[1] != "Suspect":
            return None
        c = R.copy.get(lane) or R.copy.get(0)
        return c if c is not None and c[1] == "Validated" else None

    def charge_copy(self, ps, sender, n, now):
        """§4 step 6: the datagram is charged once: its copy takes nothing from the set's bucket."""
        return True

    def _drop(self, why, ps=None):
        if ps is not None:
            ps.count(why)
        else:
            self.drops[why] = self.drops.get(why, 0) + 1
        return ("dropped", why)

    def receive(self, d, src_addr, now):
        """§4 steps 1 to 6: the datagram is checked and queued for its lane's batch (step 7 is flush())."""
        # 1
        if len(d) < MIN_ENVELOPE or not self.sub_ok(d[1]):
            return self._drop("step 1: shorter than 26 bytes, or sub is not 0x00")
        # 2
        e = self.table.get(d[2:10])
        if e is None:
            return self._drop("step 2: path_id not in the table")
        sender, lane, receiver, ps = e
        # 3
        if src_addr not in self.peers[sender].valid_addrs():
            return self._drop("step 3: the source is no Validated or Suspect path of the sender", ps)
        # 4
        if not self.bucket_allows(ps, sender, len(d), now):
            return self._drop("step 4: over the set's limit", ps)
        # 5
        R = self.peers[receiver]
        if len(d) > max(R.size, FLOOR):
            return self._drop("step 5: longer than max(the confirmed size toward the receiver, 1322)", ps)
        # 6
        path = self.path_to(R, lane)
        if path is None:
            return self._drop("step 6: no Validated or Suspect path to the receiver", ps)
        note = "don't fragment clear" if len(d) > R.size else ""
        ps.last_forward = now
        self.queues.setdefault(lane, []).append((ps, d, receiver, path[0], note))
        copy = self.copy_path(R, lane, path)
        if copy is not None and self.charge_copy(ps, sender, len(d), now):
            self.queues[lane].append((ps, d, receiver, copy[0], (note + "; " if note else "") + "the copy (Suspect)"))
        return ("queued", lane)

    def flush(self, lane=None, now=None):
        """§4 step 7: a lane's batch; a datagram is sent only if its path set still exists now. A shaped hub (shape())
        hands the batch to its shaper at `now` (§6), which lets each through in its time."""
        out = []
        for ln in ([lane] if lane is not None else list(self.queues)):
            for ps, d, to, addr, note in self.queues.pop(ln, []):
                if self.set_of(ps.a, ps.b) is not ps:
                    self.log.append("discarded a queued datagram of deleted set %s (§4 step 7)" % ps.set_no.hex())
                    continue
                if self.shaper is not None:
                    assert now is not None, "a shaped hub is flushed at a time"
                    sender = ps.a if to == ps.b else ps.b
                    self.shaper.offer(sender, ps, (to, addr, d, note), now)
                    continue
                self.sent.append((to, addr, d, note))
                out.append((to, addr, d, note))
        return out


# ---------------------------------------------------------------- a peer

class RelayPeer:
    """A member's side of the relay: the grants it holds per (hub, other peer), and its checks on a grant
    (§3) and on an arriving envelope (§4)."""

    def __init__(self, pid, admit_relayed=lambda peer: "yes", may_talk=lambda peer: True):
        self.pid = pid
        self.hubs = {}                  # hub pid -> dict(addrs=set of Validated/Suspect addresses, admit="yes")
        self.sets = {}                  # (hub, other) -> dict(set_no, lanes, size, ids=[(send, recv)])
        self.paths = {}                 # (hub, other, lane) -> "Probing" | "Validated" (Paths §1, a relayed path)
        self.admit_relayed = admit_relayed
        self.may_talk = may_talk
        self.log = []
        self.drops = OrderedDict()
        self.lease_armed = True         # §3 "After a start": no relayed lease until a heartbeat or a re-arm (started())
        self.waits = {}                 # (hub, other) -> [not before, the wait] after a refusal with code 3 or 4 (§3)
        self.wait_base = {}             # (hub, other) -> the last wait, the base of the doubling (relay draft 13)
        self.set_life = {}              # (hub, other) -> [the grant's arrival, the set's end or None, asked by this peer]
        self.reqs = {}                  # (hub, req) -> other: which pair a RELAY_REFUSE's req answers
        self.credits = OrderedDict()    # (hub, other, lane) -> packets that passed (§4 peer step 5)
        self.own_sizes = {}             # (hub, other) -> the size its own end-to-end probes confirmed (Paths §8)
        self.hub_sessions = {}          # hub -> [dict(name, kind, current, alive)]: its sessions with that hub
        self.marks = set()              # relay draft 14: (hub, other) where it closed a grant only for its lease
        self.restarts = []              # relay draft 27: (t, (hub, other, lane)) each probing schedule a grant restarted
        self.behind_door = False        # relay draft 18: a notice in force against its own peer_id (Control §7)
        self.path_no = 0                # relay draft 18: each relayed path a new one, numbered as it is made
        self.k5p = None                 # the K5P machine whose cookies and small_path marks this peer's paths use, if any
        self.path_of = {}               # (hub, other, lane) -> [its number, the name it sends under, the name it
                                        # receives under] (§5)

    def path_size(self, hub_pid, other):
        """§5: a peer uses the smaller of the hub's figure and what its own probes confirm."""
        s = self.sets[(hub_pid, other)]["size"]
        own = self.own_sizes.get((hub_pid, other))
        return s if own is None else min(s, own)

    def frame_session(self, hub_pid):
        """§3: a machine sends the relay's frames on its CURRENT normal session with the hub."""
        return next((x for x in self.hub_sessions.get(hub_pid, []) if x["kind"] == "normal" and x["current"] and x["alive"]),
                    None)

    def count(self, why):
        self.drops[why] = self.drops.get(why, 0) + 1

    # ---- §3 "After a start", and the relayed lease
    def started(self, now):
        """After a start a machine holds no lease until it has accepted a heartbeat or been re-armed by its hubs
        (Control §6.3 rules 4 and 7), so until then it closes every grant it is sent."""
        self.lease_armed = False
        self.marks = set()              # relay draft 14: a restart loses every mark
        self.log.append("t=%g started: no relayed lease until a heartbeat or a re-arm" % now)

    def lease_back(self, now, why="a heartbeat accepted"):
        self.lease_armed = True
        self.log.append("t=%g the relayed lease is armed (%s)" % (now, why))

    def admit_on_relayed(self, other):
        """`admit` on a relayed path (Control §6.3): yes only while the relayed lease holds."""
        return self.admit_relayed(other) if self.lease_armed else "control-only"

    def session_ok(self, kind):
        """§3: the relay's frames travel only on a normal session (not restricted, control-only or join)."""
        return kind == "normal"

    def sub_ok(self, sub):
        """§8: a peer drops every envelope whose sub is not 0x00."""
        return sub == SUB_K5P

    def on_frame(self, from_pid, session_kind, ctype, body, now):
        """§3: a relay control frame at a peer. From a hub only, on a normal session only, and only the frames a hub
        sends; anything else is dropped and counted, nothing is kept and nothing is answered. Returns [(to, ctype, body)]."""
        if from_pid not in self.hubs:
            self.count("relay 3: a relay frame on a session with a member, not a hub")
            raise Drop("relay 3/hub", "a relay frame on a session with a member, not a hub")
        if ctype not in PEER_TAKES:
            self.count("relay 3: ctype 0x%02X is not a frame a peer takes" % ctype)
            raise Drop("relay 3/frame", "ctype 0x%02X is not a frame a peer takes" % ctype)
        if not self.session_ok(session_kind):
            self.count("relay 3: a relay frame on a %s session" % session_kind)
            raise Drop("relay 3/session", "a relay frame on a %s session: nothing kept" % session_kind)
        self.door(ctype)
        if ctype == RELAY_GRANT:
            return self.on_grant(from_pid, session_kind, body, now)
        if ctype == RELAY_REFUSE:
            other = self.reqs.get((from_pid, int.from_bytes(body[:4], "little")))
            if other is None:
                self.count("relay 3: a RELAY_REFUSE for no request of this peer")
                raise Drop("relay 3/req", "a RELAY_REFUSE for no request of this peer")
            self.on_refuse(from_pid, other, body, now)
            return []
        if ctype == RELAY_CLOSE:
            self.on_close(from_pid, body, now)
            return []
        self.on_size(from_pid, body, now)
        return []

    # ---- §7: its own state
    def state_changed(self, now):
        """§7 (draft 12): when its own admit for the other peer on a relayed path stops being yes (removed, suspended, or
        the relayed lease run out) or its state stops letting them talk, a peer erases its ids for the set and sends
        RELAY_CLOSE for it to the hub, so the other peer learns the path is gone. Returns [(hub, RELAY_CLOSE, body)]."""
        out = []
        if self.behind_door:
            return out                      # relay draft 18: the door carries no frame of this file
        for _h, o in sorted(self.marks):
            if self.admit_relayed(o) == "no":
                self.forget_marks(o)        # relay draft 14: the other peer removed or suspended
                self.log.append("t=%g %s is removed or suspended: its marks forgotten" % (now, o.hex()[:8]))
        for key in [k for k in self.sets if self.admit_on_relayed(k[1]) != "yes" or not self.may_talk(k[1])]:
            s = self.sets.pop(key)
            self._drop_paths(key, now)
            out.append((key[0], RELAY_CLOSE, f_close(key[1], s["set_no"])))
            self.log.append("t=%g its own state no longer admits %s on a relayed path or lets them talk: set %s erased; "
                            "RELAY_CLOSE to the hub" % (now, key[1].hex()[:8], s["set_no"].hex()))
        return out

    # ---- §3: waits after a refusal, or after a set closed young (relay draft 13)
    def grant_ends_waits(self, key):
        """A grant for the pair ends the wait (there is a set); the doubling's base is kept until a set has stood 10 s."""
        self.waits.pop(key, None)

    def closed_young(self, life):
        """Relay draft 13: a set the hub closes within 10 s of its grant (counted at the peer, grant to close)."""
        return life[1] - life[0] < REFUSE_WAIT_FIRST

    def stood(self, key, now):
        """Whether the last set for the pair stood for 10 seconds (then the doubling goes back to 10 s)."""
        life = self.set_life.get(key)
        if life is None:
            return False
        end = life[1] if life[1] is not None else now
        return end - life[0] >= REFUSE_WAIT_FIRST

    def start_wait(self, key, now):
        prev = None if self.stood(key, now) else self.wait_base.get(key)
        w = self.refuse_wait(prev)
        self.wait_base[key] = w
        self.waits[key] = [now + w, w]

    def refuse_wait(self, prev):
        """§3: after code 3 or 4, not sooner than 10 seconds later, doubling to 10 minutes."""
        return REFUSE_WAIT_FIRST if prev is None else min(2 * prev, REFUSE_WAIT_MAX)

    def add_hub(self, hub_pid, addr):
        self.hubs[hub_pid] = dict(addrs={addr}, admit="yes")

    def on_grant(self, from_pid, session_kind, body, now):
        """§3: a grant must come on a normal session with a hub; the named peer must be admitted on a relayed
        path (yes, not control-only) and allowed by policy; size at least 548. Else RELAY_CLOSE, nothing kept.
        Returns [(to, ctype, body)]."""
        self.door(RELAY_GRANT)
        g = parse_grant(body)
        if from_pid not in self.hubs or session_kind != "normal":
            self.log.append("t=%g grant on a session that is not a normal one with a hub: ignored" % now)
            return []
        ok = (self.admit_on_relayed(g["peer_id"]) == "yes" and self.may_talk(g["peer_id"]) and g["size"] >= MIN_GRANT_SIZE)
        if not ok:
            if self.lease_only(g):
                self.marks.add((from_pid, g["peer_id"]))
                self.log.append("t=%g grant for set %s closed only because its relayed lease for %s is out: marked "
                                "(relay draft 14)" % (now, g["set_no"].hex(), g["peer_id"].hex()[:8]))
            self.log.append("t=%g grant for set %s refused (admit, policy or size): RELAY_CLOSE, nothing kept" % (now, g["set_no"].hex()))
            return [(from_pid, RELAY_CLOSE, f_close(g["peer_id"], g["set_no"]))]
        key = (from_pid, g["peer_id"])
        self.grant_ends_waits(key)
        held = self.sets.get(key)
        if held is not None and held["set_no"] == g["set_no"]:
            probing = [k for k in sorted(self.paths) if k[:2] == key and self.paths[k] == "Probing"]
            if probing and self.restart_on_same_grant():
                # relay draft 27 (§3, "The same set_no"): each path of the set in Probing starts its probing schedule
                # again, from its first request (Paths §3); a Validated or Suspect one is not touched
                self.restarts += [(now, k) for k in probing]
                self.log.append("t=%g grant for set %s: the set held; its path(s) in Probing (lane %s) start their probing "
                                "schedule again (relay draft 27)" % (now, g["set_no"].hex(), ", ".join(str(k[2]) for k in probing)))
                return []
            self.log.append("t=%g grant for set %s: the set held; nothing changes" % (now, g["set_no"].hex()))
            return []
        if held is not None and self.late_grant(held["set_no"], g["set_no"]):
            self.log.append("t=%g grant for set %s: an old grant arriving late; ignored" % (now, g["set_no"].hex()))
            return []
        if self.stood(key, now):
            self.wait_base.pop(key, None)       # the set before this one stood 10 s: the doubling goes back to 10 s
        self.sets[key] = dict(set_no=g["set_no"], lanes=g["lanes"], size=g["size"], ids=g["ids"])
        self.set_life[key] = [now, None, g["req"] != 0]
        kept = [lane for lane in range(g["lanes"]) if self.lane_kept(held, g, lane) and key + (lane,) in self.paths]
        for k in [k for k in self.paths if k[:2] == key and k[2] not in kept]:
            self._path_gone(k, now)
            del self.paths[k]
            self.path_of.pop(k, None)
        for lane in range(g["lanes"]):
            if lane in kept:
                continue
            self.paths[key + (lane,)] = "Probing"       # §3: one relayed path per lane, in Probing
            self.path_no += 1
            send_id, recv_id = g["ids"][lane]           # relay draft 18: a new path, both its names from the new ids
            self.path_of[key + (lane,)] = [self.path_no, source_name(from_pid, g["peer_id"], send_id)[0],
                                           source_name(from_pid, g["peer_id"], recv_id)[0]]
            if self.k5p is not None and g["size"] < SMALL_BELOW:
                # §3 (L148): a whole INIT doesn't fit: the mark is set for that relayed path's name
                self.k5p.small[source_name(from_pid, g["peer_id"], send_id)] = now
                self.log.append("t=%g lane %d: size %d below %d: small_path mark set for its send name"
                                % (now, lane, g["size"], SMALL_BELOW))
        self.log.append("t=%g stored set %s, %d lane(s), size %d; its paths in Probing%s"
                        % (now, g["set_no"].hex(), g["lanes"], g["size"],
                           "" if not kept else " (lanes %s kept: both ids the old ones)" % ",".join(map(str, kept))))
        return []

    def lane_kept(self, held, g, lane):
        """Relay drafts 18 and 19, §3 "Another set_no": a lane of the new set is the path of the old lane of the same lane
        number, and keeps its state, only if BOTH its ids are that lane's; ids another lane had make a new path (no path
        moves from one lane to another)."""
        return held is not None and lane < held["lanes"] and held["ids"][lane] == g["ids"][lane]

    def door(self, ctype):
        """Relay draft 18, §3: a machine behind the door (a notice in force against its own peer_id) takes no frame of
        this file: dropped and counted, answered with nothing; a grant is not closed."""
        if self.behind_door:
            self.count("relay 3: a relay frame behind the door")
            raise Drop("relay 3/door", "ctype 0x%02X behind the door: dropped, answered with nothing" % ctype)

    def own_notice_in_force(self, now):
        """Relay draft 18, §7: a notice against its own peer_id makes its admit no for every member that is not a hub
        (Control §6.4): it erases its ids for every set it holds, at every hub, and the paths and the marks with them,
        and sends NO RELAY_CLOSE: it is behind the door (§3). Returns [] (no frame)."""
        self.behind_door = True
        n = len(self.sets)
        for k in list(self.paths):
            self._path_gone(k, now)
        self.sets, self.paths, self.path_of, self.marks = {}, {}, {}, set()
        self.log.append("t=%g a notice against itself is in force: behind the door; %d set(s) erased with their paths and "
                        "marks; no RELAY_CLOSE (relay draft 18)" % (now, n))
        return []

    def own_notice_ended(self, now):
        """Relay draft 18: when the notice ends it holds no set, and opens at its next need like any peer."""
        self.behind_door = False
        self.log.append("t=%g the notice against itself ended: it holds no set; it opens at its next need" % now)

    def lease_only(self, g):
        """Relay draft 14, §3: the grant is closed for one reason only, that its relayed lease for the other peer is
        out (the other a member, and its state letting the two talk)."""
        return (self.admit_on_relayed(g["peer_id"]) == "control-only" and self.may_talk(g["peer_id"])
                and g["size"] >= MIN_GRANT_SIZE)

    def lease_holds_again(self, other, now, req, normal_with=lambda hub: True, lanes=1):
        """Relay draft 14, §3: its relayed lease for `other` holds again: one RELAY_OPEN for the pair to each marked hub
        with which it holds a normal session and no set for the pair, as if it needed the path; then the marks for that
        peer are forgotten (one open, not a want). Relay draft 16: the open is sent only if, in that step, the other
        peer is still a member its state lets it talk to; the rules are read here, once, and the marks are forgotten
        in this step whether an open is sent or not. Returns [(hub, RELAY_OPEN, body)]."""
        out = []
        talk = self.admit_relayed(other) != "no" and self.may_talk(other) and not self.behind_door
        for h, o in sorted(self.marks):
            if talk and o == other and normal_with(h) and (h, o) not in self.sets:
                self.reqs[(h, req)] = o
                out.append((h, RELAY_OPEN, f_open(req, o, lanes)))
        self.forget_marks(other)
        if talk:
            self.log.append("t=%g its relayed lease for %s holds again: RELAY_OPEN to %d marked hub(s) (relay draft 14)"
                            % (now, other.hex()[:8], len(out)))
        else:
            self.log.append("t=%g its relayed lease for %s holds again; its state does not let the two talk: no "
                            "RELAY_OPEN, the marks forgotten (relay draft 16)" % (now, other.hex()[:8]))
        return out

    def forget_marks(self, other):
        """Relay draft 14: a mark is forgotten when the other peer is removed or suspended (and at a restart). Relay
        draft 16: that is, when its own admit for the other becomes no, whatever caused it; a change of the rules
        forgets no mark."""
        self.marks = {m for m in self.marks if m[1] != other}

    def late_grant(self, held_no, got_no):
        """§3: another set_no whose first 4 bytes equal those of the set held and whose counter is not larger is an old
        grant arriving late: ignored."""
        return held_no[:4] == got_no[:4] and int.from_bytes(got_no[4:], "little") <= int.from_bytes(held_no[4:], "little")

    def _drop_paths(self, key, now=None):
        for k in [k for k in self.paths if k[:2] == key]:
            self._path_gone(k, now)
            del self.paths[k]
            self.path_of.pop(k, None)

    def _path_gone(self, k, now):
        """Relay draft 20, §3 'Another set_no' (CQ-R19-1): whenever a relayed path is removed, by any rule of this file,
        the small_path mark for the name it sent under is forgotten (a path made later under the name has it only from
        its own grant's size, §5, or the path rules); the cookie held for the name is kept (K5P §4.6 covers a stale one)."""
        p = self.path_of.get(k)
        if not FORGET_MARK or p is None or self.k5p is None:
            return
        name = (p[1], 0)
        if self.k5p.small.pop(name, None) is not None:
            self.log.append("t=%s path %d removed: the small_path mark under its send name forgotten; the cookie kept"
                            % ("%g" % now if now is not None else "?", p[0]))

    def on_refuse(self, from_pid, other, body, now):
        """§3: a RELAY_REFUSE erases the peer's set for that pair."""
        self.door(RELAY_REFUSE)
        code = body[4]
        if code in (REFUSE_NO_SESSION, REFUSE_LIMIT):
            self.start_wait((from_pid, other), now)
        if (from_pid, other) in self.sets:
            del self.sets[(from_pid, other)]
            self._drop_paths((from_pid, other), now)
        self.log.append("t=%g RELAY_REFUSE code %d for %s: its set for that pair (if any) erased" % (now, code, other.hex()[:8]))
        return code

    def hub_admit_lost(self, hub_pid, now):
        """§7: when its own admit for a hub stops being yes, it erases every set at that hub and sends it nothing."""
        for key in [k for k in self.sets if k[0] == hub_pid]:
            del self.sets[key]
            self._drop_paths(key, now)
        self.hubs[hub_pid]["admit"] = "no"
        self.log.append("t=%g its admit for hub %s is no: every set there erased; nothing more is sent to it" % (now, hub_pid.hex()[:8]))

    def want(self, hub_pid, other, lanes, req, now=None):
        """It needs a relayed path to `other` and holds no set at that hub: RELAY_OPEN (§3). After a refusal with code
        3 or 4, not before its wait is over: None then (the need is asked again at the next need after it)."""
        self.wanted = getattr(self, "wanted", {})
        if not self.may_want(other):
            # relay draft 22 (§3 L66; CQ-R21-1, L175): a machine needs no relayed path to a peer for which its own admit
            # on a relayed path is not yes (its lease for it out, or the peer removed or suspended there, or its own
            # notice): no want, so nothing is left for §3's open after a gap; its next need when it is yes is a new one
            self.log.append("t=%s a need for %s while its own admit on a relayed path for it is %s: no want, no "
                            "RELAY_OPEN (§3)" % ("%g" % now if now is not None else "?", other.hex()[:8],
                                                 self.admit_on_relayed(other)))
            return None
        self.wanted[(hub_pid, other)] = lanes
        if self.behind_door:
            return None                     # relay draft 18: no RELAY_OPEN behind the door
        w = self.waits.get((hub_pid, other))
        if now is not None and w is not None and now < w[0]:
            return None
        self.reqs[(hub_pid, req)] = other
        return (hub_pid, RELAY_OPEN, f_open(req, other, lanes))

    def may_want(self, other):
        """Relay draft 22 (§3 L66): a relayed path is needed, and a RELAY_OPEN for the pair sent by any case, only while
        its own admit on a relayed path for `other` is yes (the mark's open, in the step the lease holds again, is one)."""
        if WANT_RULE == "yes":
            return self.admit_on_relayed(other) == "yes"
        if WANT_RULE == "no":
            return self.admit_relayed(other) != "no"
        return True

    def restart_on_same_grant(self):
        """Relay draft 27: a grant repeated with the same set_no restarts the probing of the set's paths in Probing."""
        return True

    def hub_session_counts_again(self, hub_pid, had_counting_normal, req, now):
        """Relay draft 27 (§3's second case): a packet authenticates on a normal session with that hub on which
        DEAD_AFTER had fired, while the peer held none that counted: one condition with a session becoming Established.
        Returns the RELAY_OPENs, as after a gap."""
        if had_counting_normal or not self.dead_counts_again():
            return []
        out = self.hub_session_established(hub_pid, False, req, now)
        self.log[-1] = self.log[-1].replace("Established after a gap", "counts again after a gap (a packet authenticated "
                                            "on it after DEAD_AFTER, relay draft 27)")
        return out

    def dead_counts_again(self):
        """Relay draft 27: the open also goes when a dead session counts again."""
        return True

    def hub_session_established(self, hub_pid, had_counting_normal, req, now):
        """§3: a session with that hub becomes Established while the peer held no normal session with it that
        counts (a gap, or a restart of either end): RELAY_OPEN for every pair it still wants relayed there.
        Never on a rekey (it held a counting normal session)."""
        if had_counting_normal:
            self.log.append("t=%g a session with hub %s Established (a rekey): no RELAY_OPEN" % (now, hub_pid.hex()[:8]))
            return []
        if self.behind_door:
            return []                       # relay draft 18: no RELAY_OPEN behind the door
        out = []
        for (h, other), lanes in sorted(getattr(self, "wanted", {}).items()):
            if h == hub_pid and self.may_want(other):          # relay draft 22: by no case unless its admit is yes
                out.append((hub_pid, RELAY_OPEN, f_open(req, other, lanes)))
        self.log.append("t=%g a session with hub %s Established after a gap: RELAY_OPEN for %d pair(s)" % (now, hub_pid.hex()[:8], len(out)))
        return out

    def may_send(self, hub_pid, other, lane, kind):
        """§1: handshake packets may go on a relayed path still in Probing; nothing else goes before validation."""
        if (hub_pid, other) not in self.sets or self.hubs[hub_pid]["admit"] != "yes":
            return False
        st = self.paths.get((hub_pid, other, lane))
        return st == "Validated" or (st == "Probing" and kind == "handshake")

    def close(self, hub_pid, other, now):
        """This peer ends a set: it erases its ids and sends RELAY_CLOSE with that set_no (§3), once."""
        self._drop_paths((hub_pid, other), now)
        s = self.sets.pop((hub_pid, other))
        self.log.append("t=%g closed set %s: RELAY_CLOSE sent, ids erased" % (now, s["set_no"].hex()))
        return (hub_pid, RELAY_CLOSE, f_close(other, s["set_no"]))

    def on_close(self, from_pid, body, now):
        self.door(RELAY_CLOSE)
        key = (from_pid, body[:16])
        held = self.sets.get(key)
        if held is None or held["set_no"] != body[16:24]:
            self.log.append("t=%g RELAY_CLOSE for set %s: not the set held; ignored" % (now, body[16:24].hex()))
            return
        del self.sets[key]
        self._drop_paths(key, now)
        self.log.append("t=%g RELAY_CLOSE: erased set %s" % (now, body[16:24].hex()))
        life = self.set_life.get(key)
        if life is not None:
            life[1] = now
            if not self.closed_young(life):
                self.wait_base.pop(key, None)   # it stood 10 s: no wait, and the doubling goes back to 10 s
            elif life[2]:
                self.start_wait(key, now)
                self.log.append("t=%g that set was closed %g s after its grant: no RELAY_OPEN for the pair before t=%g"
                                % (now, now - life[0], self.waits[key][0]))

    def on_size(self, from_pid, body, now):
        self.door(RELAY_SIZE)
        key = (from_pid, body[:16])
        held = self.sets.get(key)
        if held is None or held["set_no"] != body[20:28]:
            self.log.append("t=%g RELAY_SIZE for set %s: not the set held; ignored" % (now, body[20:28].hex()))
            return
        held["size"] = int.from_bytes(body[16:18], "little")

    def send(self, hub_pid, other, lane, inner):
        """An inner packet to `other` through `hub_pid` on `lane` (lane 0's id if the set has no such lane),
        and the name K5P keys it by at this sender (§5)."""
        s = self.sets[(hub_pid, other)]
        send_id = s["ids"][lane if lane < s["lanes"] else 0][0]
        return envelope(send_id, inner), source_name(hub_pid, other, send_id)

    def deliver(self, d, src_addr, k5p, now, desc="relayed"):
        """§4, a peer: steps 1 and 2 here; then K5P is given the inner packet under its §5 name, relayed, and TOLD
        THE PEER THE PATH SET NAMES (step 4, draft 9), and makes step 4's checks itself."""
        _hub, other, _lane, inner, name = self.receive(d, src_addr)
        return k5p.receive(desc, inner, now, src=name, relayed=True, expect=other)

    def lease_allows_data(self, other):
        """§4 peer step 5 (Control §6.3 rule 5): data on a relayed path only while the relayed lease for that peer holds."""
        return self.admit_on_relayed(other) == "yes"

    def deliver_transport(self, d, src_addr, sessions, now):
        """§4, a peer, for a transport packet: steps 1 and 2; step 4 before it is opened (the session its receiver_index
        names must be with the peer the path set names); K5P opens it; step 5: data that arrives while the relayed lease
        for that peer is out is dropped after it authenticates, and counted; a packet that passes credits the path.
        `sessions`: receiver_index -> (session, the peer it is with). Returns (kind, plaintext) or raises Drop."""
        hub, other, lane, inner, _name = self.receive(d, src_addr)
        e = sessions.get(inner[4:8])
        if e is None:
            raise Drop("4.5/no-session", "no session for this index")
        sess, principal = e
        if principal != other:
            self.count("relay 4/4: a transport packet under a session with another peer")
            raise Drop("relay 4/4", "a transport packet under a session with another peer than the path set names")
        kind, pt = sess.open(inner, now)
        if kind == "ip" and not self.lease_allows_data(other):
            self.count("relay 4/5: data on a relayed path with the relayed lease out")
            raise Drop("relay 4/5", "data on a relayed path while the relayed lease for that peer is out (after it "
                                    "authenticated)")
        k = (hub, other, lane)
        self.credits[k] = self.credits.get(k, 0) + 1
        return kind, pt

    def receive(self, d, src_addr):
        """§4, a peer's steps 1 and 2: returns (hub, other peer, lane, the inner packet, its §5 name), or raises
        Drop. Steps 3 to 5 are the caller's: K5P with that name, relayed=True, expect=other."""
        hub = next((h for h, v in self.hubs.items() if src_addr in v["addrs"]), None)
        if hub is None:
            raise Drop("relay 4/1 (peer)", "the source is no Validated or Suspect path of a session with a hub")
        if len(d) < MIN_ENVELOPE or not self.sub_ok(d[1]):
            raise Drop("relay 4/2 (peer)", "sub is not 0x00, or too short")
        pid_ = d[2:10]
        for (h, other), s in self.sets.items():
            if h != hub:
                continue
            for lane, (send_id, recv_id) in enumerate(s["ids"]):
                if recv_id == pid_:
                    inner = d[10:]
                    if inner[:1] == bytes([T_RELAY]):
                        raise Drop("relay 1", "an envelope inside an envelope")
                    return hub, other, lane, inner, source_name(hub, other, pid_)
        raise Drop("relay 4/2 (peer)", "a path_id this hub never granted")
