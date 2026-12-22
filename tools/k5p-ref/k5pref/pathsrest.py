"""Paths §6 (keepalives, the quiet rules), §7.2 and §7.3 (tags, reports, pacing), §8 (path MTU) and §9 (changing network,
the hint), from spec/k5p-paths-v1.md (draft 18) alone. Each rule is a method or function of its own, so a test can put a
mutation in place of each. Times are whole milliseconds."""

import ipaddress
from collections import OrderedDict

ZERO_TAG = b"\0\0\0\0"
KEEPALIVE_MS = 25000
TRAFFIC_MS = 60000
LADDER = [1232, 1408, 1440, 1472, 4000, 8944]
TRIES, TRY_GAP_MS, BLOCK_MS = 3, 1000, 600000
FLOOR_DIRECT, FLOOR_RELAYED = 1312, 1322
DAY_MS = 86400000
HINT_LIFE_MS, HINT_FRESH_MS = 30 * DAY_MS, 600000
MAX_TAGS, MAX_LANES = 16, 8


# ---------------------------------------------------------------------------- §6: keepalives and the quiet rules
class Keepalives:
    """§6: a path needs keepalives if it is relayed, or direct and the observed address of its last response is not one
    of the machine's interface addresses, or it has no response yet; on such a path a probe goes whenever nothing has
    been sent on it for 25 s, while its session has traffic. A hub session always counts as having traffic for this,
    whatever its kind (a control-only one too)."""

    def __init__(self, interfaces, log):
        self.interfaces = [ipaddress.ip_address(x) for x in interfaces]
        self.log = log
        self.paths = OrderedDict()           # id -> dict(kind, observed, session, last_sent)
        self.sessions = OrderedDict()        # name -> dict(hub, kind, last_ip)

    def emit(self, t, *w):
        self.log.append("%7d > %s" % (t, " ".join(str(x) for x in w)))

    def needs(self, p):
        if p["kind"] == "relayed" or p["observed"] is None:
            return True
        return ipaddress.ip_address(p["observed"]) not in self.interfaces

    def has_traffic(self, s, t):
        """§6: an IP packet sent or received in the last 60 s; a hub session always (for keepalives and probing)."""
        if s["hub"]:
            return True
        return s["last_ip"] is not None and t - s["last_ip"] < TRAFFIC_MS

    def tick(self, t):
        for pid, p in self.paths.items():
            s = self.sessions[p["session"]]
            if not self.has_traffic(s, t):
                continue
            if self.needs(p) and t - p["last_sent"] >= KEEPALIVE_MS:
                p["last_sent"] = t
                self.emit(t, "KEEPALIVE", pid, "(%s)" % p["why"])


# ---------------------------------------------------------------------------- §7.2: tags
def tag_ok(tag, used):
    """§7.2: 4 random bytes, unique among its paths to that peer, never zero."""
    return tag != ZERO_TAG and tag not in used


def new_tag(rand, used, log=None):
    while True:
        t = rand(4)
        if tag_ok(t, used):
            return t
        if log is not None:
            log.append("  drawn again: %s (%s)" % (t.hex(), "zero" if t == ZERO_TAG else "already used"))


# ---------------------------------------------------------------------------- §7.3: reports
def report_body(tags, lanes):
    """n[1] (1..16), m[1] (0..8), reserved[2], n tag records of 24 bytes, m lane records of 20 bytes."""
    b = bytes([len(tags), len(lanes), 0, 0])
    for tag, rx_packets, rx_bytes, rx_rate in tags:
        b += tag + rx_packets.to_bytes(8, "little") + rx_bytes.to_bytes(8, "little") + rx_rate.to_bytes(4, "little")
    for lane, settled, count in lanes:
        b += bytes([lane, 0, 0, 0]) + settled.to_bytes(8, "little") + count.to_bytes(8, "little")
    return b


def report_parse(b):
    """Returns (tags, lanes), or raises ValueError: the length must be exactly 4 + 24n + 20m, n 1..16, m 0..8."""
    if len(b) < 4:
        raise ValueError("short")
    n, m = b[0], b[1]
    if not 1 <= n <= MAX_TAGS or m > MAX_LANES:
        raise ValueError("n or m out of range")
    if len(b) != 4 + 24 * n + 20 * m:
        raise ValueError("length not 4 + 24n + 20m")
    tags, at = [], 4
    for _ in range(n):
        r = b[at:at + 24]
        tags.append((r[:4], int.from_bytes(r[4:12], "little"), int.from_bytes(r[12:20], "little"),
                     int.from_bytes(r[20:24], "little")))
        at += 24
    lanes = []
    for _ in range(m):
        r = b[at:at + 20]
        lanes.append((r[0], int.from_bytes(r[4:12], "little"), int.from_bytes(r[12:20], "little")))
        at += 20
    return tags, lanes


def report_limit():
    return MAX_TAGS


def which_tags(stats):
    """§7.3: the up to 16 tags that received the most bytes in the last second; ties, and tags that received nothing, by
    which was named in a probe request most recently. stats: [(tag, bytes last second, last named at)]."""
    order = sorted(stats, key=lambda s: (-s[1], -s[2]))
    return [s[0] for s in order[:report_limit()]]


class Reports:
    """The sender's side of §5's and §7.3's measurement rules for one peer."""

    def __init__(self, log):
        self.log = log
        self.highest = {}           # tag -> (rx_packets, session order)
        self.lane_last = {}         # (session, lane) -> settled
        self.counters = {}
        self.below_until = {}       # path -> ranked below every other until

    def emit(self, t, *w):
        self.log.append("%7d > %s" % (t, " ".join(str(x) for x in w)))

    def count(self, why):
        self.counters[why] = self.counters.get(why, 0) + 1

    def tag_record(self, t, tag, rx_packets, session):
        """§7.3: a lower count on the same or an older normal session is stale (ignored); on a newer one the peer began
        counting again. Returns 'taken', 'stale' or 'restart'."""
        h = self.highest.get(tag)
        if h is None or (session == h[1] and rx_packets >= h[0]):
            self.highest[tag] = (rx_packets, session)
            return "taken"
        if session > h[1]:
            self.highest[tag] = (rx_packets, session)
            if rx_packets < h[0]:
                self.emit(t, "RESTART tag", tag.hex(), "(a lower count on a newer session: the peer began counting again)")
                return "restart"
            return "taken"
        # lower on the same session, or anything on an older one (PN37: 4,000 on the older session after the restart)
        self.count("a stale tag record")
        self.emit(t, "IGNORE tag record", tag.hex(), "(lower on the same session, or on an older one: stale)")
        return "stale"

    def lane_record(self, t, session, lane, settled, count, next_counter, sent_upto, lanes_in_session):
        """§7.3: ignored (and counted) if settled is below the last taken, not below the next counter, count grew more
        than was sent, or the lane is not the session's."""
        if lane >= lanes_in_session:
            self.count("a lane record for a lane the session doesn't have")
            return "ignored: no such lane"
        last = self.lane_last.get((session, lane))
        if last is not None and settled < last[0]:
            self.count("a stale lane record")
            return "ignored: settled below the last taken"
        if settled >= next_counter:
            self.count("an impossible lane record")
            return "ignored: settled not below the next counter"
        if last is not None and count - last[1] > sent_upto(last[0], settled):
            self.count("an impossible lane record")
            return "ignored: count grew more than was sent"
        loss = None if last is None else sent_upto(last[0], settled) - (count - last[1])
        self.lane_last[(session, lane)] = (settled, count)
        return "taken" + ("" if loss is None else " (loss %d)" % loss)

    def loss_rule(self, t, path, sent_3s, received_3s):
        """§5: fewer than half of the non-probe packets sent on a path in 3 s, with at least 20 sent: ranked below every
        other Validated path for 60 s."""
        if sent_3s >= 20 and received_3s * 2 < sent_3s:
            self.below_until[path] = t + 60000
            self.emit(t, "RANK BELOW", path, "for 60 s (%d of %d reached the peer in 3 s)" % (received_3s, sent_3s))
            return True
        return False

    def slower(self, sent_5s, lost_5s):
        """§7.3: a loss above 2 % over 5 s, with at least 20 sent, counts as 50 ms slower."""
        return 50 if sent_5s >= 20 and lost_5s * 50 > sent_5s else 0


PACER_FLOOR_BPS = 1000000


def paced_rate(wanted_bps):
    """§7.3: a report never brings a path's sending rate below the floor (1 Mbit/s)."""
    return max(wanted_bps, PACER_FLOOR_BPS)


# ---------------------------------------------------------------------------- §8: path MTU
class Pmtu:
    """One direct path's size (§8): starts at 1232; raised up the ladder while its session has traffic; a size is tried
    3 times 1 s apart; a size not confirmed is not tried again for 10 minutes; small_path for 1408."""

    def __init__(self, log, net_max, start=1232, ceiling=None):
        self.log, self.net_max = log, net_max
        self.size = start
        self.ceiling = ceiling       # paths draft 31, §8: a relayed path is never probed above the hub's figure
        self.blocked = {}            # size -> until
        self.tries = {}
        self.next_try = 0
        self.small_path = False

    def emit(self, t, *w):
        self.log.append("%7d > %s" % (t, " ".join(str(x) for x in w)))

    def block_ms(self):
        return BLOCK_MS

    def clears_small(self, size):
        """§8: K5P's small_path mark is cleared when 1408 is confirmed."""
        return size == 1408

    def next_size(self):
        up = [s for s in LADDER if s > self.size and (self.ceiling is None or s <= self.ceiling)]
        return up[0] if up else None

    def tick(self, t):
        s = self.next_size()
        if s is None or t < self.next_try:
            return
        if self.blocked.get(s, -1) > t:
            return
        n = self.tries.get(s, 0) + 1
        self.tries[s] = n
        if s <= self.net_max(t):
            self.size = s
            self.tries[s] = 0
            self.emit(t, "CONFIRMED", s, "(a response with req_len %d)" % s)
            if self.clears_small(s) and self.small_path:
                self.small_path = False
                self.emit(t, "small_path CLEARED (1408 confirmed)")
            self.next_try = t
            return
        self.emit(t, "TRY", s, "(%d of 3): unanswered" % n)
        self.next_try = t + TRY_GAP_MS
        if n >= TRIES:
            self.blocked[s] = t + self.block_ms()
            self.tries[s] = 0
            self.emit(t, "BLOCK", s, "until", t + self.block_ms(), "(three tries unanswered: not tried again for 10 min)")
            if s == 1408:
                self.small_path = True
                self.emit(t, "small_path SET (1408 tried and not confirmed)")


def inner_size(s):
    """§8: the inner packet that fits a path of size s is s - 32 bytes, direct or relayed."""
    return s - 32


def too_big(inner_len, path_size, ver, df, answered_this_second):
    """§8: an inner packet that doesn't fit: IPv6, or IPv4 with DF: dropped and an ICMP 'too big' with the size that fits
    (at most 10 a second per peer); IPv4 without DF: fragmented. The floor: below 1312 the sizes up to 1312 go anyway."""
    fits = max(inner_size(path_size), 1280)
    if inner_len <= fits:
        return "sent"
    if ver == 6 or df:
        if answered_this_second >= 10:
            return "dropped (no answer: 10 this second already)"
        return "dropped; ICMP %s with %d" % ("packet too big" if ver == 6 else "fragmentation needed", fits)
    return "fragmented to %d" % fits


# ---------------------------------------------------------------------------- §9: the hint
class Hint:
    """§9 (paths draft 17): the direct address last Validated for lane 0 of a peer, kept 30 days. Written when the path
    becomes Validated from Probing, and when it is no longer Validated or Suspect (to Probing, or erased) or the pair
    table is erased; not at the step to Suspect, not at a return from it. Its age counts from the last moment that path
    was Validated."""

    def __init__(self, log):
        self.log = log
        self.addr = None
        self.at = None                  # the last moment the path was Validated
        self.writes = []

    def emit(self, t, *w):
        self.log.append("%7d > %s" % (t, " ".join(str(x) for x in w)))

    def writes_on(self, old, new):
        return (old == "Probing" and new == "Validated") or (old in ("Validated", "Suspect") and new in ("Probing",
                                                                                                          "erased"))

    def state(self, t, addr, old, new):
        if self.writes_on(old, new):
            self.addr, self.at = addr, t
            self.writes.append(t)
            self.emit(t, "HINT WRITTEN", "%s:%d" % addr, "(%s -> %s)" % (old, new))

    def erase(self, t, why):
        self.addr = self.at = None
        self.emit(t, "HINT ERASED", "(%s)" % why)

    def peer_suspended(self, t, at_hub):
        """Paths draft 20, §9: the hint is erased whenever the machine erases its pair key with the peer because the peer
        is suspended: at every machine that is not a hub, in the step the suspension takes effect. A hub keeps a
        suspended member's pair key (the door), and what it holds with it."""
        if not at_hub:
            self.erase(t, "the peer is suspended: erased with the pair key (paths draft 20)")

    def self_suspended(self, t, peer_is_hub):
        """Paths draft 22, §9: the hint is erased whenever the machine erases its pair key with the peer because the
        machine itself is suspended (K5P draft 75, §2: with every member that is not a hub). Its hints for hubs stay,
        with the pair keys the door uses."""
        if not peer_is_hub:
            self.erase(t, "this machine is suspended and the peer is not a hub: erased with the pair key (paths draft 22)")

    def init_to(self, t, relayed):
        """§9: where an INIT for the peer goes: each relayed path held, and the hint as use() says. Nothing with neither
        (§9's stated limit)."""
        out = list(relayed)
        if self.use(t, bool(relayed)):
            out.append("%s:%d" % self.addr)
        return out

    def use(self, t, has_relayed):
        """§9: an INIT goes to the hint too if it is less than 10 minutes old, or if there is no relayed path; never
        after 30 days."""
        if self.addr is None:
            return False
        age = t - self.at
        if age >= HINT_LIFE_MS:
            return False
        return age < HINT_FRESH_MS or not has_relayed
