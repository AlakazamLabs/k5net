"""Paths §4 (path states), §5 (choosing a path, failover) and §6's round-trip arithmetic (spec/k5p-paths-v1.md), on a
clock of whole milliseconds, for one peer and one lane: clocked records with every state change at its millisecond.

The network is a script: each path is up or down for small requests, up or down for larger ones (a size probe), and
carries the peer's own packets (which authenticate) or not. The machine sends an IP packet every 100 ms while the pair
has traffic. Each rule is a method of its own, so a test can put a mutation in place of each."""

from collections import OrderedDict

NO_RTO_MS = 500
PROBING_RESTART = [1000, 2000, 4000, 8000, 16000, 32000]     # §4: back to Probing "at its 1-second gap"
DATA_EVERY = 100
INBOUND_EVERY = 100


def rto_ms(srtt_us, rttvar_us):
    """§6: rto = srtt + 4 × rttvar, rounded up to a whole millisecond, then at least 25 ms and at most 3 s."""
    us = srtt_us + 4 * rttvar_us
    ms = -(-us // 1000)
    return max(25, min(3000, ms))


def sample(srtt_us, rttvar_us, r_us):
    """§6: the first sample sets srtt and half of it rttvar; later: rttvar = (3 rttvar + |srtt - r|) / 4, then srtt =
    (7 srtt + r) / 8, each division dropping its remainder."""
    if srtt_us is None:
        return r_us, r_us // 2
    rttvar_us = (3 * rttvar_us + abs(srtt_us - r_us)) // 4
    srtt_us = (7 * srtt_us + r_us) // 8
    return srtt_us, rttvar_us


class P:
    def __init__(self, pid, kind, rank):
        self.id, self.kind, self.rank = pid, kind, rank
        self.state = "Probing"
        self.srtt = self.rttvar = None
        self.last_auth = None
        self.validated_at = None
        self.outstanding = OrderedDict()       # n -> (sent, small)
        self.next_probe = None
        self.restart_i = 0
        self.suspect_at = None
        self.next_suspect_req = None
        self.last_sent = None
        self.next_meas = None
        self.cond_since = None

    def rto(self):
        return NO_RTO_MS if self.srtt is None else rto_ms(self.srtt, self.rttvar)


class Sim:
    def __init__(self, log=None):
        self.log = [] if log is None else log
        self.paths = OrderedDict()
        self.net = {}                          # pid -> {"up", "large", "rtt", "inbound"}
        self.in_use = None
        self.copy = None
        self.data = []                         # (t, [path ids])
        self.n = 0
        self.traffic = True

    def emit(self, t, *w):
        self.log.append("%7d > %s" % (t, " ".join(str(x) for x in w)))

    def add(self, t, pid, kind, rank, rtt, validated=True, samples=()):
        p = P(pid, kind, rank)
        self.paths[pid] = p
        self.net[pid] = {"up": True, "large": True, "rtt": rtt, "inbound": True}
        for r in samples:
            p.srtt, p.rttvar = sample(p.srtt, p.rttvar, r * 1000)
        if validated:
            p.state, p.validated_at, p.last_auth = "Validated", t, t
        else:
            p.next_probe = t
        p.next_meas = t + 5000
        return p

    def set_state(self, t, p, new, why):
        self.emit(t, "STATE", p.id, p.state, "->", new, "(%s)" % why)
        p.state = new

    # ------------------------------------------------------------------ requests
    def request(self, t, p, small=True, why=""):
        self.n += 1
        p.outstanding[self.n] = (t, small)
        p.last_sent = t
        self.emit(t, "REQUEST", p.id, "smallest" if small else "a size probe", why)

    def receive_responses(self, t):
        for p in self.paths.values():
            for n, (sent, small) in list(p.outstanding.items()):
                net = self.net[p.id]
                if (net["up"] if small else net["up"] and net["large"]) and sent + net["rtt"] == t:
                    del p.outstanding[n]
                    p.srtt, p.rttvar = sample(p.srtt, p.rttvar, net["rtt"] * 1000)
                    self.emit(t, "RESPONSE", p.id, "rtt %d ms; srtt %d us, rttvar %d us, rto %d ms"
                              % (net["rtt"], p.srtt, p.rttvar, p.rto()))
                    if p.state == "Probing":
                        p.validated_at, p.next_meas = t, self.meas_due_on_validation(p, t)
                        self.set_state(t, p, "Validated", "an accepted response")
                    elif p.state == "Suspect":
                        self.set_state(t, p, "Validated", "an accepted response")
                    if small:
                        p.last_auth = t if p.last_auth is None else max(p.last_auth, t)

    def inbound(self, t):
        if t % INBOUND_EVERY:
            return
        for p in self.paths.values():
            if self.net[p.id]["inbound"] and p.state in ("Validated", "Suspect"):
                p.last_auth = t
                if p.state == "Suspect":
                    self.set_state(t, p, "Validated", "a packet authenticates on it")

    # ------------------------------------------------------------------ §4
    def makes_suspect(self, small):
        """§4: only a request of the smallest size can make a path Suspect."""
        return small

    def unanswered(self, t):
        for p in self.paths.values():
            if p.state != "Validated":
                continue
            for n, (sent, small) in list(p.outstanding.items()):
                if sent + p.rto() <= t:
                    del p.outstanding[n]
                    if self.makes_suspect(small) and (p.last_auth is None or p.last_auth < sent):
                        p.suspect_at, p.next_suspect_req = t, t
                        self.set_state(t, p, "Suspect", "a request unanswered at its rto (%d ms), nothing authenticated "
                                                        "since it was sent" % p.rto())
                        break

    def suspect(self, t):
        for p in self.paths.values():
            if p.state != "Suspect":
                continue
            if t - p.suspect_at >= max(3 * p.rto(), 1000):
                p.restart_i, p.next_probe = 0, t + PROBING_RESTART[0]
                p.outstanding.clear()
                self.set_state(t, p, "Probing", "max(3 x rto, 1 s) = %d ms in Suspect" % max(3 * p.rto(), 1000))
                continue
            if t >= p.next_suspect_req:
                self.request(t, p, why="(Suspect: every rto/2, at least 50 ms apart)")
                p.next_suspect_req = t + max(p.rto() // 2, 50)

    def probing(self, t):
        for p in self.paths.values():
            if p.state == "Probing" and p.next_probe is not None and t >= p.next_probe:
                self.request(t, p, why="(the probing schedule)")
                if p.restart_i < len(PROBING_RESTART) - 1:
                    p.restart_i += 1
                p.next_probe = t + PROBING_RESTART[p.restart_i]

    def meas_due_on_validation(self, p, t):
        """§6 (paths draft 31): the 5 seconds count from the last measurement on that path, so a path that becomes
        Validated with none in the last 5 seconds is measured at once."""
        last = getattr(p, "last_meas", None)
        return t if last is None or t - last >= 5000 else last + 5000

    def measure(self, t):
        """§6: the path in use once a second if nothing authenticated on it in that second; every Validated path every 5 s."""
        if not self.traffic:
            return
        for p in self.paths.values():
            if p.state != "Validated":
                continue
            if p is self.in_use and t % 1000 == 0 and t > 0 and (p.last_auth is None or p.last_auth <= t - 1000):
                self.request(t, p, why="(the path in use: nothing authenticated in the last second)")
            elif t >= p.next_meas:
                self.request(t, p, why="(the 5-second measurement)")
                p.next_meas = t + 5000
                p.last_meas = t

    # ------------------------------------------------------------------ §5
    def better_rank_ready(self, t, cand):
        """§5: it moves to a better rank as soon as that path has been Validated for 1 second."""
        return t - cand.validated_at >= 1000

    def hysteresis(self, cur, other):
        """§5: the other's srtt lower by at least 20 % and at least 2 ms (held for 3 s by the caller)."""
        return other.srtt * 5 <= cur.srtt * 4 and cur.srtt - other.srtt >= 2000

    def leave_for_better(self, t, cur):
        """Whether to leave the path in use (Validated) for a better one now."""
        valid = [p for p in self.paths.values() if p.state == "Validated" and p is not cur]
        better = [p for p in valid if p.rank < cur.rank and self.better_rank_ready(t, p)]
        if better:
            return min(better, key=lambda p: (p.rank, p.srtt))
        best = None
        for p in valid:
            if p.rank == cur.rank and p.srtt is not None and cur.srtt is not None and self.hysteresis(cur, p):
                if p.cond_since is None:
                    p.cond_since = t
                if t - p.cond_since >= 3000:
                    best = p
            else:
                p.cond_since = None
        return best

    def next_best(self, exclude):
        valid = [p for p in self.paths.values() if p.state == "Validated" and p is not exclude]
        return min(valid, key=lambda p: (p.rank, p.srtt or 0)) if valid else None

    def choose(self, t):
        cur = self.in_use
        if cur is None:
            nb = self.next_best(None)
            if nb is not None:
                self.in_use = nb
                self.emit(t, "IN USE", nb.id)
            return
        if cur.state == "Validated":
            if self.copy is not None:
                self.emit(t, "STOP DUPLICATING", "(%s recovered)" % cur.id)
                self.copy = None
            b = self.leave_for_better(t, cur)
            if b is not None:
                self.in_use = b
                self.emit(t, "IN USE", b.id, "(a better path: %s)" % ("rank %d" % b.rank if b.rank < cur.rank else
                                                                       "srtt 20 %% and 2 ms lower for 3 s"))
        elif cur.state == "Suspect":
            if self.copy is None or self.copy.state not in ("Validated", "Suspect"):
                c = self.next_best(cur)
                if c is not None and c is not self.copy:
                    self.copy = c
                    self.emit(t, "DUPLICATE on", c.id, "(%s is Suspect; the copy's path chosen once)" % cur.id)
        elif cur.state == "Probing":
            # §5, commit: sending moves to the next-best Validated path; if there is none and the copy's path is
            # Suspect, sending goes on there alone
            c = self.commit_to(cur)
            self.copy = None
            self.in_use = c
            self.emit(t, "IN USE", c.id if c else "none", "(commit: %s went to Probing)" % cur.id)

    def commit_to(self, cur):
        c = self.next_best(cur)
        if c is None and self.copy is not None and self.copy.state == "Suspect":
            c = self.copy
        return c

    def send_data(self, t):
        if not self.traffic or t % DATA_EVERY:
            return
        on = []
        if self.in_use is not None and self.in_use.state in ("Validated", "Suspect"):
            on.append(self.in_use.id)
            if self.in_use.state == "Suspect" and self.copy is not None:
                on.append(self.copy.id)
        self.data.append((t, on))

    def step(self, t):
        self.receive_responses(t)
        self.inbound(t)
        self.unanswered(t)
        self.suspect(t)
        self.choose(t)
        self.probing(t)
        self.measure(t)
        self.send_data(t)

    def run(self, t0, t1, script=()):
        """Run the clock from t0 to t1 (inclusive); script: [(t, fn)] applied at their time before the step."""
        script = sorted(script, key=lambda x: x[0])
        for t in range(t0, t1 + 1):
            while script and script[0][0] == t:
                script.pop(0)[1](t)
            self.step(t)

    def data_on(self, a, b):
        """The path ids data went on between a and b."""
        return sorted({x for t, on in self.data if a <= t <= b for x in on})
