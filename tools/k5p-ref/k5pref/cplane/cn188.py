"""Control draft 130, rows CN188, CN189 and CN190: the signer's window for network submissions, which lasts past its
catch-up and past a held re-root's end (§5.1, "Entries submitted over the network"), and a head that a hub names and
that the signer holds as a held re-root (§5.1, "Only a delivered, valid entry counts"; §4.3).

One hub H, which is the whole hub list, and the signer S, each on the base b0 (no re-root on its log yet). E5 is S's
head and E6 an ordinary entry built on it. R is a held re-root of the form one token (tokA's) built on E5 that keeps S's
key active; S co-signed it and holds it, as H does (§4.3, "The signer co-signs a held form ... and then holds it like
any machine"). X1, X2 and X3 are ordinary entries, each valid and each built on S's head when it is submitted, from the
network (a member gives it to H, and H to S). H sends its HEAD when its session with S becomes Established and every 60
seconds after (§4.1 rule 1), from 0 s. A frame arrives in the second it is sent, after the frames sent before it, except
where a row loses or delays it.
CN188: (a) S starts at 0 s on E5 while H holds E6; S asks H for its head and GET_HELD, H's answer comes whole, and then
H delivers E6, which S applies: its catch-up is done at 0 s. (b) S's hold of R ends at 0 s; H's ended in the same second
before it, and H applied R; S asks GET_HELD, H's answer comes whole, and S applies R. (c) as (b), but H took R later and
its hold has not ended: at 0 s, while S's GET_HELD is on its way, a veto of tokA is typed at H's console; H drops R and
passes the veto on to S, and its answer carries it too; S drops R. In each, X1 is submitted 151 s after that moment and
X2 1,500 s after it.
CN189: H's hold of R ended and H applied R while S's sessions were down; S's hold ended then too. At 0 s S's session with
H becomes Established: H's HEAD names R, and S asks GET_HELD. The HEAD inside H's answer is lost, and so is every later
HEAD of H's. (a) The answer's HELD_END reaches S at 2 s; X1 is submitted at 3 s, X2 at 150 s and X3 at 151 s. (b) It
reaches S at 160 s (an answer that came late, §8); X1 is submitted at 161 s.
CN190: H's hold of R ends at 0 s and H applies R, so its HEADs of 0, 60, 120, 180 and 240 s name R. S's hold ends at
300 s: S asks GET_HELD, and H's answer (its HEAD naming R, then the HELD_END) comes in that second; X1 is submitted in
that second, after the answer."""

import json
import os
from collections import OrderedDict

from .heldcase import Hub, Machine, _keys

HUB, BASE, R, TOK = "H", "b0", "R", "tokA"
FRESH = 150             # §5.1: a HEAD from a hub in the last 150 seconds
WAIT = 10               # §5.1: 10 seconds with no progress on a named head
FAILS = 3               # §5.1: a hub with 3 such failures ...
IGNORE_FOR = 600        # ... is ignored for 600 seconds
HEAD_EVERY = 60         # §4.1 rule 1


class Head:
    """A HEAD S heard: when, from whom, the head it named, and whether that head was on S's chain when it came."""

    def __init__(self, t, hub, named, on_chain_then):
        self.t, self.hub, self.named, self.on_chain_then = t, hub, named, on_chain_then


class Signer:
    """The signer's §5.1 rules these rows test. Each rule is a method of its own, so a test can put a mutation in its
    place. The hold's end (GET_HELD, whole answers, applying, the veto) is part KH's (heldcase.Machine)."""

    def __init__(self, W, chain, caught_up):
        self.W = W
        self.chain = list(chain)                  # S's chain up to its head (entries below E5 not listed)
        self.applied_at = OrderedDict()           # entry -> second S applied it in the run
        self.caught_up = caught_up
        self.heard_head = caught_up               # its catch-up: a hub has answered its HEAD ...
        self.whole_answer = caught_up             # ... and its GET_HELD whole
        self.m = Machine("S", BASE, [], [HUB], [])
        self.m.emit = self.on_kh
        self.heads = []
        self.pending = OrderedDict()              # named head -> (hub, deadline)
        self.fails = {}
        self.failures = []                        # [t, hub, named head]
        self.ignored = []                         # [hub, from, until]
        self.results = []                         # [t, entry, SUBMIT_RESULT]
        self.moment = None                        # the second its catch-up, or the hold's end, was done

    def line(self, *w):
        self.W.line("S", *w)

    def send(self, frm, to, frame):
        self.W.s_send(*frame)

    # ---- the rules
    def hears(self, hub):
        """Draft 130: every HEAD of a hub counts, before the catch-up and after it, whatever has been delivered, held,
        applied or dropped since; only an ignored hub's are not taken."""
        return not self.ignored_now(hub)

    def waits_for(self, named):
        """§5.1: a head named above S's own is fetched and waited for; draft 130: not one S holds as a held re-root."""
        return named not in self.m.held

    def counts_from(self, h):
        """Draft 130: a HEAD counts once the head it named is S's own or below it, from its arrival. None: not (yet)."""
        return h.t if h.named in self.chain else None

    # ---- what the rules decide
    def ignored_now(self, hub):
        return any(h == hub and a <= self.W.t < u for h, a, u in self.ignored)

    def fresh(self):
        t = self.W.t
        return any(c is not None and t - c <= FRESH for c in (self.counts_from(h) for h in self.heads))

    def done(self):
        if self.moment is None:
            self.moment = self.W.t

    def check_caught_up(self):
        if not self.caught_up and self.heard_head and self.whole_answer and not self.pending:
            self.caught_up = True
            self.line("CAUGHT UP")
            self.done()

    def apply(self, name, quiet=False):
        self.chain.append(name)
        self.applied_at[name] = self.W.t
        self.pending.pop(name, None)
        if not quiet:
            self.line("APPLY", name)

    def on_kh(self, *w):
        self.line(*w[:1] + w[2:])                 # part KH's lines, without the machine's own name
        if w[0] == "APPLY":
            self.apply(w[2], quiet=True)
            self.done()
        elif w[0] == "DROP":
            self.done()

    # ---- events
    def start(self):
        """A start (§5.1): its session with H becomes Established; it sends its HEAD and asks GET_HELD."""
        self.line("START; its session with H is Established")
        self.W.s_send("HEAD", self.chain[-1])
        self.m.ask(HUB, self.send)

    def ask(self):
        """§4.3: its hold ended while it had no session; it asks on the first one, Established at this second."""
        self.line("asks GET_HELD on its new session (its hold of", R, "ended while it had none)")
        self.m.ask(HUB, self.send)

    def hold_ends(self):
        if R not in self.m.held:
            return
        self.m.hold_ends(R)
        self.line("HOLD ENDS", R)
        self.m.ask(HUB, self.send)

    def frame(self, hub, f):
        kind = f[0]
        if kind == "HEAD":
            self.head(hub, f[1])
        elif kind == "ENTRY":
            self.entry(f[1], f[2])
        elif kind == "END":
            fields = (f[2], _keys(f[3]), _keys(f[4]), _keys(f[5]))
            if (hub, int(f[1])) in self.m.asks and self.m.whole(*fields) and not self.whole_answer:
                self.whole_answer = True
                self.line("GET_HELD answered whole", hub, f[1])
            if any(h["ended"] is not None for h in self.m.held.values()):
                self.m.receive(hub, f, self.send)
        else:
            self.m.receive(hub, f, self.send)
        self.check_caught_up()

    def head(self, hub, named):
        if not self.hears(hub):
            self.line("HEAD not taken", hub, named)
            return
        self.heard_head = True
        self.heads.append(Head(self.W.t, hub, named, named in self.chain))
        if named in self.chain:
            self.line("HEAD", hub, named, "(its own head or below)")
        elif not self.waits_for(named):
            self.line("HEAD", hub, named, "(held here as a held re-root: not waited for, and no failure is counted against the hub)")
        else:
            self.line("HEAD", hub, named, "(above its own: fetched, waited for)")
            if named not in self.pending:
                due = self.W.t + WAIT
                self.pending[named] = (hub, due)
                self.W.at(due, lambda: self.deadline(named, due))
                self.W.s_send("GET", named)

    def deadline(self, named, due):
        p = self.pending.get(named)
        if p is None or p[1] != due:
            return
        del self.pending[named]
        hub = p[0]
        self.fails[hub] = self.fails.get(hub, 0) + 1
        self.failures.append([self.W.t, hub, named])
        self.line("FAILURE", hub, named, "(10 s with no progress)")
        if self.fails[hub] >= FAILS:
            self.fails[hub] = 0
            self.ignored.append([hub, self.W.t, self.W.t + IGNORE_FOR])
            for n in [n for n, (h, _d) in self.pending.items() if h == hub]:
                del self.pending[n]
            self.line("IGNORED", hub, "until", self.W.t + IGNORE_FOR)
        self.check_caught_up()

    def entry(self, name, on):
        if name in self.chain or on != self.chain[-1]:
            self.line("ENTRY", name, "(not applied: not built on its head)")
            return
        self.apply(name)
        self.check_caught_up()

    def submit(self, name):
        if not self.caught_up or not self.fresh():
            code = 8                              # §5.1: not caught up, or no HEAD that counts in the last 150 s
        elif self.m.held:
            code = 9                              # §4.3: it holds a live held re-root
        else:
            code = 0
        self.results.append([self.W.t, name, code])
        self.line("SUBMIT", name, "from the network: SUBMIT_RESULT", code)
        if code == 0:
            on = self.chain[-1]
            self.apply(name, quiet=True)
            self.W.s_send("ENTRY", name, on)      # §5.1: the entry to every hub first, then the SUBMIT_RESULT
            self.W.s_send("SUBMIT_RESULT", name, 0)


class World:
    def __init__(self, s_chain, h_chain, caught_up, signer_cls=Signer):
        self.t, self.q, self.seq = 0, [], 0
        self.lines, self.frames = [], []
        self.h_chain = list(h_chain)
        self.H = Hub(HUB, BASE, [])
        self.fate = lambda f, src: self.t        # the second an H frame reaches S (None: lost)
        self.S = signer_cls(self, s_chain, caught_up)

    # ---- the clock: lane 1 runs after everything else in its second
    def at(self, t, fn, lane=0):
        self.q.append((t, lane, self.seq, fn))
        self.seq += 1

    def run(self):
        while self.q:
            self.q.sort(key=lambda e: e[:3])
            t, _l, _s, fn = self.q.pop(0)
            self.t = t
            fn()

    def line(self, who, *w):
        self.lines.append([self.t, who] + [str(x) for x in w])

    # ---- H, a hub as the spec has it, only so far as these rows need
    def h_send(self, f, src):
        arr = self.fate(f, src)
        row = [self.t, "H", "S"] + list(f)
        if arr is None:
            row.append("(lost)")
        elif arr != self.t:
            row.append("(reaches S at %d s)" % arr)
        self.frames.append(row)
        if arr is not None:
            self.at(arr, lambda: self.S.frame(HUB, f))

    def s_send(self, *f):
        self.frames.append([self.t, "S", "H"] + list(f))
        self.at(self.t, lambda: self.h_gets(f))

    def h_gets(self, f):
        kind = f[0]
        if kind == "ASK":
            for fr in self.H.answer(int(f[1])):
                self.h_send(("HEAD", self.h_chain[-1]) if fr[0] == "HEAD" else fr, "answer")
        elif kind == "GET":
            if f[1] == R:
                self.h_send(("RR", R), "fetch")
            elif f[1] in self.h_chain:
                self.h_send(("ENTRY", f[1], self.h_chain[self.h_chain.index(f[1]) - 1]), "fetch")
        elif kind == "ENTRY" and f[2] == self.h_chain[-1]:
            self.h_chain.append(f[1])

    def rounds(self, until):
        for t in range(0, until, HEAD_EVERY):
            self.at(t, lambda: self.h_send(("HEAD", self.h_chain[-1]), "round"))

    def h_applies(self):
        """H's hold of R ends and H applies it: it is the whole hub list, so its own holding is the one whole answer."""
        self.H.held = []
        self.H.base = R
        self.h_chain.append(R)
        self.line("H", "HOLD ENDS", R, "; APPLY", R)

    def h_veto(self):
        self.H.vetoes.append(TOK)
        self.H.held = []
        self.line("H", "a veto of", TOK, "is typed at its console; DROP", R)
        self.h_send(("VETO", TOK, BASE), "passed on")

    def submit_at(self, t, name):
        self.at(t, lambda: self.S.submit(name), lane=1)

    def record(self):
        S = self.S
        return OrderedDict([
            ("lines (t, machine, what)", self.lines),
            ("frames (t, from, to, frame...)", self.frames),
            ("HEADs S took (t, hub, the head it named, counts from)", [[h.t, h.hub, h.named, S.counts_from(h)]
                                                                     for h in S.heads]),
            ("submissions (t, entry, SUBMIT_RESULT)", S.results),
            ("failures counted against a hub (t, hub, head)", S.failures),
            ("hubs ignored (hub, from, until)", S.ignored),
            ("that moment (its catch-up, or the hold's end, done)", S.moment),
            ("at the end", OrderedDict([("S's chain from E5", S.chain), ("applied at", S.applied_at),
                                        ("held re-roots", list(S.m.held)), ("caught up", S.caught_up),
                                        ("H's chain from E5", self.h_chain)])),
        ])


# ------------------------------------------------------------------------------------------------------------ CN188

def cn188_run(case, cls=Signer):
    if case == "a":
        W = World(["E5"], ["E5", "E6"], False, cls)
        W.at(0, W.S.start)
    elif case == "b":
        W = World(["E5"], ["E5"], True, cls)
        W.S.m.hold(R, [TOK], "one", False)
        W.at(0, W.h_applies)
    else:
        W = World(["E5"], ["E5"], True, cls)
        W.S.m.hold(R, [TOK], "one", False)
        W.H.held = [R]
    W.rounds(1500)
    if case in ("b", "c"):
        W.at(0, W.S.hold_ends)
    if case == "c":
        W.at(0, W.h_veto)
    W.submit_at(151, "X1")
    W.submit_at(1500, "X2")
    W.run()
    return W.record()


def check_188(x, case):
    assert x["that moment (its catch-up, or the hold's end, done)"] == 0, x
    assert x["submissions (t, entry, SUBMIT_RESULT)"] == [[151, "X1", 0], [1500, "X2", 0]], x
    assert not x["failures counted against a hub (t, hub, head)"] and not x["hubs ignored (hub, from, until)"], x
    end = x["at the end"]
    head = {"a": "E6", "b": R, "c": "E5"}[case]
    assert end["S's chain from E5"][-3:] == [head, "X1", "X2"] and end["held re-roots"] == [], end
    assert end["caught up"], end
    taken = x["HEADs S took (t, hub, the head it named, counts from)"]
    # every HEAD round of H's is taken, the 150-second window long after the moment included
    assert [h[0] for h in taken if h[0] > 0] == list(range(60, 1500, 60)), taken
    if case == "c":
        assert [l for l in x["lines (t, machine, what)"] if l[2] == "DROP"] == [[0, "S", "DROP", R]], x


# ------------------------------------------------------------------------------------------------------------ CN189

def cn189_run(case, cls=Signer):
    end_at = 2 if case == "a" else 160
    W = World(["E5"], ["E5", R], True, cls)
    W.H.base = R
    W.S.m.hold(R, [TOK], "one", True)

    def fate(f, src):
        if f[0] == "HEAD" and (src == "answer" or W.t > 0):
            return None
        if f[0] == "END":
            return end_at
        return W.t
    W.fate = fate
    subs = [(3, "X1"), (150, "X2"), (151, "X3")] if case == "a" else [(161, "X1")]
    W.rounds(subs[-1][0] + 1)
    W.at(0, W.S.ask, lane=1)                   # after H's HEAD of 0 s has reached S
    for t, n in subs:
        W.submit_at(t, n)
    W.run()
    return W.record()


def check_189(x, case):
    end = x["at the end"]
    res = x["submissions (t, entry, SUBMIT_RESULT)"]
    if case == "a":
        assert end["applied at"][R] == 2, end
        assert res == [[3, "X1", 0], [150, "X2", 0], [151, "X3", 8]], res
    else:
        assert end["applied at"][R] == 160, end
        assert res == [[161, "X1", 8]], res
    taken = x["HEADs S took (t, hub, the head it named, counts from)"]
    assert taken == [[0, HUB, R, 0]], taken
    assert not x["failures counted against a hub (t, hub, head)"], x


# ------------------------------------------------------------------------------------------------------------ CN190

def cn190_run(cls=Signer):
    W = World(["E5"], ["E5"], True, cls)
    W.S.m.hold(R, [TOK], "one", False)
    W.H.held = [R]
    W.at(0, W.h_applies)
    W.rounds(300)
    W.at(300, W.S.hold_ends)
    W.submit_at(300, "X1")
    W.run()
    return W.record()


def check_190(x):
    assert not x["failures counted against a hub (t, hub, head)"], x
    assert not x["hubs ignored (hub, from, until)"], x
    assert not [l for l in x["lines (t, machine, what)"] if l[0] < 300 and l[1] == "S" and l[2] in ("FAILURE", "IGNORED")]
    taken = x["HEADs S took (t, hub, the head it named, counts from)"]
    assert [h[:3] for h in taken] == [[t, HUB, R] for t in (0, 60, 120, 180, 240, 300)], taken
    assert x["at the end"]["applied at"] == OrderedDict([(R, 300), ("X1", 300)]), x
    assert x["submissions (t, entry, SUBMIT_RESULT)"] == [[300, "X1", 0]], x


# ------------------------------------------------------------------------------------------------------------ records

REQUIRED = OrderedDict([
    ("CN188", "In each case, X1 (151 s after the catch-up or the hold's end) and X2 (1,500 s after it) are each co-signed "
              "(SUBMIT_RESULT 0). An implementation that hears H's HEADs only while it still keeps H's answer to a "
              "GET_HELD answers 8 to all six"),
    ("CN189", "(a) S applies R at 2 s; X1 at 3 s and X2 at 150 s are co-signed; X3 at 151 s is refused with 8. (b) S "
              "applies R at 160 s, and X1 at 161 s is refused with 8: the HEAD that named R came 161 s before. Counted "
              "from the applying, (b)'s would be co-signed; with only a HEAD that showed nothing above counting, (a)'s X1 "
              "is refused"),
    ("CN190", "From 0 s to 300 s S waits for nothing and counts nothing against H: H is not ignored, and S's status names "
              "no failure of H's. At 300 s S applies R, and X1 in that second is co-signed. An implementation that waits "
              "for R as for a head never delivered counts a failure against H 10 seconds after each of those HEADs and "
              "ignores H from the third"),
])

READINGS = [
    "The records are of names, not bytes: the rows ask when S co-signs or refuses, not what it signs. The entries are "
    "valid and each is the next after S's head, so the codes these rows turn on are 8 (not caught up, or no HEAD that "
    "counts in the last 150 s), 9 (a live held re-root) and 0",
    "A HEAD counts when the head it named is S's own or one below it on S's chain, from its arrival; one that named a head "
    "above S's own counts in the same way from the moment S has applied that head (draft 130), so whether a HEAD counts is "
    "judged at each submission. The 150 seconds include their end: a HEAD of 0 s counts for a submission at 150 s",
    "H sends a HEAD in each answer to GET_HELD as well (§8.1); those are taken as any other. The HEAD rounds are H's "
    "60-second ones from 0 s; a run ends with its last submission, so the round of the last submission's second is not sent "
    "(CN190: the rounds are 0 s to 240 s, as the row lists them)",
    "CN188 (a): S is started with its records (nothing about them is in question here); it asks GET_HELD on its first "
    "session (§5.1) and sends its HEAD. H holds no held re-root, so its answer is a HEAD and a HELD_END. S is caught up "
    "when H has answered its HEAD and its GET_HELD whole and it has applied E6, the one head it was waiting for",
    "CN188 (c): the veto reaches S in the frame H passes on at once and again in H's answer; the first drops R at S, and the "
    "second changes nothing. The answer is whole, and counts for no held re-root, since S holds none any more",
    "CN189: S's hold ended while it had no session, so it asks GET_HELD on its first session (§4.3, 'asked GET_HELD since "
    "the hold ended'). The repeats of an ask that has no whole answer (§8) are not run: the row has every frame of H's "
    "lost after its first HEAD but the one HELD_END, and the answers to them would be lost too, so S's state is the same",
    "Ignoring a hub (§5.1: 3 failures, 600 s) means its HEADs are not taken while it lasts; nothing in these rows' rule "
    "is ignored, and a mutation only reaches it",
    "Each co-signed entry goes to H first and then its SUBMIT_RESULT (§5.1); H's later HEADs name it",
]


def cn188():
    cases = OrderedDict()
    for k in ("a", "b", "c"):
        x = cn188_run(k)
        check_188(x, k)
        cases["(%s)" % k] = x
    return OrderedDict([
        ("record", "node-signer-window-after-catch-up"),
        ("rows", "CN188 (control draft 130, §5.1 'Entries submitted over the network')"),
        ("what", " ".join(__doc__.split("\n\n", 1)[1].split("CN189:")[0].split())),
        ("required", REQUIRED["CN188"]),
        ("readings", READINGS),
        ("cases", cases),
    ])


def cn189():
    cases = OrderedDict()
    for k in ("a", "b"):
        x = cn189_run(k)
        check_189(x, k)
        cases["(%s)" % k] = x
    what = __doc__.split("\n\n", 1)[1]
    return OrderedDict([
        ("record", "node-signer-head-named-newer"),
        ("rows", "CN189 (control draft 130, §5.1 'Entries submitted over the network')"),
        ("what", " ".join((what.split("CN188:")[0] + "CN189:" + what.split("CN189:")[1].split("CN190:")[0]).split())),
        ("required", REQUIRED["CN189"]),
        ("readings", READINGS),
        ("cases", cases),
    ])


def cn190():
    x = cn190_run()
    check_190(x)
    what = __doc__.split("\n\n", 1)[1]
    return OrderedDict([
        ("record", "node-signer-held-reroot-applied-first"),
        ("rows", "CN190 (control draft 130, §5.1 'Only a delivered, valid entry counts')"),
        ("what", " ".join((what.split("CN188:")[0] + "CN190:" + what.split("CN190:")[1]).split())),
        ("required", REQUIRED["CN190"]),
        ("readings", READINGS),
        ("cases", OrderedDict([("the run", x)])),
    ])


def write(out_dir, rec):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, rec["record"] + ".json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec["record"]


def main(out_dir):
    return [write(out_dir, r()) for r in (cn188, cn189, cn190)]
