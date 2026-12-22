"""Row CN136 (control draft 55), a node-network row: a site's power cut while the signer is silent.

Three machines on one clock, each the time machine of part KC (timecase.TimeMachine): two hubs, ha and hb,
and a member M whose hub list is [ha, hb]. Each holds the newest heartbeat it has accepted, saved with top
(§6.1, draft 55). They stop and start together; on each new hub-member session each side hands the other the
heartbeat it holds (§6.1), and M is re-armed by §6.3 rule 7. The same again with hb's saved heartbeat lost.

This is the reference's own record; no case file exists for it. Its log grammar (below, in the record) is the
time cases' with machine names in place of M, and four events of its own."""

import os
import json
from collections import OrderedDict

from . import objects as O
from .tier1 import Gen, H
from .timecase import TimeMachine, build_world

LEASE = 86400
NAMES = ("ha", "hb", "M")


class Site:
    def __init__(self, W):
        self.W = W
        self.m = OrderedDict()
        for n in NAMES:
            t = TimeMachine(W["nid"], [W["e0_id"], W["e1_id"]], W["st1"], W["st0"], False, 900, 900, [])
            t.epochs = [0, 1]
            t.is_hub = n != "M"
            t.hubs = [] if t.is_hub else ["ha", "hb"]
            self.m[n] = t
        self.log = []
        self.names = {}            # heartbeat bytes -> its name in the log

    def hb(self, name, issued):
        hyb, gen = self.W["keys"]["s1"]
        u = O.heartbeat_unsigned(self.W["nid"], gen, issued, 0, self.W["e1_id"])
        b = u + hyb.sign(b"k5r heartbeat", u)
        self.names[b] = name
        return b

    def _run(self, who, fn):
        """Run fn on machine `who`; copy its new lines into the site log with its name in place of M."""
        t = self.m[who]
        n0 = len(t.log)
        fn(t)
        for line in t.log[n0:]:
            w = line.split()
            self.log.append(" ".join(w[:2] + [who] + w[3:]) if len(w) > 2 and w[2] == "M" else line)

    def answers(self):
        for n, t in self.m.items():
            self.log.append("> TIME %s %d %d" % (n, t.top, t.est))
        self.log.append("> LEASE M %s" % ("yes" if self.m["M"].lease_holds(LEASE) else "no"))

    # events
    def signer(self, hub, b):
        """The signer's heartbeat on its session with a hub (not a hub's hand-over: nothing to count)."""
        self.log.append("SIGNER %s %s" % (hub, self.names[b]))
        self._run(hub, lambda t: t.give_heartbeat(b, self.names[b]))
        self.answers()

    def push(self, hub, b):
        """A hub pushes a new heartbeat to M on its session (§6.1): a hand-over by that hub."""
        self.log.append("HUBGIVE M %s %s" % (self.names[b], hub))
        self._run("M", lambda t: t.give_heartbeat(b, self.names[b], via=hub))
        self.answers()

    def ticks(self, n):
        for _ in range(n):
            for t in self.m.values():
                t.tick()
        self.log.append("TICKS %d" % n)
        self.answers()

    def cut(self):
        self.log.append("CUT")
        for t in self.m.values():
            t.restart()
        self.answers()

    def lose(self, who):
        """Control draft 56: the newest heartbeat, top and rule 7's flag are one record on disk
        (draft 55: written together), and the cut lost it. The machine started without it: no heartbeat held,
        the flag clear, and top restarts from est, as for a machine with no saved top: est is its saved value
        (there is no top to take the higher of), and top is that est."""
        self.log.append("LOSE %s" % who)
        self.m[who].lose_record()
        self.answers()

    def session(self, hub):
        """A new session between hub and M: each hands the other the heartbeat it holds (§6.1)."""
        self.log.append("SESSION %s M" % hub)
        hb_h, hb_m = self.m[hub].hand(), self.m["M"].hand()
        self.log.append("> HAND %s M %s" % (hub, self.names[hb_h] if hb_h else "nothing"))
        if hb_h:
            self._run("M", lambda t: t.give_heartbeat(hb_h, self.names[hb_h], via=hub))
        self.log.append("> HAND M %s %s" % (hub, self.names[hb_m] if hb_m else "nothing"))
        if hb_m:
            self._run(hub, lambda t: t.give_heartbeat(hb_m, self.names[hb_m]))      # M is no hub of the hub's
        self.answers()

    def end(self):
        return OrderedDict((n, OrderedDict([("top", t.top), ("est", t.est), ("saved est", t.saved_est),
                                            ("holds", self.names.get(t.held_hb, "nothing") if t.held_hb else "nothing"),
                                            ("rule 7's flag", t.top_from_hb)] +
                                           ([("re-armed", t.rearmed), ("lease holds", t.lease_holds(LEASE))] if n == "M" else [])))
                           for n, t in self.m.items())


def before_the_cut(s):
    h1000 = s.hb("h1000", 1000)
    s.signer("ha", h1000)
    s.signer("hb", h1000)
    s.push("ha", h1000)
    s.push("hb", h1000)
    s.ticks(30)
    return h1000


def cn136():
    g = Gen(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "cases", "control"))
    g.run()
    W = build_world(g)
    # (a) every machine keeps its heartbeat
    a = Site(W)
    before_the_cut(a)
    est_at_cut = a.m["M"].est
    a.cut()
    a.session("ha")
    a.session("hb")
    Ma = a.m["M"]
    assert Ma.rearmed and Ma.lease_holds(LEASE) and Ma.top == 1000 and Ma.est == 1060 and Ma.saved_est == 1060
    assert Ma.est >= est_at_cut and a.log.count("> REARM M h1000") == 1
    # (b) hb's saved heartbeat is lost in the cut
    b = Site(W)
    before_the_cut(b)
    b.cut()
    b.lose("hb")
    b.session("ha")
    b.session("hb")
    Mb = b.m["M"]
    no_lease = not Mb.lease_holds(LEASE) and not Mb.rearmed
    hb_b = b.m["hb"]
    assert hb_b.top == 1000 and hb_b.est == 1000 and hb_b.held_hb is None and "> REFUSE hb h1000" in b.log
    h1100 = b.hb("h1100", 1100)
    b.signer("ha", h1100)
    b.push("ha", h1100)
    assert no_lease and Mb.lease_holds(LEASE) and Mb.top == 1100
    return OrderedDict([
        ("row", "CN136"),
        ("spec", "spec/k5p-control-v1.md draft 56: §6.1 (the heartbeat, top and the flag, one record), §6.3 (est saved at a "
                 "raise; rules 3, 4 and 7)"),
        ("what", "two hubs ha and hb and a member M (its hub list [ha, hb]), each the time machine of part KC, on one clock. All start "
                 "with saved top 900 and est 900. The signer's heartbeat h1000 (issued 1000, s1, the head e1) reaches each hub on its "
                 "session with the signer, and each hub pushes it to M; 30 seconds pass; then the site's power is cut and all three "
                 "start together (CUT), the signer silent. On each new hub-member session each side hands the other the heartbeat "
                 "it holds. (b): the same, with hb's saved heartbeat lost in the cut; then the signer signs again (h1100, issued 1100) "
                 "and ha pushes it"),
        ("grammar", OrderedDict([
            ("as the time cases", "GIVE/HUBGIVE, > ACCEPT, > REFUSE, > REARM, > TIME, > LEASE; a machine's name in place of M"),
            ("SIGNER <hub> <heartbeat>", "the signer's heartbeat on its session with that hub"),
            ("TICKS <n>", "n seconds pass on every machine's clock (est saved at each multiple of 60 from the beginning, and at "
                          "once when an accepted heartbeat raises it, §6.3 draft 56)"),
            ("CUT", "every machine stops and starts at the same instant (§6.3 rule 3 for each)"),
            ("LOSE <machine>", "right after CUT: that machine's record of the newest heartbeat, top and rule 7's flag (one "
                               "record, draft 55) was lost in the cut. It started without it: it holds no heartbeat, the flag "
                               "is clear, est is its saved value, and top starts again from that saved est (§6.1, control draft 56)"),
            ("SESSION <hub> M", "a new session; > HAND lines: what each side hands the other (§6.1), then the receiver's answer"),
            ("> TIME <machine> <top> <est>", "after every event, for each machine; then > LEASE M")])),
        ("readings", ["a hub accepts heartbeats and keeps top, est and the newest heartbeat like any machine; it is never re-armed and "
                      "needs no lease (§6.3 rules 6 and 7)",
                      "LOSE takes the heartbeat, top and the flag together, one record (§6.1, draft 56); top then starts again from "
                      "the saved est",
                      "the hubs' sessions with the signer are not hand-overs to M, so the signer's heartbeat counts toward nothing at "
                      "a hub"]),
        ("heartbeats", OrderedDict((n, H(bb)) for bb, n in list(a.names.items()) + [(h1100, "h1100")])),
        ("(a) every machine keeps its heartbeat", OrderedDict([("log", a.log), ("at the end", a.end()),
                                                             ("M's est when the power was cut", est_at_cut)])),
        ("(b) hb's saved heartbeat lost", OrderedDict([("log", b.log), ("at the end", b.end()),
                                                      ("M had no lease until the signer signed", no_lease)])),
        ("required", "the member is re-armed as in CN128; with one hub's saved heartbeat lost, that hub hands nothing and the member "
                     "has no lease until the signer signs"),
        ("observed", "(a) after the cut each hub still held h1000 and handed it to M on its new session: ha's hand-over counted (1 of 2) "
                     "and was refused; hb's re-armed M (2 of 2): top 1000, est %d (the %d it started with plus 60, saved), no lower than "
                     "the %d it had when the power was cut; M's own hand-overs of h1000 to the hubs were refused (§6.2 step 4; a hub is "
                     "never re-armed). (b) hb lost its record (the heartbeat, top and the flag) in the cut, so its top started again "
                     "from its saved est, 1000, which h1000 had raised and saved at once (§6.3, draft 56); it held nothing and handed "
                     "nothing, and it refused M's h1000 as not newer. ha's hand-over counted 1 of 2; M had no lease. When the signer signed h1100 and ha pushed it, M accepted it and the lease held"
                     % (Ma.est, Ma.est - 60, est_at_cut))])


CN138_DEFS = ["HB hraise s1 11000 0 on", "HB hold s1 5000 0 on", "MACHINE M s1 saved 1000 1000"]
CN138_EVENTS = ["GIVE hraise", "TICKS 30", "RESTART lost", "GIVE hold"]


def cn138():
    """One machine, in the time cases' grammar with one event of the reference's own, RESTART lost."""
    from .timecase import definitions, run_events
    g = Gen(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "cases", "control"))
    g.run()
    W = build_world(g)
    log = []
    lease, objs, m = definitions(g, W, CN138_DEFS, log, "CN138")
    case = {"id": "CN138", "events": CN138_EVENTS}
    objs_r, end, short, why = run_events(W, case, log, lease, objs, m)
    assert "> REFUSE M hold" in short and m.top >= 11000 and m.est >= 11000, short
    return OrderedDict([
        ("row", "CN138"),
        ("spec", "spec/k5p-control-v1.md draft 56: §6.3 (est saved at once when an accepted heartbeat raises it), §6.1 (the "
                 "heartbeat, top and the flag, one record; a machine that loses it starts top again from its saved est)"),
        ("what", "a machine long cut off, saved top 1000 and est 1000, accepts hraise (issued 11,000), which raises top and est by "
                 "10,000; 30 seconds later it crashes, and at its start its record of the heartbeat, top and the flag is lost; it is "
                 "then handed hold, an older heartbeat (issued 5,000) whose issued is above the est it had before the raise (1,000)"),
        ("grammar", "the time cases' (README, 'The log format of a time case'), with one event the case files don't have: "
                    "'RESTART lost' (log line 'RESTART M lost'), a start whose record of the heartbeat, top and the flag is lost. "
                    "So CN138 fits the time-case grammar but for that one event; with it, it is a tier-2 time case of one machine"),
        ("definitions", CN138_DEFS), ("events", CN138_EVENTS),
        ("objects", OrderedDict((n, OrderedDict([("kind", k)] + list(r.items()))) for n, (k, _b, r) in objs_r.items())),
        ("log, TICK runs summarised as in the time cases", short), ("full log lines", len(log)),
        ("at the end", end),
        ("why (not part of the log)", [OrderedDict([("object", o), ("reason", r)]) for o, r in why]),
        ("required", "refused; its est and top are at least the accepted heartbeat's issued, from the est it saved when that "
                     "heartbeat raised it"),
        ("observed", "hraise raised top and est to 11,000 and est was saved at once (11,000). After the crash and the lost record, "
                     "est was its saved 11,000 and top started again from it: TIME 11000 11000. hold (issued 5,000) was refused (§6.2 "
                     "step 4: not above top). At the end top %d and est %d, both at least 11,000" % (end["top"], end["est"]))])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rec = cn136()
    with open(os.path.join(out_dir, "cn136-site-cut.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    with open(os.path.join(out_dir, "cn138-lost-record.json"), "w") as f:
        json.dump(cn138(), f, indent=1)
        f.write("\n")
    return rec
