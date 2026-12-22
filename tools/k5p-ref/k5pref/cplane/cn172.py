"""Control drafts 104, 105 and 107, row CN172: a machine behind the door carries notices (§7), as a node record. Draft
105 states the order on a new session (the notice against the machine itself goes last); draft 107 gives (b) a file at M
and adds (d).

A member M and two hubs H1 and H2. The K5P side is the reference's clocked machines, one per peer as the reference has
them: M toward H1 and M toward H2 are two machines on two clocks, run in step (each instant on both, H1's first); each hub machine is answered as K5P §2
says (a hub at which M is suspended answers it with the door). Every packet takes 1 ms; a handshake completes in 3 ms.
Above them, the control plane's part of §7 for notices: each machine holds the notices in force; M acts on a notice it
lacks and passes it on to each hub but the one it came from, on the session K5P §5 names, and gives every notice it holds
to each new session; a hub that holds a notice drops a repeat, and one that lacks it acts on it (for a notice against M:
every session with M erased at once, the pair key kept, K5P §2). The first time M sends the notice against itself to a
hub it starts a handshake with that hub at once, once per hub, in memory. A notice is a SUSPENSION frame (0x15) whose body
is a stand-in naming the machine it is against (the K5P machine reads none of it).

(a) M holds a session with H1 (made at 0 s) and none with H2; at 5 s a notice against M is given to M as a file; at
10 s M starts a handshake with H2. A second after each handshake M starts or makes for the notice, M is given a GET_HELD
to send to that hub; the run ends at 15 s (M's session of 0 s with H1, which has no other end from 5 s, is found dead
by DEAD_AFTER at 20 s, K5P §5, outside this case). (b) The notice against M is in force at H1 and H2 from 0 s and at M from 0.5 s; M handshakes with
each hub at 1 s. At 10 s a notice against another member X is given to M as a file; neither hub holds it. At 20 s M
starts a handshake with H2; in a second run H2 restarts at 15 s from an older disk (its sessions gone, both notices
lost). (c) The notice against M is in force at H1 from 0 s, and M handshakes at 1 s (H1 answers with the door); at 10 s
the notice is given to M as a file; at 11 s M is given a GET_HELD to send. (d) The notice against M is in force at H1
from 0 s; M and H2 do not hold it. M handshakes with H2 at 1 s and with H1 at 5 s (H1 answers with the door); at 6 s H1
sends M the notice on that session (at its door a hub sends the notice in force against that machine)."""

import json
import os
from collections import OrderedDict

from .. import clock as CK
from .. import handgiven as HG
from .. import vectors as V
from ..pairkey import pair_key_id
from .. import stated as ST
from ..wire import T_INIT, rep

NOTICE, GET_HELD = 0x15, 0x25
MARK = b"NOTICE-AGAINST-"
LAT = 0.001
HUBS = ("H1", "H2")


def body(target):
    return MARK + target.encode()


def against(pt):
    b = bytes(pt)
    i = b.find(MARK)
    return None if i < 0 else chr(b[i + len(MARK)])


class World:
    HANDSHAKE = "first"         # mutations: "never" (no handshake after its own notice), "every" (a handshake every time)
    PASS_BACK = False           # mutation: passed back to the hub it came from
    MAX_HS = 12                 # a runaway guard: more handshakes than this is a failure

    def __init__(self):
        self.log = []
        self.sims = OrderedDict()
        self.m_held = []                            # the notices M holds in force, in the order it acted on them
        self.told_self = set()                      # hubs M has sent the notice against itself to (memory)
        self.hub_held = {h: set() for h in HUBS}
        self.handshakes = []                        # (t, hub, why)
        self.sent = []                              # (t, hub, notice, M's index, why)
        self.hub_did = []                           # (t, hub, notice, what)
        self.hand = []                              # the frames this world gives by hand (HG.KEY)
        for h in HUBS:
            self.sims[h] = self.make(h)

    def emit(self, t, *w):
        self.log.append("%7.3f > %s" % (t, " ".join(str(x) for x in w)))

    def make(self, h):
        sim = CK.Sim(latency=LAT)
        M, H = sim.A, sim.B
        I, R = V.identities()
        M.resp.roster = V.roster_of(I, R, hub=R)
        H.resp.roster = V.roster_of(I, R, hub=R)
        H.resp.is_hub = True
        key = ST.state(ST.STARTING_PAIR_KEY, rep(0x5A, 32))
        for m in (M, H):
            m.store.current = (key, pair_key_id(key))
            m.pk.state, m.pk.key_made_at = "Idle", 0.0
        orig_est, orig_m_rx, orig_h_rx = M._established, M.receive, H.receive

        def established(sess, used, now):
            return orig_est(sess, used, now) + self.on_new_session(h, sess, now)

        def m_receive(desc, pkt, now, src=None):
            n = len(M.delivered)
            out = orig_m_rx(desc, pkt, now, src)
            for idx, kind, pt in M.delivered[n:]:
                if kind == "control" and against(pt) and ("got control frame 0x15 on %s" % idx.hex()) in " ".join(
                        x for x in M.events if x.startswith("t=%g " % now)):
                    self.m_acts(now, against(pt), came_from=h)
            return out

        def h_receive(desc, pkt, now, src=None):
            n = len(H.delivered)
            out = orig_h_rx(desc, pkt, now, src)
            for idx, kind, pt in H.delivered[n:]:
                if kind == "control" and against(pt) and not H.sessions[idx].erased:
                    self.hub_acts(h, now, against(pt), idx)
            return out
        M._established, M.receive, H.receive = established, m_receive, h_receive
        return sim

    # ---------------------------------------------------------------- M's part of §7
    def m_acts(self, now, who, came_from=None):
        """M acts on a notice (a file, or a frame from the hub came_from)."""
        if who in self.m_held:
            self.emit(now, "M: the notice against %s is a repeat: dropped" % who)
            return
        self.m_held.append(who)
        self.emit(now, "M acts on the notice against %s%s" % (who, "" if came_from is None else " (from %s)" % came_from))
        for h in HUBS:
            sim = self.sims[h]
            if who == "M":
                sim.at(now, "A", lambda t, M=sim.A: M.learns_suspended(t))     # K5P §2 (draft 75): the door, at each
            if h == came_from and not self.PASS_BACK:
                continue                                                      # §8.2: not back to the peer it came from
            sim.at(now, "A", lambda t, h=h, who=who: self.pass_on(h, who, t))

    def pass_on(self, h, who, now):
        M = self.sims[h].A
        s = M.control_session()                                     # K5P §5 (draft 76)
        if s is None:
            self.emit(now, "M holds no session with %s: the notice against %s goes at its next session" % (h, who))
            return []
        self.hand.append(HG.given(now, "M, to " + h, NOTICE, body(who), "the session K5P §5 picks",
                                  note="the notice against %s passed on (a stand-in)" % who))
        out = M._send([(s, NOTICE, body(who))], now)
        self.sent.append([now, h, who, s.local_index.hex(), "passed on"])
        self.emit(now, "M passes the notice against %s on to %s on %s" % (who, h, s.local_index.hex()))
        return out + self.own_sent(h, who, now)

    def on_new_session(self, h, sess, now):
        """§7: every notice M holds in force goes to each new session (as frames _established's caller sends)."""
        if not self.m_held:
            return []
        # the notice against M itself last: a hub that lacked it erases the session it came on, and a notice after it
        # would go nowhere (the spec gives no order)
        order = [w for w in self.m_held if w != "M"] + [w for w in self.m_held if w == "M"]
        frames = [(sess, NOTICE, body(w)) for w in order]
        self.hand += [HG.given(now, "M, to " + h, NOTICE, body(w), "M's new session with " + h,
                               note="the notice against %s given to a new session (a stand-in)" % w) for w in order]
        for w in order:
            self.sent.append([now, h, w, sess.local_index.hex(), "given to a new session"])
        self.emit(now, "M gives %s on its new session %s with %s" % (", ".join(order), sess.local_index.hex(), h))
        if "M" in self.m_held:
            sim = self.sims[h]
            sim.at(now, "A", lambda t: self.own_sent(h, "M", t))
        return frames

    def own_sent(self, h, who, now):
        """§7 (draft 104): the first time M sends the notice against itself to a hub, a handshake with it at once."""
        if who != "M" or self.HANDSHAKE == "never":
            return []
        if self.HANDSHAKE == "first" and h in self.told_self:
            return []
        self.told_self.add(h)
        self.handshakes.append([now, h, "the notice against M sent to %s" % h])
        assert len(self.handshakes) <= self.MAX_HS, "a runaway of handshakes: %r" % self.handshakes
        self.emit(now, "M starts a handshake with %s: the first time it sent it the notice against itself" % h)
        return self.sims[h].A.start_hs(now, "control draft 104 (§7): its own notice sent to %s" % h)

    # ---------------------------------------------------------------- a hub's part
    def hub_acts(self, h, now, who, idx):
        H = self.sims[h].B
        if who in self.hub_held[h]:
            self.hub_did.append([now, h, who, "dropped as a repeat"])
            self.emit(now, "%s drops the notice against %s: a repeat" % (h, who))
            return
        self.hub_held[h].add(who)
        if who == "M":
            H.peer_suspended(now)                                   # K5P §2: every session with M erased, the key kept
            self.hub_did.append([now, h, who, "acted on it: M suspended, the session it came on erased"])
        else:
            self.hub_did.append([now, h, who, "acted on it, and passes it on to its sessions but M's"])
        self.emit(now, "%s acts on the notice against %s (on %s)" % (h, who, idx.hex()))

    def hub_holds_from_start(self, h, who):
        self.hub_held[h].add(who)
        if who == "M":
            self.sims[h].B.peer_suspended(0.0)

    def hub_restarts(self, h, now):
        """A restart from an older disk: its sessions gone (memory), the notices lost."""
        H = self.sims[h].B
        for x in H.live():
            x.erased = True
        H.current, H.previous = None, []
        for k in H.slot:
            H.slot[k] = None
        H.resp.roster.entries[H.peer.peer_id].status = "ok"
        self.hub_held[h] = set()
        self.emit(now, "%s restarts from an older disk: its sessions and both notices gone" % h)
        return []

    # ---------------------------------------------------------------- readings
    def hs(self, h, t):
        return self.sims[h].A.start_hs(t, "by hand (CN172)")

    def get_held(self, h, t):
        M = self.sims[h].A
        s = M.control_session()
        self.emit(t, "M is given a GET_HELD for %s: it goes on %s" % (h, s.local_index.hex() if s else None))
        self.hand.append(HG.given(t, "M, to " + h, GET_HELD, b"", "the session K5P §5 picks"))
        return M.send_control([(GET_HELD, b"")], t)

    def run(self, until):
        """The two clocks in step: each instant at which either has something due is run on both, H1's first, so that
        what M learns on one session is known on the other from that instant and not before."""
        end, last = CK.ms(until), -1
        while True:
            cands = []
            for s in self.sims.values():
                cands += [q[0] for q in s.queue] + [h[0] for h in s.hand]
                for m in s.m.values():
                    d = m.next_deadline()
                    if d is not None:
                        cands.append(CK.ms(d))
            t = min((c for c in cands if c > last), default=None)
            if t is None or t > end:
                break
            for s in self.sims.values():
                s.run(CK.sec(t))
            last = t
        for s in self.sims.values():
            s.run(until)

    def view(self, h):
        M, H = self.sims[h].A, self.sims[h].B
        took = [[float(x.split()[0][2:]), x.split(" on ")[-1]] for x in H.events
                if " got control frame 0x%02x on " % GET_HELD in x]
        return OrderedDict([
            ("M's INITs to %s (t)" % h, [e["t"] for e in self.sims[h].trace if e["from"] == "A" and e["packet"][0] == T_INIT]),
            ("%s's sessions with M (index, kind, Established at, erased)" % h, [
                [s.local_index.hex(), s.kind, round(s.established_at, 3), s.erased]
                for s in sorted(H.sessions.values(), key=lambda s: s.established_at or -1) if s.established_at is not None]),
            ("M's sessions with %s (index, kind, Established at, erased)" % h, [
                [s.local_index.hex(), s.kind, round(s.established_at, 3), s.erased]
                for s in sorted(M.sessions.values(), key=lambda s: s.established_at or -1) if s.established_at is not None]),
            ("GET_HELD taken at %s (t, on)" % h, took),
        ])

    def result(self):
        out = OrderedDict([(HAND, self.hand), ("notices M sent (t, hub, against, M's index, why)", self.sent),
                           ("what the hubs did (t, hub, against, what)", self.hub_did),
                           ("handshakes M started for its own notice (t, hub)", [x[:2] for x in self.handshakes])])
        for h in HUBS:
            out.update(self.view(h))
        out["lines"] = self.log
        return out


HAND = "frames given by hand (taken out into the record's input)"


def case_a(W=World):
    w = W()
    s1 = w.sims["H1"]
    s1.at(0.0, "A", lambda t: w.hs("H1", t))
    s1.at(5.0, "A", lambda t: (w.m_acts(t, "M"), [])[1])
    s1.at(6.0, "A", lambda t: w.get_held("H1", t))
    s2 = w.sims["H2"]
    s2.at(10.0, "A", lambda t: w.hs("H2", t))
    s2.at(11.0, "A", lambda t: w.get_held("H2", t))
    w.run(15.0)
    out = w.result()
    hss = out["handshakes M started for its own notice (t, hub)"]
    assert [x[1] for x in hss] == ["H1", "H2"] and hss[0][0] == 5.0 and 10.0 < hss[1][0] < 11.0, out
    for h, t0 in (("H1", 5.0), ("H2", 10.0)):
        hub = out["%s's sessions with M (index, kind, Established at, erased)" % h]
        doors = [s for s in hub if s[1] == "control-only" and s[2] > t0]
        assert len(doors) == 1 and not doors[0][3], out
        assert all(s[3] for s in hub if s[1] == "normal"), out           # the session the notice came on, erased
        took = out["GET_HELD taken at %s (t, on)" % h]
        assert len(took) == 1 and took[0][1] == doors[0][0], out
    did = out["what the hubs did (t, hub, against, what)"]
    assert [x[1:3] for x in did if x[3].startswith("acted")] == [["H1", "M"], ["H2", "M"]], out
    return out


def case_b(restart, W=World):
    w = W()
    for h in HUBS:
        w.hub_holds_from_start(h, "M")
    w.sims["H1"].at(0.5, "A", lambda t: (w.m_acts(t, "M"), [])[1])
    for h in HUBS:
        w.sims[h].at(1.0, "A", lambda t, h=h: w.hs(h, t))
    w.sims["H1"].at(10.0, "A", lambda t: (w.m_acts(t, "X"), [])[1])          # a file at M (§5.1); no hub holds it
    if restart:
        w.sims["H2"].at(15.0, "B", lambda t: w.hub_restarts("H2", t))
    w.sims["H2"].at(20.0, "A", lambda t: w.hs("H2", t))
    w.run(30.0)
    out = w.result()
    xs = [x for x in out["notices M sent (t, hub, against, M's index, why)"] if x[2] == "X"]
    # a file came on no session: passed on to H1 and to H2 alike, on its session with each
    assert [x[:2] + [x[4]] for x in xs if x[0] < 20.0] == [[10.0, "H1", "passed on"], [10.0, "H2", "passed on"]], out
    did = out["what the hubs did (t, hub, against, what)"]
    x_first = [x for x in did if x[2] == "X" and x[0] < 20.0]
    assert [x[:2] for x in x_first] == [[10.001, "H1"], [10.001, "H2"]], out
    assert all(x[3].startswith("acted") for x in x_first), out
    late = [x for x in did if x[0] >= 20.0 and x[1] == "H2"]
    want = "acted" if restart else "dropped as a repeat"
    assert sorted(x[2] for x in late) == ["M", "X"] and all(x[3].startswith(want) for x in late), out
    assert all(t < 20.0 for t, _h in out["handshakes M started for its own notice (t, hub)"]), out
    return out


def case_c(W=World):
    w = W()
    w.hub_holds_from_start("H1", "M")
    s1 = w.sims["H1"]
    s1.at(1.0, "A", lambda t: w.hs("H1", t))
    s1.at(10.0, "A", lambda t: (w.m_acts(t, "M"), [])[1])
    s1.at(11.0, "A", lambda t: w.get_held("H1", t))
    w.run(20.0)
    out = w.result()
    did = out["what the hubs did (t, hub, against, what)"]
    assert did and all(x[1:] == ["H1", "M", "dropped as a repeat"] for x in did if x[0] >= 10.0), out
    assert [x for x in did if x[0] >= 10.0][0][0] == 10.001, out
    assert out["handshakes M started for its own notice (t, hub)"] == [[10.0, "H1"]], out
    hub = out["H1's sessions with M (index, kind, Established at, erased)"]
    new = [s for s in hub if s[2] > 10.0]
    assert len(new) == 1 and new[0][1] == "control-only", out
    took = out["GET_HELD taken at H1 (t, on)"]
    assert len(took) == 1 and took[0][1] == new[0][0], out
    return out


def case_d(W=World):
    w = W()
    w.hub_holds_from_start("H1", "M")
    w.sims["H2"].at(1.0, "A", lambda t: w.hs("H2", t))
    w.sims["H1"].at(5.0, "A", lambda t: w.hs("H1", t))

    def notice_at_the_door(t):
        H = w.sims["H1"].B
        w.hand.append(HG.given(t, "H1, to M", NOTICE, body("M"), "the session K5P §5 picks (the door)",
                               note="the notice against M, sent at its door (a stand-in)"))
        return H.send_control([(NOTICE, body("M"))], t)       # §7: at its door a hub sends the notice against that machine
    w.sims["H1"].at(6.0, "B", notice_at_the_door)
    w.run(15.0)
    out = w.result()
    door = [s for s in out["H1's sessions with M (index, kind, Established at, erased)"] if s[2] >= 5.0]
    assert len(door) == 1 and door[0][1] == "control-only" and not door[0][3], out
    sent = out["notices M sent (t, hub, against, M's index, why)"]
    # passed on to H2 and not back to H1, the hub it came from (§8.2)
    assert sent and all(x[1] == "H2" for x in sent) and sent[0][:3] == [6.001, "H2", "M"] and sent[0][4] == "passed on", out
    # a handshake with H2 at once, the first time M sends it its own notice, and none with H1
    assert out["handshakes M started for its own notice (t, hub)"] == [[6.001, "H2"]], out
    assert out["M's INITs to H1 (t)"] == [5.0], out
    did = out["what the hubs did (t, hub, against, what)"]
    assert [x for x in did if x[1] == "H1"] == [], out
    assert did[0][:3] == [6.002, "H2", "M"] and did[0][3].startswith("acted"), out
    h2 = out["H2's sessions with M (index, kind, Established at, erased)"]
    assert [s[3] for s in h2 if s[2] < 6.0] == [True], out                          # the session the notice came on
    doors2 = [s for s in h2 if s[2] > 6.0]
    assert len(doors2) == 1 and doors2[0][1] == "control-only" and not doors2[0][3], out
    return out


def cn172(W=World):
    cases = [("(a) a file at M; H1 and H2 lack the notice", case_a(W)),
             ("(b) a notice against X given to M as a file", case_b(False, W)),
             ("(b) second run: H2 restarted from an older disk at 15 s", case_b(True, W)),
             ("(c) H1 held it, M did not", case_c(W)),
             ("(d) H1 sends M the notice at its door; H2 lacks it", case_d(W))]
    hand = []
    for label, c in cases:
        hand += [OrderedDict(list(e.items()) + [("case", label.split(" ", 1)[0] + (" second run" if "second" in label else ""))])
                 for e in c.pop(HAND)]
    return OrderedDict([
        ("record", "node-door-notices"), ("rows", "CN172 (control drafts 104, 105 and 107, §7, §8.2; K5P drafts 75 and 76, §2, §5)"),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        (HG.KEY, hand),
        ("required", "(a) M sends the notice to H1 on the session it holds and starts a handshake with H1 at once; H1 acts "
                     "on it (the session it came on erased) and answers with the door; M's GET_HELD goes on that session "
                     "and is delivered. On its new session with H2 M gives the notice and starts a handshake with H2 at "
                     "once; H2 acts, erases that session, answers with the door; M's GET_HELD is delivered. No further "
                     "handshake for this reason. (b) M acts on the notice against X and passes it on to H1 and to H2 alike, "
                     "on its session with each (a file came on no session); each hub acts on it and passes it on. On the "
                     "new session M gives H2 both notices it holds, the one against X first and the one against itself "
                     "last; H2 drops each as a repeat, and in the second run acts on each. (c) H1 drops the repeat; M still "
                     "starts its one handshake with H1, answered with the door; M's GET_HELD is delivered. (d) M acts on "
                     "the notice and passes it on to H2 and not back to H1, the hub it came from (§8.2); it starts a "
                     "handshake with H2 at once and none with H1, to which it has sent nothing; H2 acts on the notice, "
                     "erases the session it came on and answers the handshake with the door"),
    ] + cases)


def main(out_dir):
    rec = HG.checked("CN172", cn172)
    with open(os.path.join(out_dir, "node-door-notices.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return [len(rec["(a) a file at M; H1 and H2 lack the notice"]["handshakes M started for its own notice (t, hub)"])]
