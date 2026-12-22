"""Control drafts 123 and 125, row CN180: a frozen machine restarts (§4.2, "A freeze is saved"), on the tier-2 log machine
(machine.Machine: §2.4, §4.1's proofs, §4.2's freeze and carried removals, §4.3's re-roots) under a node that saves
what §4.2 says and starts again from it.

Member M (alpha) holds the reference's CV2 chain up to e5 (E5, epoch 5) and has a session with ha, the hub of E5's state. Hub ha hands M a
FORK_PROOF whose two halves are co-signed bodies on E5 at epoch 6: F1 removes charlie2 (0x02, by tokA: D is 1) and
F2 sets the leases (0x07, by tokA and tokB). M is frozen on E5. M restarts from what it saved. Then a new session with
ha comes up; CV2's e6 (O: access rules, by tokB and tokC), an ordinary entry that extends E5 and is valid in every
step, is given to M; and a re-root RR on E5 (epoch 7, time 10,000, base_epoch 0, by tokA and tokB, co-signed by the
active key, its state E5's with charlie2 removed) is given to M. Then M restarts again."""

import json
import os
from collections import OrderedDict

from . import entry as E
from .machine import Machine
from .state import apply_change, encode_leases
from .tier1 import Gen, H, sign_entry

TOP = 9000


def cases_dir():
    return os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "cases", "control")


class World:
    def __init__(self):
        g = Gen(cases_dir())
        g.run()
        self.g, w = g, g.w
        self.nid = g.network_id
        ses = [g.e0] + [g.chain["e%d" % i][0] for i in range(1, 6)]
        self.chain = [(E.entry_id(s.body.encode()), s.body.epoch, s.body.prev) for s in ses]
        self.e5 = g.chain["e5"][0]
        self.st5 = g.chain["e5"][1]
        self.e5_id = self.chain[-1][0]
        self.pids = g.pids
        self.charlie2 = g.pids["charlie2"]
        assert self.st5.member(self.charlie2) is not None
        assert len(self.st5.hubs) == 1 and self.st5.member(g.pids["alpha"]) is not None     # ha; M is alpha
        self.names = {v: k for k, v in g.pids.items()}
        self.objs = OrderedDict()
        self.objs["F1"] = self.ordinary(0x02, self.charlie2, ["tokA"])        # D = 1: exactly one token
        leases = list(self.st5.leases)
        leases[3] = 1200
        self.objs["F2"] = self.ordinary(0x07, encode_leases(leases), ["tokA", "tokB"])
        self.objs["O"] = g.chain["e6"][0].encode()
        assert E.SignedEntry.decode(self.objs["O"]).body.prev == self.e5_id
        st_rr = apply_change(self.st5, 0x02, self.charlie2)
        rr = E.Reroot(0, 10000, 0, st_rr)
        body = E.Body(self.nid, 7, self.e5_id, E.REROOT, rr.encode(), st_rr.hash())
        se, _rec = sign_entry(w, self.st5, body, ["tokA", "tokB"])
        self.objs["RR"] = se.encode()

    def ordinary(self, ct, change, toks):
        new = apply_change(self.st5, ct, change)
        body = E.Body(self.nid, 6, self.e5_id, ct, change, new.hash())
        se, _rec = sign_entry(self.g.w, self.st5, body, toks)
        return se.encode()

    def id_of(self, name):
        return E.entry_id(E.SignedEntry.decode(self.objs[name]).body.encode())

    def record_of(self, name):
        se = E.SignedEntry.decode(self.objs[name])
        r = OrderedDict([("kind", "re-root" if se.body.change_type == E.REROOT else "ordinary entry"),
                         ("epoch", se.body.epoch), ("prev", H(se.body.prev)), ("change_type", "%#04x" % se.body.change_type),
                         ("entry_id", H(E.entry_id(se.body.encode())))])
        if se.body.change_type == E.REROOT:
            rr = E.Reroot.decode(se.body.change)
            r["time"], r["base_epoch"] = rr.time, rr.base_epoch
        r["signed_entry"] = H(self.objs[name])
        return r


class NotStarted(Exception):
    """§4.2: a saved log that does not replay to the freeze it records is not started from."""


class Node:
    """M: the log machine, what it has saved (its disk), its sessions, and the frames it sends."""

    SAVES_FREEZE = True           # the mutants of the row's last sentence turn one of these off
    SAVES_ENTRIES = True

    def __init__(self, W, log):
        self.W, self.log = W, log
        self.disk = OrderedDict([("chain", list(W.chain)), ("state", W.st5), ("base", W.g.state0), ("reroot epoch", 0),
                                 ("freeze", None), ("kept above B", [])])
        self.saved_at_freeze = None
        self.m = self._machine()
        self.sessions = ["ha"]
        self.sent = []                 # (t, to, frame, args)
        self.halves = None             # the proof it holds (in memory; restored from its disk at a restart)
        self.t = 0

    def _machine(self):
        m = Machine("M", self.W.nid, self.disk["chain"], self.disk["state"], self.disk["base"], TOP, self.W.names, self.log)
        m.reroot_epoch = self.disk["reroot epoch"]
        for n in self.W.objs:
            m.label_of[self.W.id_of(n)] = n
        m.label_of[self.W.e5_id] = "E5"
        return m

    def emit(self, line):
        self.log.append(line)

    def send(self, to, frame, *args):
        self.sent.append((self.t, to, frame, list(args)))
        self.emit("> SEND M %s %s%s" % (to, frame, "".join(" " + a for a in args)))

    def proof(self):
        """§8.1 (draft 58): the halves in ascending order of entry_id as byte strings."""
        return sorted(self.halves, key=self.W.id_of) if self.halves else None

    # ---- events
    def fork_proof(self, a, b, frm):
        """§8.2: a FORK_PROOF, valid, at or above the last re-root: §4.2. Both halves are bodies on M's head E5: both kept,
        neither accepted, and M freezes with its head at E5 (§4.1: 'B may be the receiver's head')."""
        self.emit("DELIVER M FORK_PROOF %s %s (from %s)" % (a, b, frm))
        m = self.m
        for n in (a, b):
            why = m._keep(E.SignedEntry.decode(self.W.objs[n]), n)
            assert why is None, why
        assert not m.frozen
        m.frozen = True
        self.halves = [a, b]
        m.emit("FREEZE", "E5")
        # §4.2 (draft 123): saved together with the proof and every entry it keeps above B, before it acts on it
        self.save_freeze([a, b])
        self.emit("> ALARM M fork (a proof on E5)")
        for s in self.sessions:                       # §4.1 step 6: once to every session, the one it came on too
            self.send(s, "FORK_PROOF", *self.proof())

    def save_freeze(self, proof):
        kept = [self.W.id_of(n) for n in self.W.objs if self.W.id_of(n) in self.m.held_beside]
        self.disk["freeze"] = OrderedDict([("B", self.W.e5_id), ("proof", list(proof))]) if self.SAVES_FREEZE else None
        self.disk["kept above B"] = [self.m.label_of[i] for i in kept] if self.SAVES_ENTRIES else []
        self.saved_at_freeze = OrderedDict([("freeze", OrderedDict([("B", "E5"), ("proof", list(proof))]) if self.SAVES_FREEZE
                                             else None), ("kept above B", list(self.disk["kept above B"]))])
        self.emit("> SAVE M %s" % " ".join(
            (["freeze on E5, proof %s" % ",".join(proof)] if self.SAVES_FREEZE else [])
            + (["kept above E5: %s" % ",".join(self.disk["kept above B"])] if self.SAVES_ENTRIES else [])))

    def restart(self):
        """What is on disk comes back; what was in memory only is lost. The saved entries above B are judged again from
        the saved head, and the result must be the freeze the disk records, or the machine does not start."""
        self.emit("RESTART M")
        self.m = self._machine()
        self.sessions = []
        self.halves = None
        m = self.m
        for n in self.disk["kept above B"]:
            why = m._keep(E.SignedEntry.decode(self.W.objs[n]), n)
            assert why is None, why
        fz = self.disk["freeze"]
        if fz is not None:
            on_b = [i for i, (se, _st, ep) in m.held_beside.items() if se.body.prev == fz["B"] and ep is not None]
            if not (fz["B"] == m.head_id and set(self.W.id_of(n) for n in fz["proof"]) <= set(on_b) and len(on_b) >= 2):
                self.emit("> NOTSTARTED M (the saved log does not replay to the freeze it records)")
                raise NotStarted()
            self.halves = list(fz["proof"])
            m.frozen = True
            self.emit("> FROZEN M E5 (as saved, §4.2)")
            self.emit("> ALARM M fork (a proof on E5)")

    def session(self, peer):
        """A session comes up: M sends HEAD (§8.1) and, frozen, the proof (§4.1 step 6)."""
        self.emit("SESSION M %s" % peer)
        self.sessions.append(peer)
        self.send(peer, "HEAD", "5", "E5", "frozen=%d" % (1 if self.m.frozen else 0))
        if self.m.frozen and self.halves:
            self.send(peer, "FORK_PROOF", *self.proof())

    def give(self, name):
        self.emit("GIVE M %s" % name)
        self.m.give_entry(self.W.objs[name], name)
        se = E.SignedEntry.decode(self.W.objs[name])
        if se.body.change_type == E.REROOT and self.m.head_id == self.W.id_of(name):
            self.save_reroot(name, se)

    SAVES_REROOT_ENDS_FREEZE = True

    def save_reroot(self, name, se):
        """§2.4: the re-root and the new head saved; §4.3, §4.2: it closes every entry kept beside the chain and ends the
        freeze, so what is saved holds no freeze and nothing kept above B."""
        ids = [c[0] for c in self.disk["chain"]]
        self.disk["chain"] = self.disk["chain"][:ids.index(se.body.prev) + 1] + [(self.W.id_of(name), se.body.epoch, se.body.prev)]
        self.disk["state"], self.disk["base"], self.disk["reroot epoch"] = self.m.state, self.m.base, se.body.epoch
        if self.SAVES_REROOT_ENDS_FREEZE:
            self.disk["freeze"], self.disk["kept above B"] = None, []
        self.emit("> SAVE M head %s (a re-root: no freeze, nothing kept above B)" % name)

    def status(self):
        m = self.m
        return OrderedDict([
            ("head", m.label_of.get(m.head_id, H(m.head_id))), ("frozen", m.frozen),
            ("alarm", "fork (a proof on E5)" if m.frozen else None),
            ("working state hash", H(m.state.hash())),
            ("carried removals", sorted(self.W.names.get(p, H(p)) for p in m.carried)),
            ("kept beside the chain", sorted(m.label_of.get(i, H(i)) for i in m.held_beside))])


def run(W, node_cls=Node):
    log = []
    n = node_cls(W, log)
    trace = []
    whys = []                          # every refusal's reason, step by step (a restart makes a new machine)

    def step(t, what, fn):
        n.t = t
        a = len(log)
        fn()
        whys.extend((log[i], r) for i, _o, r in n.m.why if i >= a)
        trace.append(OrderedDict([("t", t), ("event", what), ("lines", log[a:]), ("status", n.status())]))
    step(0, "ha hands M a FORK_PROOF of F1 and F2", lambda: n.fork_proof("F1", "F2", "ha"))
    step(1, "M restarts from what it saved", n.restart)
    step(2, "a new session with ha comes up", lambda: n.session("ha"))
    step(3, "O (CV2's e6, extending E5) is given to M", lambda: n.give("O"))
    step(4, "the re-root RR is given to M", lambda: n.give("RR"))
    step(5, "M restarts again", n.restart)
    return OrderedDict([("trace", trace), ("frames sent (t, to, frame, args)", [list(s) for s in n.sent]),
                        ("saved at the freeze", n.saved_at_freeze),
                        ("why (not part of the log)", [OrderedDict([("line", ln), ("reason", r)]) for ln, r in whys])])


def check(x, W):
    tr = {r["t"]: r for r in x["trace"]}
    before, after = tr[0]["status"], tr[1]["status"]
    assert before["frozen"] and before["head"] == "E5" and before["alarm"], x
    assert before["carried removals"] == sorted(["charlie2"] + [W.names[p] for p in W.st5.removed]), x
    assert W.charlie2 not in W.st5.removed, x
    assert tr[0]["lines"][-1] == "> SEND M ha FORK_PROOF %s" % " ".join(sorted(["F1", "F2"], key=W.id_of)), x
    i_save = [i for i, ln in enumerate(tr[0]["lines"]) if ln.startswith("> SAVE M")][0]
    i_act = [i for i, ln in enumerate(tr[0]["lines"]) if ln.startswith("> ALARM") or ln.startswith("> SEND")][0]
    assert i_save < i_act, x                                         # saved before it acts on the freeze
    # after the restart: frozen on E5, the same working state and carried removals, the alarm shown
    assert after["frozen"] and after["head"] == "E5" and after["alarm"], x
    for k in ("working state hash", "carried removals", "kept beside the chain"):
        assert after[k] == before[k], (k, x)
    # the new session: HEAD frozen=1, then the proof (§4.1 step 6)
    assert [s[1:3] for s in x["frames sent (t, to, frame, args)"] if s[0] == 2] == [["ha", "HEAD"], ["ha", "FORK_PROOF"]], x
    # control draft 127: O is not applied and not kept: a third body for the position after E5 (§4.1, at most two)
    o = tr[3]
    assert o["lines"] == ["GIVE M O", "> REFUSE M O"] and o["status"]["head"] == "E5", x
    assert o["status"]["kept beside the chain"] == ["F1", "F2"] and o["status"]["frozen"], x
    assert [w["reason"] for w in x["why (not part of the log)"] if w["line"] == "> REFUSE M O"] == [
        "§4.2: frozen; not kept: 2 bodies already for that position (§4.1)"], x
    # the re-root is applied and ends the freeze
    r = tr[4]
    assert "> APPLY M RR" in r["lines"] and r["status"]["head"] == "RR" and not r["status"]["frozen"], x
    assert r["status"]["kept beside the chain"] == [] and r["status"]["alarm"] is None, x
    # draft 125, §4.2: the alarm goes with the freeze, and a restart after that shows none
    r5 = tr[5]
    assert r5["lines"] == ["RESTART M"], x
    assert r5["status"]["head"] == "RR" and not r5["status"]["frozen"] and r5["status"]["alarm"] is None, x
    assert r5["status"]["kept beside the chain"] == [] and "charlie2" in r5["status"]["carried removals"], x

REQUIRED = (
    "after the restart M is frozen on E5 with the same working state and carried removals as before it, and its status "
    "shows the alarm; it sends the proof to the new session (§4.1 step 6); the ordinary entry is not applied, and it is not "
    "kept: it is a third body for the position after E5, and a machine keeps at most two (§4.1, \"Limits on what is "
    "kept\"); the re-root is applied and ends the freeze, and the alarm goes: M's status shows none after it, nor after "
    "another restart. A machine that saved the two entries and not the freeze, or the freeze and not the entries, does none of this: the first "
    "applies the ordinary entry, the second cannot start")

READINGS = [
    "What M saves at the freeze (§4.2, draft 123), before it acts on it (the alarm, the proof sent on): that it is "
    "frozen and on which B (E5), the proof (F1 and F2), and every entry it keeps above B (here F1 and F2: nothing else "
    "is kept). Its chain and head were saved as each entry was accepted (§2.4). The log line SAVE M says what is saved",
    "The restart: M's memory is lost (its sessions too) and it starts from its disk: the chain to E5, then each entry "
    "saved above B judged again from E5 and kept beside the chain (§2.4, §4.1), then the saved freeze checked against "
    "them: B is the head and the proof's two halves are kept there. If not, M does not start (NOTSTARTED); if so, it is "
    "frozen as it was (FROZEN) and its status shows the alarm",
    "The working state compared before and after the restart is the state at M's head E5 (its hash), with the carried "
    "removals (bravo and charlie, removed on the chain, and charlie2, by F1: §4.2) and the entries kept beside the chain",
    "At the re-root M saves its new head (§2.4) and, the freeze being over (§4.3 closes every entry kept beside the "
    "chain), no freeze and nothing kept above B (SAVE M head RR). The second restart starts from that: head RR, its "
    "state the base (re-root epoch 7), not frozen and no alarm (§4.2, draft 125)",
    "The ordinary entry is CV2's e6 (O): a third body on E5, not one of the proof's halves. Frozen, M would keep it "
    "beside the chain (§4.2), but F1 and F2 are already two bodies for the position after E5, and a machine keeps at "
    "most two (§4.1, control draft 127): it is refused and dropped, and what is kept stays [F1, F2]",
    "RR's state is E5's with charlie2 removed, so it holds the carried removal (§4.3); it is applied at once (two "
    "tokens) and closes every entry kept beside the chain, which ends the freeze (§4.3)",
    "Frames are listed as sent (t, to, frame, args); FORK_PROOF names its halves in ascending entry_id order (§8.1). "
    "The session with ha is up before the case; its sessions are in memory, so after the restart M holds "
    "none until the new session with ha comes up, and the proof goes to that session. M is alpha, a member of E5's state; "
    "ha is that state's one hub",
    "The log is the tier-2 machine's lines (KEPT, FREEZE, ACCEPT, APPLY, REFUSE) with the node's own: DELIVER, SAVE, "
    "ALARM, RESTART, FROZEN, NOTSTARTED, SESSION, SEND, GIVE",
]


def cn180():
    W = World()
    x = run(W)
    check(x, W)
    return OrderedDict([
        ("record", "node-frozen-restart"),
        ("rows", "CN180 (control drafts 123, 125 and 127, §4.2: a freeze is saved; §4.1 step 6; §4.3)"),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", REQUIRED),
        ("readings", READINGS),
        ("network_id", H(W.nid)),
        ("M's chain (E0 to E5 entry_ids)", [H(i) for i, _e, _p in W.chain]),
        ("M", OrderedDict([("is", "alpha"), ("peer_id", H(W.pids["alpha"]))])),
        ("ha (E5's hub)", H(W.st5.hubs[0].peer_id)),
        ("charlie2's peer_id", H(W.charlie2)),
        ("objects", OrderedDict((n, W.record_of(n)) for n in W.objs)),
        ("case", x),
    ])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rec = cn180()
    with open(os.path.join(out_dir, "node-frozen-restart.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec["record"]
