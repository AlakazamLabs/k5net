"""Node-network records for k5-node's slice 2, from spec/k5p-control-v1.md alone (draft 58): (A) catching up,
§8.2's roster sync; (B) a fork, §4.1 and §4.2. Like CN136 (sitecut.py), these are the reference's own
multi-machine records: no case file exists for them.

Each machine is the log machine of part KA (logcase.LogMachine: §2.4, the walk back, §4.1's proofs, §4.2's
freeze and carried removals), with sessions and control frames between machines (§8.1: HEAD, GET_ENTRIES, ENTRY,
FORK_PROOF) and §8.2's states. Frames are numbered as they are sent (f1, f2, ...) and wait in flight until an
event delivers or loses them, so a reader can replay the order line for line. The grammar is in each record."""

import os
import json
from collections import OrderedDict

from .. import stated as ST
from . import entry as E
from .logcase import World, build, LogMachine
from .tier1 import Gen, H

MAX_COUNT = 64          # §8.1: GET_ENTRIES count ≤ 64


class NodeLog(LogMachine):
    """The KA log machine under a node: a walk step becomes a GET_ENTRIES by name to whoever delivered."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.wants = []

    def _want(self, what):
        if self.walk.ask("peer", what, 0):
            self.emit("WANT", self.name, what)
            self.wants.append(what)
        else:
            self.emit("WANTLATER", self.name, what)


class Node:
    def __init__(self, site, name, kind, start):
        self.site, self.name, self.kind = site, name, kind
        self.lm = NodeLog(site.W, site.ent, "e0", start, site.log)
        self.lm.name = name
        self.sessions = []              # in the order they came up
        self.sync = "Synced"            # §8.2: Synced, Behind, Frozen
        self.target = None              # (epoch, head name or None, sender) of the newest head seen while Behind
        self.asked = []                 # who it sent GET_ENTRIES to in this Behind
        self.proof = None               # (half a, half b) once it holds a proof that counts
        self.proof_sent = []

    @property
    def epoch(self):
        return self.site.ent[self.lm.head]["epoch"]

    def holds(self, n):
        return self.lm.holds(n) and (n in self.lm.chain or self.lm.kept.get(n) is not None or n in self.lm.kept)


class Site:
    def __init__(self, W, ent, log):
        self.W, self.ent, self.log = W, ent, log
        self.nodes = OrderedDict()
        self.flight = OrderedDict()     # fid -> (frm, to, kind, args)
        self.n = 0

    def add(self, name, kind, start):
        self.nodes[name] = Node(self, name, kind, start)

    # ---- frames
    def send(self, frm, to, kind, *args):
        self.n += 1
        fid = "f%d" % self.n
        self.flight[fid] = (frm, to, kind, args)
        self.log.append("> SEND %s %s %s %s%s" % (fid, frm, to, kind, "".join(" " + str(a) for a in args)))
        return fid

    def deliver(self, fid):
        frm, to, kind, args = self.flight.pop(fid)
        self.log.append("DELIVER %s" % fid)
        getattr(self, "on_" + kind)(self.nodes[to], frm, *args)

    def lose(self, fid):
        self.flight.pop(fid)
        self.log.append("LOSE %s" % fid)

    def run(self):
        self.log.append("RUN")
        while self.flight:
            self.deliver(next(iter(self.flight)))

    def head_args(self, x):
        return (x.epoch, x.lm.head, "frozen=%d" % (1 if x.lm.frozen else 0))

    # ---- events
    def session(self, a, b):
        """A K5P handshake between a and b: each payload carries the sender's epoch and the first 8 bytes of its head
        (§4.1 step 1); when the session is Established each sends HEAD (§8.1); a frozen machine sends its proof to
        the new session (§4.1 step 6)."""
        self.log.append("SESSION %s %s" % (a, b))
        A, B = self.nodes[a], self.nodes[b]
        A.sessions.append(b)
        B.sessions.append(a)
        for x, y in ((A, B), (B, A)):
            self.log.append("> PAYLOAD %s %s %d %s" % (x.name, y.name, x.epoch, H(self.ent[x.lm.head]["id"])[:16]))
        for x, y in ((B, A), (A, B)):
            self.on_epoch(x, y.name, y.epoch, None, "the handshake payload")
        for x, y in ((A, B), (B, A)):
            self.send(x.name, y.name, "HEAD", *self.head_args(x))
        for x, y in ((A, B), (B, A)):
            if x.proof is not None:
                self.send_proof(x, y.name)

    def push(self, hub, name):
        """The signer's new entry reaches a hub (on its session with the signer, outside this record)."""
        self.log.append("PUSH %s %s" % (hub, name))
        self.on_ENTRY(self.nodes[hub], "signer", name)

    def ticks(self, n):
        """n seconds: a session with a hub exchanges HEAD every 60 seconds (§4.1 step 1); nothing else here is timed."""
        assert n == 60
        self.log.append("TICKS 60")
        done = set()
        for x in self.nodes.values():
            for y in x.sessions:
                key = frozenset((x.name, y))
                if key in done or not (x.kind == "hub" or self.nodes[y].kind == "hub"):
                    continue
                done.add(key)
                Y = self.nodes[y]
                self.send(x.name, y, "HEAD", *self.head_args(x))
                self.send(y, x.name, "HEAD", *self.head_args(Y))

    # ---- §8.2
    def on_epoch(self, x, sender, epoch, head, what):
        """A HEAD, a handshake payload or a heartbeat showing an epoch (§8.2's second row)."""
        if x.sync == "Frozen" or epoch <= x.epoch:
            return
        hubs = [s for s in x.sessions if self.nodes[s].kind == "hub"]
        if x.sync == "Synced":
            x.sync, x.asked = "Behind", []
            self.log.append("> BEHIND %s %d (%s from %s)" % (x.name, epoch, what, sender))
            to = [sender] + [h for h in hubs if h != sender]
        else:
            to = [s for s in [sender] if s not in x.asked]          # reading: a new sender while Behind is asked too
        x.target = max(x.target or (0, None, None), (epoch, head, sender), key=lambda t: t[0])
        for s in to:
            x.asked.append(s)
            self.send(x.name, s, "GET_ENTRIES", x.epoch + 1, MAX_COUNT, "want=0")

    def on_HEAD(self, x, frm, epoch, head, frozen):
        if x.sync == "Frozen":
            if not x.lm.holds(head):
                # §4.2, §8.2 (draft 58): a frozen machine still walks back for a head it does not hold, at any epoch,
                # by name, keeping what it fetches and applying none of it
                x.lm._want(head)
                self._flush_wants(x, frm)
            return
        if epoch > x.epoch:
            self.on_epoch(x, frm, epoch, head, "a HEAD")
        elif not x.lm.holds(head):
            # §4.1 step 2: a head not held at an epoch not above its own: walk back from it, by name
            x.lm._want(head)
            self._flush_wants(x, frm)

    def heartbeat(self, frm, to, head):
        """job 80 (C4.6): the signer's heartbeat (§6.1), naming `head` at its epoch, reaches `to` on its session with
        `frm` (a hub passes it on; the heartbeat's own checks are §6.1's and outside this record)."""
        self.log.append("HEARTBEAT %s %s %s" % (frm, to, head))
        self.on_HEARTBEAT(self.nodes[to], frm, self.ent[head]["epoch"], head)

    def on_HEARTBEAT(self, x, frm, epoch, head):
        """§4.1 step 4: a heartbeat that names an entry the machine doesn't hold, at an epoch it already has, starts the
        same walk with whoever delivered it; a higher epoch is §8.2's second row (as a HEAD's)."""
        if x.sync == "Frozen":
            if not x.lm.holds(head):
                x.lm._want(head)
                self._flush_wants(x, frm)
            return
        if epoch > x.epoch:
            self.on_epoch(x, frm, epoch, head, "a heartbeat")
        elif not x.lm.holds(head):
            x.lm._want(head)
            self._flush_wants(x, frm)

    def on_GET_ENTRIES(self, x, frm, from_epoch, count, want):
        """§8.1: with want zero, the next `count` entries on its chain at from_epoch or above, in chain order; by name,
        that entry if it holds its bytes."""
        if want != "want=0":
            n = want[len("want="):]
            got = [n] if x.lm.holds(n) else []
        else:
            got = [n for n in x.lm.chain if self.ent[n]["epoch"] >= from_epoch][:count]
        self.log.append("> ANSWER %s %s %d" % (x.name, frm, len(got)))
        for n in got:
            self.send(x.name, frm, "ENTRY", n)

    def on_ENTRY(self, x, frm, name):
        if x.lm.holds(name):
            # §8.2: an entry whose entry_id it already holds is dropped before any signature is verified
            self.log.append("> DUP %s %s" % (x.name, name))
            return
        was_frozen, head0 = x.lm.frozen, x.lm.head
        x.lm.deliver(name, self.ent[name]["se"].encode())
        self._flush_wants(x, frm)
        if x.lm.frozen and not was_frozen:
            self._frozen(x, name)
        elif x.lm.head != head0:
            if x.sync == "Synced" and frm != "-":
                for s in [s for s in x.sessions if s != frm]:   # §8.2: Synced, pass it on (L585, draft 77: not back)
                    self.send(x.name, s, "ENTRY", name)
            if x.sync == "Behind" and x.target is not None and x.epoch >= x.target[0]:
                x.sync, x.target = "Synced", None
                self.log.append("> SYNCED %s %s" % (x.name, x.lm.head))
                for s in x.sessions:            # §8.2 (draft 58): then one HEAD to every session
                    self.send(x.name, s, "HEAD", *self.head_args(x))
        x.lm.state_line()

    def _flush_wants(self, x, frm):
        for w in x.lm.wants:
            self.send(x.name, frm, "GET_ENTRIES", 0, 1, "want=%s" % w)
        x.lm.wants = []

    def _frozen(self, x, last):
        """§4.2: frozen; the alarm; §4.1 step 6: the proof once to every hub and every peer it has a session with."""
        b = self.ent[last]["prev"]                      # the proof's parent B: the delivered entry's own prev
        on_chain = [o for o in x.lm.chain if self.ent[o]["prev"] == b]
        other = [o for o, st in x.lm.kept.items() if self.ent[o]["prev"] == b and st is not None and o not in x.lm.half]
        halves = (on_chain[0], other[0]) if on_chain else tuple(other[:2])
        x.proof, x.sync = self.ordered(halves), "Frozen"
        self.log.append("> ALARM %s fork %s" % (x.name, b))
        for s in x.sessions:
            self.send_proof(x, s)

    def ordered(self, halves):
        """§8.1 (draft 58): a FORK_PROOF's halves in ascending order of entry_id as byte strings."""
        return tuple(sorted(halves, key=lambda k: self.ent[k]["id"]))

    def send_proof(self, x, to):
        x.proof_sent.append(to)
        self.send(x.name, to, "FORK_PROOF", *x.proof)

    def on_FORK_PROOF(self, x, frm, a, b):
        """§8.2: FORK_PROOF, valid, at or above the last re-root: §4.2. The halves must be in ascending entry_id order
        (§8.1, draft 58). Each half is treated as an entry it is given: one it holds is dropped before any signature
        is verified (§8.2); one it lacks is judged at the parent B (§4.1) and kept if valid; with B its head, both are
        kept and its head stays at B. The removals are worked out again (§4.1 step 6, draft 58)."""
        if (a, b) != self.ordered((a, b)):
            self.log.append("> MALFORMED %s FORK_PROOF (halves not in ascending entry_id order)" % x.name)
            return
        parent = self.ent[a]["prev"]
        assert parent == self.ent[b]["prev"] and x.lm.holds(parent)
        for k in (a, b):
            if x.lm.holds(k):
                self.log.append("> DUP %s %s" % (x.name, k))
                continue
            st, ok = x.lm._validate(k, x.lm._parent_state(parent), parent)
            x.lm.kept[k] = st
            self.log.append("> KEEP %s %s" % (x.name, k))
            if ok:
                x.lm._note_removals(k)
        if x.proof is None:
            x.lm._freeze_at(parent)
            if x.lm.frozen:
                x.proof, x.sync = (a, b), "Frozen"
                self.log.append("> ALARM %s fork %s" % (x.name, parent))
                for s in x.sessions:            # §4.1 step 6 (draft 58): every session, the one it came on too
                    self.send_proof(x, s)
        x.lm.state_line()

    # ---- the end
    def carried(self, x):
        """§4.2: every member that any valid entry it holds on any branch above B removes (its own chain above B
        included): a 0x02's peer_id, a 0x04's old one."""
        if x.proof is None:
            return set()
        B = self.ent[x.proof[0]]["prev"]

        def above(k):
            while k is not None:
                if k == B:
                    return True
                k = self.ent[k]["prev"]
            return False
        held = x.lm.chain[x.lm.chain.index(B) + 1:] + [k for k, v in x.lm.kept.items()
                                                        if v is not None and k not in x.lm.half and above(k)]
        out = set()
        for k in held:
            body = self.ent[k]["se"].body
            if body.change_type in (0x02, 0x04):
                out.add(body.change[:16])
        return out

    def end(self):
        W = self.W
        out = OrderedDict()
        for n, x in self.nodes.items():
            st = x.lm.state_of[x.lm.head]
            carried = self.carried(x)
            out[n] = OrderedDict([
                ("kind", x.kind), ("head", x.lm.head), ("epoch", x.epoch), ("chain", list(x.lm.chain)),
                ("kept beside its chain", [k for k in x.lm.kept]), ("sync", x.sync), ("frozen", x.lm.frozen),
                ("alarm", "fork" if x.proof is not None else None),
                ("proof", list(x.proof) if x.proof else None), ("proof sent to", x.proof_sent),
                ("carried removals", sorted(W.names.get(p, H(p)) for p in carried)),
                ("admitted", sorted(W.names[m.peer_id] for m in st.members
                                    if W.names.get(m.peer_id) not in (None, "signer") and m.peer_id not in carried)),
                ("sessions", list(x.sessions))])
        return out


# Reference job 59: every machine is a member or hub its state names, and a rule connects the members
# that have a session, so a node that refuses a peer it never admitted can replay the record
WHO = OrderedDict([
    ("ha", "the hub of CV2's e1 (the README's e0): the hub list's first"),
    ("hb", "hub2, added to the hub list by e1 (0x05, tokA and tokB): device seed 4B..., X25519 secret 4B..., ML-KEM seed "
           "5B..., 198.19.0.2 and 2001:2:0:ffff::2, ports 5000"),
    ("M", "alpha, role 1"),
    ("P", "bravo, role 2"),
])
POLICY_NOTE = ("judged (reference job 59): M and P are alpha and bravo, members of every state of the record, and its one "
               "rule (role 1 -> any, TCP 22) connects them; ha and hb are hubs of the hub list from e1 on")

GRAMMAR = OrderedDict([
    ("DEF <name> <prev> <epoch> <change> ok", "an entry, as the log cases' DEF lines (README, 'The log format of a log case'): "
                                              "the epoch is the README's, one below the entry's own"),
    ("MACHINE <name> <hub|member> <head>", "a machine and the head it starts on; every machine's last re-root is e0"),
    ("SESSION <a> <b>", "a K5P handshake: > PAYLOAD lines (each side's epoch and the first 8 bytes of its head, §4.1 step 1), "
                        "then each side's HEAD at Established (§8.1), and a frozen side's FORK_PROOF (§4.1 step 6)"),
    ("PUSH <hub> <entry>", "the signer's new entry reaches that hub (outside this record)"),
    ("TICKS 60", "60 seconds: every session with a hub exchanges HEAD (§4.1 step 1)"),
    ("DELIVER <fid> / LOSE <fid>", "a frame in flight arrives / is lost"),
    ("RUN", "every frame in flight is delivered, oldest first, until none is left"),
    ("> SEND <fid> <from> <to> <frame> <args>", "a frame sent: HEAD <epoch> <head> frozen=<0|1>; GET_ENTRIES <from_epoch> "
                                                "<count> want=<0|name>; ENTRY <name>; FORK_PROOF <half> <half>"),
    ("> BEHIND <m> <epoch> (<what> from <sender>)", "§8.2: Synced to Behind"),
    ("> SYNCED <m> <head>", "§8.2: Behind to Synced: its head has the epoch it was shown"),
    ("> ANSWER <m> <to> <n>", "it answers GET_ENTRIES with n ENTRY frames"),
    ("> DUP <m> <entry>", "an entry it already holds: dropped before any signature is verified (§8.2)"),
    ("> ACCEPT / KEEP / WANT / REJECT / FREEZE / STATE", "the log machine's lines, as in the log cases"),
    ("> ALARM <m> fork <B>", "§4.2: the freeze's alarm, the proof's parent B"),
    ("> MALFORMED <m> FORK_PROOF (...)", "halves not in ascending entry_id order (§8.1, draft 58): dropped"),
    ("(the order of sends)", "when one step sends one frame to several peers, the sends are in the order the machine's "
                             "sessions came up, except a GET_ENTRIES on a HEAD, a handshake payload or a heartbeat showing a "
                             "higher epoch (§8.2: to that sender and to every hub), which goes first to that sender and then to "
                             "its other hub sessions in the order they came up. The order is the reference's, not a spec rule; "
                             "it fixes the frame numbers"),
])


def _record(row, what, defs, machines, events, readings, grammar=None):
    g = Gen(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "cases", "control"))
    g.run()
    W = World(g)
    case = {"id": row, "definitions": defs}
    ent = build(W, case)
    log = []
    site = Site(W, ent, log)
    for line in machines:
        _m, name, kind, head = line.split()
        site.add(name, kind, head)
    for ev in events:
        p = ev.split()
        if p[0] == "SESSION":
            site.session(p[1], p[2])
        elif p[0] == "PUSH":
            site.push(p[1], p[2])
        elif p[0] == "TICKS":
            site.ticks(int(p[1]))
        elif p[0] == "DELIVER":
            site.deliver(p[1])
        elif p[0] == "LOSE":
            site.lose(p[1])
        elif p[0] == "RUN":
            site.run()
        elif p[0] == "HEARTBEAT":
            site.heartbeat(p[1], p[2], p[3])
        else:
            raise AssertionError(ev)
    assert not site.flight, list(site.flight)
    rec = OrderedDict([
        ("row", row), ("spec", "spec/k5p-control-v1.md draft 58"), ("what", what),
        ("who", WHO), ("the access policy", POLICY_NOTE), ("grammar", grammar or GRAMMAR),
        ("readings", readings), ("definitions", defs), ("machines", machines), ("events", events),
        ("entries", OrderedDict((n, OrderedDict([("entry_id", H(e["id"])), ("epoch", e["epoch"]), ("prev", e["prev"]),
                                                 ("signed_entry", H(e["se"].encode()))])) for n, e in ent.items())),
        ("log", log), ("at the end", site.end())])
    return rec, site


DEFS_A = ["DEF e0 - 0 birth:alpha=ka,bravo=kb,charlie=kc ok",
          "DEF e1 e0 1 addhub:hub2 ok",
          "DEF e2 e1 2 add:xray=kx ok",
          "DEF e3 e2 3 add:yoke=ky ok",
          "DEF e4 e3 4 add:whisky=kw ok",
          "DEF e5 e4 5 bind:alpha=ka2 ok"]


def catch_up():
    machines = ["MACHINE ha hub e2", "MACHINE hb hub e5", "MACHINE P member e2", "MACHINE M member e1"]
    events = [
        # a handshake payload shows a higher epoch
        "SESSION P M", "RUN",
        # ha comes up; the signer's entries reach ha, which passes each on; those to M are lost
        "SESSION ha M", "RUN",
        "PUSH ha e3", "LOSE f8", "PUSH ha e4", "LOSE f9", "PUSH ha e5", "LOSE f10",
        # a HEAD on the hub session (every 60 s) shows the higher epoch
        "TICKS 60", "DELIVER f11", "DELIVER f12", "DELIVER f13",
        # ha's answer: e3, e4, e5. e3 comes; e5 overtakes e4 (out of order)
        "DELIVER f14", "DELIVER f16",
        # hb's session comes up while M is still Behind
        "SESSION hb M",
        "RUN"]
    rec, site = _record(
        "catching up (§8.2)",
        "two hubs ha and hb and two members P and M; every machine's last re-root e0. M is behind: e1, while P and ha hold e2 "
        "and hb e5. P's handshake payload shows M epoch 3 (the entry e2): M asks P and every hub it has a session with (none), "
        "and catches up. Then ha comes up; the signer's e3, e4 and e5 reach ha, which passes each on to every session, and those "
        "frames to M are lost. ha's HEAD 60 seconds later shows epoch 6: M asks ha (the sender, and its only hub). ha's answer "
        "is e3, e4, e5: e3 arrives, then e5 before e4 (out of order), and M walks back for e4 by name. hb's session comes up "
        "while M is Behind, and M asks hb too. e4 arrives and M is Synced at e5: it sends one HEAD to every session (draft 58), "
        "and P, shown epoch 6, asks M and catches up. e4 arrives twice more and e5 once more (duplicates)",
        DEFS_A, machines, events,
        ["while Behind, an entry whose prev it does not hold doesn't extend the head, so it is kept and walked back for by name "
         "(§8.2's 'entries arrive that don't extend the head: walk back (§4.1 step 3)'), with the sender that delivered it",
         "a Synced hub passes on what the signer gives it to every session (§8.2's first row)",
         "a GET_ENTRIES answered with entries it then holds is not resent: §8.2's retries (1, 2, 4 s) never fire here, because "
         "no time passes between a request and its answer except at TICKS 60, when no request is outstanding",
         "every machine's last re-root is e0, the KA world's start (CV2's e1)"])
    M = rec["at the end"]["M"]
    assert M["head"] == "e5" and M["sync"] == "Synced" and not M["frozen"]
    assert rec["at the end"]["P"]["head"] == "e5" and "> BEHIND P 6 (a HEAD from M)" in rec["log"]
    assert sum(1 for l in rec["log"] if l.startswith("> DUP M")) >= 2 and "> WANT M e4" in rec["log"]
    return rec


DEFS_B = ["DEF e0 - 0 birth:alpha=ka,bravo=kb,charlie=kc ok",
          "DEF e1 e0 1 addhub:hub2 ok",
          "DEF e2 e1 2 add:xray=kx ok",
          "DEF f3a e2 3 add:yoke=ky ok",
          "DEF f3b e2 3 remove:charlie ok",
          "DEF f4b f3b 4 add:whisky=kw ok"]


def fork():
    machines = ["MACHINE ha hub f3a", "MACHINE hb hub f4b", "MACHINE M member e2", "MACHINE P member e2"]
    events = [
        "SESSION ha M", "RUN",
        # hb's answer is f4b; M walks back for f3b, by name, to hb
        "SESSION hb M", "RUN",
        # a new session while M is frozen: the proof again
        "SESSION P M", "RUN",
        # P, frozen, is shown a head it does not hold: it walks back for it and keeps it (draft 58)
        "SESSION hb P", "RUN"]
    rec, site = _record(
        "a fork (§4.1, §4.2)",
        "the signer co-signed two bodies at the position after e2: f3a (an add, on ha's branch) and f3b (a removal of charlie), "
        "and f4b on f3b (hb's branch). M and P hold e2. ha's handshake payload shows epoch 4: M catches up to f3a. hb's shows "
        "epoch 5: M asks hb and ha. Both ends then walk back (§4.1 steps 2 and 3): hb, shown M's head f3a at epoch 4, not above "
        "its own, asks M for it by name; M, sent hb's f4b, whose parent it lacks, asks hb for f3b by name. Each gets the other "
        "branch's half and freezes, with its alarm; charlie, whom f3b removes, is on the carried-removal list of every frozen "
        "machine. Each sends FORK_PROOF, its halves in ascending entry_id order, once to every session, the one a proof came on "
        "too; a frozen machine sent one drops each half it holds (DUP). ha freezes on M's. Then P's session comes up while M is "
        "frozen, and M sends the proof to it too: P, whose head is the proof's parent e2, keeps both halves and freezes with "
        "its head at e2, and sends the proof to M. Last, hb's session with P comes up: P, frozen, is shown hb's head f4b, which "
        "it does not hold, walks back for it by name and keeps it without applying it (draft 58); each sends the other the "
        "proof, and each drops both halves",
        DEFS_B, machines, events,
        ["a handshake payload names only the first 8 bytes of the sender's head, so a frozen machine walks back for a head "
         "it lacks on a HEAD (or a heartbeat), never on a payload alone",
"a frozen machine sent a FORK_PROOF whose two halves it already holds drops each before any signature is verified "
         "(> DUP), and nothing changes (§4.1 step 6, draft 58)",
         "a FORK_PROOF whose parent B is the receiver's head: both halves are kept and its head stays at B (§4.1: 'B may be "
         "the machine's head'); on a hub that holds one half on its chain, the other is kept",
         "carried removals are counted from every valid entry held above B on any branch: f3b's removal of charlie. f4b, kept by "
         "the walk at M, is an add and removes nobody",
         "entries fetched by the walk are kept beside the chain (§4.1: held in memory, dropped only if the walk ends without a "
         "proof; here it ends with one)",
         "every machine's last re-root is e0"])
    M = rec["at the end"]["M"]
    assert M["frozen"] and M["carried removals"] == ["charlie"] and "P" in M["proof sent to"]
    assert "f4b" in rec["at the end"]["P"]["kept beside its chain"] and rec["at the end"]["P"]["head"] == "e2"
    assert sum(1 for l in rec["log"] if l.startswith("> DUP M f3")) >= 6
    assert all(rec["at the end"][h]["frozen"] for h in ("ha", "hb", "P"))
    return rec


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    for fn, f in (("node-catch-up.json", catch_up), ("node-fork.json", fork)):
        with open(os.path.join(out_dir, fn), "w") as fh:
            json.dump(ST.row(f), fh, indent=1)
            fh.write("\n")
