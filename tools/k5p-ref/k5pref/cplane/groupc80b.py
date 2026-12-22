"""Control group C (spec/k5p-control-v1.md draft 92), part 2 of job 80: the machine side. A heartbeat naming a head not
held starts the walk (C4.6), a walk's end (C4.9), HEADs naming re-roots (CN103, C4.3), a fetch that moves to the next
announcer (CN38's first part, C8.11), a machine back after a hub's rotation (C3.15), and an approver device behind the
door (CN79, C1.9). CN39 (a 300 KB re-root on a join session) is joinfetch's node-fetch-300k. Each rule is a method or a
function of its own, so a test can put a mutation in place of each."""

from ..wire import rep
from .. import stated as ST
import heapq
from collections import OrderedDict

from . import entry as E
from . import groupa78 as A
from . import nodesync as NS
from . import objects as O
from . import rerootcase as RC
from .logcase import World as LogWorld, build, LogMachine
from .state import apply_change, le
from .tier1 import H as TH
from ..scenarios import door_in_takes, door_from_hub_takes

H = bytes.hex
rec = A.rec


# ------------------------------------------------------------------------------------------------- C4.6: a heartbeat
def c4_6_heartbeat_walk():
    """§4.1 step 4: hb's branch reaches M only as the signer's heartbeat naming f3b, at the epoch M has."""
    machines = ["MACHINE ha hub e2", "MACHINE hb hub e2", "MACHINE M member e2"]
    events = ["SESSION ha M", "SESSION hb M", "RUN",
              # the signer gives f3a to ha, which passes it on; M passes it on to hb, and that frame is lost
              "PUSH ha f3a", "DELIVER f5", "LOSE f6",
              # the signer gives f3b to hb; hb's ENTRY to M is lost
              "PUSH hb f3b", "LOSE f7",
              # the signer's heartbeat, naming its head f3b, reaches M through hb
              "HEARTBEAT hb M f3b", "RUN"]
    grammar = OrderedDict(NS.GRAMMAR)
    grammar["HEARTBEAT <from> <to> <head>"] = ("the signer's heartbeat naming <head> at its epoch reaches <to> on its "
                                               "session with <from> (§4.1 step 4, §6.1); its own checks are §6.1's")
    r, site = NS._record(
        "C4.6: a heartbeat naming a head not held starts the walk (§4.1 step 4)",
        "the signer co-signed f3a (an add, given to ha) and f3b (a removal of charlie, given to hb) at the position after e2. "
        "M holds e2 and has sessions with ha and hb. ha passes f3a on and M takes it; the frames that would carry f3a to hb "
        "and f3b to M are lost, so neither branch's HEAD has been shown. Then the signer's heartbeat naming its head f3b, at "
        "epoch 4, M's own, reaches M through hb: M doesn't hold f3b, so it walks back with hb, the one that delivered it, by "
        "name. f3b's prev e2 is on M's chain: f3a and f3b are a proof, M freezes with its alarm, and sends the proof once to "
        "every session; ha and hb each keep the half they lack and freeze",
        NS.DEFS_B, machines, events,
        ["a heartbeat's epoch is its head's (the record names the head; §6.1's other fields are not this row's)",
         "the walk's first ask goes to the session the heartbeat came on (§4.1 step 4: 'with whoever delivered it')",
         "every machine's last re-root is e0"], grammar=grammar)
    log = r["log"]
    i = log.index("HEARTBEAT hb M f3b")
    assert log[i + 1:i + 3] == ["> WANT M f3b", "> SEND f8 M hb GET_ENTRIES 0 1 want=f3b"], log[i:i + 3]
    M = r["at the end"]["M"]
    assert M["frozen"] and M["proof"] == ["f3b", "f3a"] and M["head"] == "f3a" and M["carried removals"] == ["charlie"]
    assert all(r["at the end"][h]["frozen"] for h in ("ha", "hb"))
    return r


# ------------------------------------------------------------------------------------------------- C4.9: a walk's end
WALK_DEFS = ["DEF e0 - 0 birth:alpha=ka,bravo=kb,charlie=kc ok",
             "DEF e1 e0 1 bind:alpha=ka2 ok",
             "DEF e2 e1 2 remove:charlie ok",
             "DEF e3 e2 3 add:delta=kd ok",
             "DEF o1 e0 1 remove:bravo ok",
             "DEF o2 o1 2 add:xray=kx ok",
             "DEF o3 o2 3 add:yoke=ky ok",
             "DEF p4 e3 4 add:whisky=kw ok",
             "DEF p5 p4 5 add:xray=kx ok",
             "BASE m1 e1"]


def walk_machine(W, ent, log, name):
    m = LogMachine(W, ent, "e1", "e3", log)
    m.name, m.walk_ends = name, True
    return m


def c4_9_walk_end():
    g = A.gen()
    W = LogWorld(g)
    ent = build(W, {"id": "C4.9", "definitions": WALK_DEFS})
    out = OrderedDict()
    script = OrderedDict([
        ("m1", [(10, "o3"), (20, "o2")]),
        ("m2", [(30, "p5"), (629, None), (630, None)]),
        ("m3", [(40, "p5"), (50, "END")]),
    ])
    logs = OrderedDict()
    machines = OrderedDict()
    for name, steps in script.items():
        log = []
        m = walk_machine(W, ent, log, name)
        for t, what in steps:
            log.append("AT %d" % t)
            m.at(t)
            if what == "END":
                log.append("SESSION_END %s" % name)
                m.session_end()
            elif what is not None:
                log.append("DELIVER %s %s" % (name, what))
                m.deliver(what, ent[what]["se"].encode())
        logs[name] = log
        machines[name] = m
        out[name] = OrderedDict([("head", m.head), ("kept beside its chain", list(m.kept)),
                                 ("walks open", sorted(m.walk.p))])
    l1, l2, l3 = logs["m1"], logs["m2"], logs["m3"]
    assert "> WALKEND m1 (a step at or below the last re-root) dropped=o3,o2" in l1 and "> WANT m1 o1" not in l1, l1
    assert "> WANT m1 o2" in l1 and not machines["m1"].kept
    assert "> WALKEND m2 (no step for 600 s) dropped=p5" in l2, l2
    assert l2.index("> WALKEND m2 (no step for 600 s) dropped=p5") == l2.index("AT 630") + 1, l2
    assert "> WALKEND" not in "".join(l2[:l2.index("AT 630")]) and not machines["m2"].kept
    assert "> WALKEND m3 (the peer's session ended) dropped=p5" in l3 and not machines["m3"].kept
    return rec("C4.9", ["C4.9 (§4.1 'Limits on a walk'): a walk's end at the last re-root, and its entries dropped when it "
                        "ends without a proof (no step for 600 s; the peer's session ended)"],
               OrderedDict([("definitions", WALK_DEFS),
                            ("entries", OrderedDict((n, OrderedDict([("epoch", e["epoch"]), ("entry_id", H(e["id"])),
                                                                     ("signed_entry", H(e["se"].encode()))]))
                                                    for n, e in ent.items())),
                            ("machines", "m1, m2 and m3 each hold e0 to e3, their last re-root e1 (a two-token re-root, "
                                         "epoch 2); one peer gives each what the script says, at the second it says"),
                            ("script", OrderedDict((k, ["%d %s" % (t, w or "(time only)") for t, w in v])
                                                   for k, v in script.items()))]),
               "m1: o3 (epoch 4) and o2 (epoch 3) are kept and walked back for; o2's parent would be at epoch 2, the last "
               "re-root's: the walk has ended without a proof, nothing more is asked, and o3 and o2 are dropped. m2: p5's "
               "walk asks for p4 at 30 s and takes no step after: at 630 s (600 s) it has ended and p5 is dropped, not at "
               "629. m3: the peer's session ends: the walk has ended and p5 is dropped",
               readings=["a step 'lands at or below the last re-root' when the entry it would ask for is at an epoch at or "
                         "below the last re-root's: the walk ends before that ask (one below the kept entry's epoch)",
                         "the 600 s run from the walk's last step (its last ask), and end at 600 exactly"],
               logs=logs, at_the_end=out)


# ------------------------------------------------------------------------------------------------- CN103: HEADs
CN103_CASE = {"id": "CN103",
              "definitions": ["DEF e0 0 - s1 t1,t2,t3 s1,s2",
                              "DEF thief 9 t3 s1 t3,tx s1,s2",
                              "DEF r1 1 t1,t2 s1 t1,t2,t3 s1,s2",
                              "DEF r2 2 t1,t2 s1 t1,t2,t3 s1,s2 r1",
                              "DEF ghost 3 t1,t2 s1 t1,t2,t3 s1,s2",
                              "BASE m1 e0", "BASE m2 e0"],
              "events": ["m1 DELIVER thief", "m1 HEAD thief True", "m1 TICKS 86400", "PUBLISH t3@e0@t1", "m1 HUBS",
                         "m1 DELIVER thief", "m1 HEAD thief True", "m1 HEAD thief True",
                         "m2 DELIVER r1", "m2 DELIVER r2", "m2 HEAD r1 True",
                         "m2 HEAD ghost False", "m2 HEAD ghost False"]}


def cn103_heads():
    g = A.gen()
    W, objects, log, end, why = RC.run_case(g, CN103_CASE)
    trace = RC.summarise(log)
    alarms = [l for l in log if l.startswith("> ALARM")]
    assert alarms == ["> ALARM m1 held thief", "> ALARM m1 conflict thief"], alarms
    i = trace.index("HEAD m1 thief fetched")
    assert trace[i + 1].startswith("# 86400 TICK m1"), trace[i:i + 2]                  # a HEAD naming a held one: nothing
    j = trace.index("DELIVER m1 thief", i + 1)
    assert trace[j + 1:j + 4] == ["> REFUSE m1 thief", "HEAD m1 thief fetched", "> ALARM m1 conflict thief"], trace[j:]
    assert trace[j + 4] == "HEAD m1 thief fetched" and trace[j + 5] == "DELIVER m2 r1"   # the second HEAD: nothing more
    k = trace.index("HEAD m2 r1 fetched")
    assert trace[k + 1] == "HEAD m2 ghost unfetched"                                    # R1 after R2: nothing
    assert trace.count("> UNFETCHED m2 ghost") == 2 and end["m2"]["last re-root"] == "r2"
    return rec("CN103", ["CN103 (§8.1 HEAD, §4.3 'The alarm on a delivery'): HEADs naming re-roots", "C4.3 (HEAD frames)"],
               OrderedDict([("case", CN103_CASE), ("variant", W.variant), ("objects", objects)]),
               "a HEAD naming the re-root m1 holds: no alarm; dropped at its hold's end (the veto t3@e0@t1 from the hubs) "
               "and delivered again: refused, no alarm; a peer's HEAD naming it: the conflict alarm; a second such HEAD: "
               "nothing more. m2 went through r1 to r2: a HEAD naming r1, nothing. A HEAD naming a re-root nobody delivers "
               "(ghost): counted each time (UNFETCHED), no alarm",
               readings=["the rerootcase grammar (README, the re-root cases): HEAD <m> <R> <True|False> is a peer's HEAD "
                         "naming R as its last re-root, True when R's bytes are delivered on asking"],
               trace=trace, at_the_end=end, refusals=[list(w) for w in why])


# ------------------------------------------------------------------------------------------------- CN38: the next announcer
DELAY_MS = {"A": 59000, "B": 10}


def cn38_slow_announcer():
    from .negbytes import Base, big_reroot, Fetcher, PART
    B = Base(A.gen())
    big = big_reroot(B)
    eid = E.entry_id(E.SignedEntry.decode(big).body.encode())
    F = Fetcher()
    q, seq, lines = [], [0], []
    result = []

    def push(t, *ev):
        seq[0] += 1
        heapq.heappush(q, (t, seq[0], ev))

    def asked(t):
        f = F.fetching.get(eid)
        if f is None:
            return
        lines.append("%d GET_PART to %s offset %d" % (t, f["peer"], f["next"]))
        push(t + DELAY_MS[f["peer"]], "PART", f["peer"], f["next"])
        push(t + 5000, "WAIT", f["peer"], f["next"])

    lines.append("0 ENTRY_BIG from A (%d bytes)" % len(big))
    F.announce("A", eid, len(big))
    asked(0)
    push(1000, "ANNOUNCE", "B")
    while q:
        t, _s, ev = heapq.heappop(q)
        F.now = t // 1000
        if ev[0] == "ANNOUNCE":
            lines.append("%d ENTRY_BIG from %s (the same entry_id and length)" % (t, ev[1]))
            F.announce(ev[1], eid, len(big))
        elif ev[0] == "PART":
            peer, off = ev[1], ev[2]
            r = F.part(peer, eid, off, big[off:off + PART])
            lines.append("%d ENTRY_PART from %s offset %d: %s" % (t, peer, off, r))
            if r == "taken":
                asked(t)
            elif r == "entry":
                result.append((t, peer))
        elif ev[0] == "WAIT":
            f = F.fetching.get(eid)
            if f is not None and f["peer"] == ev[1] and f["next"] == ev[2]:
                lines.append("%d no part from %s at offset %d within 5 s: the next announcer" % (t, ev[1], ev[2]))
                F.change_peer(eid)
                asked(t)
    n_parts = -(-len(big) // PART)
    assert result and result[0][1] == "B" and result[0][0] < 6000, (result, lines[-5:])
    assert "5000 no part from A at offset 0 within 5 s: the next announcer" in lines and "5000 GET_PART to B offset 0" in lines
    assert sum(1 for l in lines if " ENTRY_PART from B " in l and l.endswith(": taken")) == n_parts - 1
    assert lines[-1] == "59000 ENTRY_PART from A offset 0: dropped", lines[-1]
    return rec("CN38", ["CN38's first part (§8.1 'Large entries': a fetch belongs to the entry_id; 5 s for a part; the next "
                        "announcer)", "C8.11"],
               OrderedDict([("entry", "neg-cn31's large re-root (a two-token re-root on e1, 60 more members), %d bytes, "
                                      "%d parts" % (len(big), n_parts)),
                            ("entry_id", H(eid)),
                            ("announcers", "A at 0 ms, answering each GET_PART 59 s after it; B at 1,000 ms, the same "
                                           "entry_id and length, answering each in 10 ms")]),
               "the fetch belongs to the entry_id: B is an announcer of it. A's part at offset 0 has not come 5 s after "
               "the ask, so B is asked for offset 0 and the fetch goes on with B; it completes and hashes to its entry_id. "
               "A's part, arriving at 59 s, is for nothing being fetched: dropped",
               lines=lines, fetcher_log=F.log, completed_at_ms=result[0][0])


# ------------------------------------------------------------------------------------------------- C3.15: a hub's rotation
OLD_KEY_S = 86400


class RotatedHub:
    """§3.2 (L182) for a hub: it answers an INIT addressed to its new key always, and to its old key for 86,400 s of its
    clock from when it applied its binding (at 86,400 the old keys are gone)."""

    def __init__(self, S, old=None, applied=None):
        self.S, self.old, self.applied = S, old, applied

    def answers(self, S, now):
        return S == self.S or (self.old is not None and S == self.old and now < self.applied + OLD_KEY_S)


class Away:
    """A machine back after being off: it addresses each hub with the S its state holds; when a handshake gives up it
    tries the next hub of its list; on a session it is shown the hub's head and catches up (§8.2)."""

    def __init__(self, m, hubs, order, log):
        self.m, self.hubs, self.order, self.log = m, hubs, order, log

    def next_hubs(self, failed):
        return [h for h in self.order if h not in failed]

    def back(self, now, entries, pids):
        failed, session = [], None
        for h in self.next_hubs(failed):
            S = self.m.state.machine(pids[h]).S
            ok = self.hubs[h].answers(S, now)
            self.log.append("%d INIT to %s addressed to %s: %s" % (now, h, H(S)[:16],
                                                                   "answered: a session" if ok else "no answer; it gives up"))
            if ok:
                session = h
                break
            failed.append(h)
        if session is None:
            return failed, None
        for label, se in entries:                       # §8.2: Behind, GET_ENTRIES, the hub's entries
            self.m.give_entry(se.encode(), label)
        for h in failed:
            S = self.m.state.machine(pids[h]).S
            ok = self.hubs[h].answers(S, now)
            self.log.append("%d INIT to %s addressed to %s: %s" % (now, h, H(S)[:16],
                                                                   "answered: a session" if ok else "no answer"))
        return failed, session


def hub_binding(W, prev_se, prev_st, pid, dev, S, ek):
    old = prev_st.machine(pid)
    ch = pid + le(old.counter + 1, 8) + S + ek + bytes([old.suites])
    new = apply_change(prev_st, 0x03, ch)
    body = E.Body(W.network_id, prev_se.body.epoch + 1, E.entry_id(prev_se.body.encode()), 0x03, ch, new.hash())
    bb = body.encode()
    dsig = dev.sign(b"k5r device", bb)
    se = E.SignedEntry(body, [], dsig, 1, None)
    se.cosign = W.w.hybrids["signer_active"].sign(b"k5r cosign", E.cosign_message(bb, b"", 0, dsig))
    return E.SignedEntry.decode(se.encode()), new


def c3_15_hub_rotation():
    from ..primitives import KEM_keygen
    from ..primitives.curve25519 import public_key as x25519_public
    g, W, chain, st, pids, p0_se, p0_st = A.world()
    h2 = pids["h2"]
    oldS = p0_st.machine(h2).S
    newS = x25519_public(ST.state("h2's new static X25519 secret (32 bytes)", rep(0x6C, 32)))
    new_ek, _dk = KEM_keygen(ST.state("h2's new ML-KEM seed (64 bytes)", rep(0x6D, 64)))
    b1, st1 = hub_binding(W, p0_se, p0_st, h2, W.w.hybrids["dev_hub"], newS, new_ek)
    applied = 1000
    out = OrderedDict()
    day = 86400                                         # §3.2 L182: the record's own times, apart from the hub's rule
    for label, now in (("back before the 24 hours end", applied + day - 1),
                       ("back after them", applied + day + 60)):
        log = []
        m = A.machine(W, chain, st, pids, log, "charlie")
        hubs = {"hub": RotatedHub(p0_st.machine(pids["hub"]).S), "h2": RotatedHub(newS, oldS, applied)}
        a = Away(m, hubs, ["h2", "hub"], log)
        failed, session = a.back(now, [("b1", b1)], pids)
        out[label] = OrderedDict([("at", now), ("log", log), ("gave up on", failed), ("first session", session),
                                  ("head", H(m.head_id)[:16]), ("h2's S it holds", H(m.state.machine(h2).S)[:16])])
    before, after = out["back before the 24 hours end"], out["back after them"]
    assert newS != oldS and before["first session"] == "h2" and not before["gave up on"]
    assert after["gave up on"] == ["h2"] and after["first session"] == "hub", after
    assert after["head"] == H(E.entry_id(b1.body.encode()))[:16] and after["h2's S it holds"] == H(newS)[:16]
    assert after["log"][-1].endswith("h2 addressed to %s: answered: a session" % H(newS)[:16]), after["log"]
    return rec("C3.15", ["C3.15 (§3.2 L184: a machine back after a hub's rotation catches up through another hub)"],
               OrderedDict([("world", "noderecs3.world: hubs hub and h2 at p0; charlie at p0, off"),
                            ("b1", OrderedDict([("what", "h2's binding (0x03): its counter + 1, X25519 secret 6C..., ML-KEM "
                                                         "seed 6D...; signed by h2's device key (dev_hub), co-signed"),
                                                ("signed_entry", H(b1.encode()))])),
                            ("applied at the hubs", applied),
                            ("the machine's order", "h2 first (the hub it last used), then hub")]),
               "before the 24 hours end h2 still answers its old key. After them, h2 does not answer the key the machine "
               "holds; it gives up on h2, makes a session with hub (whose key did not change), catches up to b1, and then "
               "reaches h2 at its new key",
               readings=["a handshake that 'gives up' is K5P's (its retries); here one line stands for it",
                         "only the path through another hub is shown; the relayed path is §3.2's other way and not this "
                         "record's"],
               runs=out)


# ------------------------------------------------------------------------------------------------- CN79: the door
CN79_CASE = {"id": "CN79", "definitions": ["DEF e0 0 - s1 t1,t2,t3 s1,s2", "DEF thief 9 t3 s1 t3,tx s1,s2",
                                           "BASE hub e0"], "events": []}
SUBMIT = 0x17


class DoorHub:
    """A hub with a suspended approver device at its door (§7): the notice in force against it, the GET_HELD answer, the
    veto it sends, passed on to every session but the one it came on (§8.2 L587)."""

    def __init__(self, W, m, sessions, frames):
        self.W, self.m, self.sessions, self.frames = W, m, sessions, frames

    def send(self, frm, to, name, ctype, body):
        door = "alpha (the door)"
        if to == door:
            ok = door_from_hub_takes(ctype, body)
        elif frm == door:
            ok = door_in_takes(ctype, body)
        else:
            ok = True
        self.frames.append(OrderedDict([("from", frm), ("to", to), ("frame", name), ("ctype", "0x%02X" % ctype),
                                        ("length", len(body)), ("taken", ok)]))
        return ok

    def answer_get_held(self, nonce):
        ids = [self.W.ent[n]["id"] for n in self.m.held]
        for n in self.m.held:
            self.send("hub", "alpha (the door)", "ENTRY " + n, 0x12, self.W.ent[n]["se"].encode())
        vetoes = [v for v, _by in self.m.vetoes]
        body = RC.held_end(nonce, self.m.base_id, vetoes, [], ids)
        self.send("hub", "alpha (the door)", "HELD_END", 0x2B, body)
        return body

    def take_objection(self, vb, came_on):
        before = list(self.m.vetoes)
        self.m.give_object(vb)
        if self.m.vetoes != before:
            self.pass_on(vb, came_on)

    def pass_on(self, vb, came_on):
        for s in self.sessions:
            if s != came_on:
                self.send("hub", s, "OBJECTION (the veto)", 0x1A, vb)


def cn79_approver_door():
    g = A.gen()
    W = RC.World(g, CN79_CASE)
    log, frames = [], []
    m = RC.Machine("hub", W, log)
    m.why = []
    m.deliver("thief")
    door = "alpha (the door)"
    H_ = DoorHub(W, m, [door, "bravo", "charlie", "h2"], frames)
    notice, _d = O.notice([W.K.tok["t3"]], W.nid, ST.state("the notice against alpha's notice_id (8 bytes)", rep(0x79, 8)), W.member_pid["a"], W.ent["e0"]["epoch"])
    H_.send("hub", door, "SUSPENSION (the notice against alpha, by t3)", 0x15, notice)
    nonce = ST.state("GET_HELD's nonce (8 bytes)", rep(0x4E, 8))
    assert H_.send(door, "hub", "GET_HELD", 0x25, nonce)
    he = H_.answer_get_held(RC.parse_get_held(nonce))
    vb = W.veto("t3@e0@t1")
    assert H_.send(door, "hub", "OBJECTION (alpha's veto of t3, by t1)", 0x1A, vb)
    H_.take_objection(vb, door)
    sub_taken = H_.send(door, "hub", "SUBMIT", SUBMIT, b"a SUBMIT stand-in: the door refuses it by its type")
    n_, base, vetoes, objected, held = RC.parse_held_end(he)
    assert held == [W.ent["thief"]["id"]] and n_ == nonce and base == W.base0_id
    assert [f["frame"] for f in frames[:3]] == ["SUSPENSION (the notice against alpha, by t3)", "GET_HELD", "ENTRY thief"]
    assert all(f["taken"] for f in frames if f["frame"] != "SUBMIT") and not sub_taken
    passed = [f["to"] for f in frames if f["frame"] == "OBJECTION (the veto)"]
    assert passed == ["bravo", "charlie", "h2"], passed
    assert m.vetoes == [(W.K.tok["t3"].record, W.K.tok["t1"].record)] and "> DROP hub thief" in log
    return rec("CN79", ["CN79 (§7 'One door stays open'; §4.3 'A veto is kept'): an approver device suspended at a hub",
                        "C1.9 (an approver device reaches the network through its hubs)"],
               OrderedDict([("case", CN79_CASE), ("variant", W.variant),
                            ("the hub", "holds the thief's re-root (one token, t3) and has sessions with alpha (suspended: "
                                        "the door), bravo, charlie and h2"),
                            ("notice", H(notice)), ("GET_HELD nonce", H(nonce)), ("veto", H(vb))]),
               "the hub sends alpha the notice against it; alpha's GET_HELD is answered with the held re-root and a "
               "HELD_END naming it; alpha's veto is accepted (the re-root is dropped) and passed on to every session but "
               "the one it came on; a SUBMIT on the door is dropped by its type. A data packet on the door is dropped by "
               "K5P (N57: 6/limited, a control-only session)",
               readings=["'passed on to every session of the hub' is read with §8.2 L587: every session but the one it came on",
                         "the door's frame rules are scenarios.door_in_takes / door_from_hub_takes, N57's"],
               frames=frames, held_end=H(he), hub_log=log)


# ------------------------------------------------------------------------------------------------- C3.7: gen (draft 93)
def birth(w, gen):
    """Entry 0 of inputs.json's world with its gen set: every listed token approves, the active key co-signs."""
    st = w.state0()
    st.signer_gen = gen
    body0 = E.Body(bytes(32), 0, bytes(32), E.BIRTH, st.encode(), st.hash())
    se = E.SignedEntry(body0, [], None, 1, None)
    dg = E.approval_digest(body0.encode(), E.BIRTH)
    toks = {t.record: t for t in w.tokens.values()}
    se.approvals = sorted((i, toks[k].sign_digest(dg)) for i, k in enumerate(st.admin) if k[0] in (1, 2))
    msg = E.cosign_message(body0.encode(), se.approvals_bytes(), len(se.approvals), None)
    se.cosign = w.hybrids["signer_active"].sign(b"k5r cosign", msg)
    return E.SignedEntry.decode(se.encode()), E.entry_id(body0.encode())


def judge_birth(se, nid):
    try:
        E.accept_birth(se, nid)
        return "accepted"
    except (E.Rejected, E.Malformed) as e:
        return "refused: %s" % e


def c3_7_gen():
    from .negbytes import Base
    g = A.gen()
    out = OrderedDict()
    raw = OrderedDict()
    for gen in (1, 2, 0):
        se, nid = birth(g.w, gen)
        out["entry 0 with gen %d" % gen] = judge_birth(se, nid)
        raw["entry 0 with gen %d" % gen] = H(se.encode())
    B = Base(g)
    for gen in (7, B.st1.signer_gen):
        st = B.st1.copy()
        st.signer_gen = gen
        se = B.reroot(st)
        out["a two-token re-root on e1 whose state's gen is %d (e1's is %d)" % (gen, B.st1.signer_gen)] = B.verdict(
            se.encode())[0]
        raw["re-root, gen %d" % gen] = H(se.encode())
    v = list(out.values())
    assert v[0] == "accepted" and v[1] == v[2] == "refused: entry 0's gen is not 1", v
    assert v[3] == v[4] == "accepted at once", v
    return rec("C3.7", ["C3.7 (§3.2, control draft 93: gen is 1 in entry 0; a machine judges it in entry 0 only)"],
               OrderedDict([("entries", raw)]),
               "entry 0 whose gen is not 1 is refused; a re-root's gen is compared with nothing: a re-root carrying gen 7 "
               "is applied as one carrying its base's gen", verdicts=out)


RECORDS = (c4_6_heartbeat_walk, c4_9_walk_end, cn103_heads, cn38_slow_announcer, c3_15_hub_rotation, cn79_approver_door,
           c3_7_gen)


def main(out_dir):
    import hashlib
    import json
    import os
    os.makedirs(out_dir, exist_ok=True)
    out = OrderedDict([("generated by", "tools/k5p-ref (k5pref/cplane/groupc80b.py), from spec/k5p-control-v1.md draft 92"),
                       ("what", "control group C, the machine side: job 80 part 2"),
                       ("rows", [ST.row(f) for f in RECORDS])])
    body = json.dumps(out, indent=1) + "\n"
    with open(os.path.join(out_dir, "audit80-machine.json"), "w") as f:
        f.write(body)
    return hashlib.sha256(body.encode()).hexdigest()
