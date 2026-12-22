"""Five node-network records for k5-node (reference job 36), from spec/k5p-control-v1.md draft 65 alone, in the form of
the node records already in vectors/control/node: numbered frames in flight, delivered by events, each machine's lines,
and each machine's end. Every machine is one of the reference's own machines:

1. node-notice: a suspension notice across three machines (CB2): the KD machine (machine.py) at each.
2. node-pass: a pass from its holder to a target and to a machine that is not one: the KD machine.
3. node-hub-heartbeat: a hub accepting a heartbeat a member hands it, and pushing it to EVERY peer, the sender included
   (§6.1): the time machine of part KC (timecase.py).
4. node-return-path: a SUBMIT and an INVITE_SIGN through a hub, and their results' way back (§8.1, draft 62): carriage.py.
5. node-join: a join through a hub, J_HELLO to J_DONE, the hub handing its newest heartbeat on the join session at J_DONE
   (§8.1, K5P §4.9): join.py's honest exchange and a joiner's time machine.
6. node-invite-withdraw (draft 66, CN149): an issuer withdraws an invite with INVITE_END, and at once invites the same name
   under a new code: join.py's hub."""

from ..wire import rep
import json
import os
from collections import OrderedDict

from . import objects as O
from .carriage import Carriage
from .join import HubJoin, World as JoinWorld, honest_run
from .machine import Machine
from .tier1 import Gen, H
from .tier2 import World2, TOP
from .timecase import TimeMachine, build_world

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CASES = os.path.join(HERE, "cases", "control")

COMMON = OrderedDict([
    ("SESSION <a> <b>", "a session between a and b"),
    ("> SEND <fid> <from> <to> <frame> <what>", "a frame sent; it waits in flight"),
    ("DELIVER <fid>", "that frame arrives"),
    ("RUN", "every frame in flight is delivered, oldest first, until none is left"),
    ("(the order of sends)", "when one step sends one frame to several peers, the sends are in ascending order of the receiver's name, except a GET_ENTRIES on a HEAD showing a higher epoch (§8.2: to that sender and to every hub), which goes first to that sender and then to the other hubs in ascending order of name. The order is the reference's, not a spec rule; it fixes the frame numbers"),
])


class Site:
    def __init__(self):
        self.log, self.flight, self.n, self.sessions = [], OrderedDict(), 0, set()

    def session(self, a, b):
        self.sessions.add(frozenset((a, b)))
        self.log.append("SESSION %s %s" % (a, b))

    def peers(self, x):
        return sorted(next(iter(s - {x})) for s in self.sessions if x in s)

    def send(self, frm, to, frame, what, payload=None):
        self.n += 1
        fid = "f%d" % self.n
        self.flight[fid] = (frm, to, frame, what, payload)
        self.log.append("> SEND %s %s %s %s %s" % (fid, frm, to, frame, what))
        return fid

    def deliver(self, fid, handler):
        frm, to, frame, what, payload = self.flight.pop(fid)
        self.log.append("DELIVER %s" % fid)
        handler(frm, to, frame, what, payload)

    def run(self, handler):
        self.log.append("RUN")
        while self.flight:
            self.deliver(next(iter(self.flight)), handler)


def pass_on_targets(peers, came_from):
    """§8.2 (control draft 77, L585): an entry, a held re-root, a veto, a signer objection and a notice are passed on to
    every session but the one they came on (that peer holds what it sent). A FORK_PROOF (§4.1 step 6) and a hub's heartbeat
    (§6.1) go back to their sender by their own rules. In ascending order of name."""
    return sorted(p for p in peers if p != came_from)


NO_ECHO = ("ENTRY", "ENTRY_BIG", "OBJECTION", "SUSPENSION")     # §8.2 L585: what is passed on with no echo


def assert_no_echo(log, kinds=NO_ECHO):
    """§8.2 L585 (control draft 77): no machine sends a frame of these kinds back to the peer it received it from."""
    import re
    sends, got = {}, set()
    for line in log:
        m = re.match(r"> SEND (f\d+) (\S+) (\S+) (\S+) (.*)", line)
        if m:
            fid, a, b, fr, what = m.groups()
            sends[fid] = (a, b, fr, what)
            assert not (fr in kinds and (a, b, fr, what) in got), "an echo to its sender: " + line
            continue
        m = re.match(r"DELIVER (f\d+)", line)
        if m and m.group(1) in sends:
            a, b, fr, what = sends[m.group(1)]
            got.add((b, a, fr, what))


def hub_push_targets(peers, sender, role_of):
    """§6.1 L421 (control draft 73): a hub pushes each new heartbeat to every peer it has a session with, the one it came
    from too (a hand-over that §6.3 rule 7 counts), except back to a member of role 5 it came from. `role_of` gives a
    peer's role (5: the signer's machine or a spare). In ascending order of name."""
    return sorted(p for p in peers if not (p == sender and role_of(p) == 5))


def _gen():
    g = Gen(CASES)
    out = g.run()
    return g, out


# ---------------------------------------------------------------- 1. a notice across three machines (CB2)

def node_notice(g):
    W = World2(g, 1, 2)
    names = {pid: n for n, pid in W.pids.items()}
    site = Site()
    ms = {}
    for n in ("alpha", "hub", "charlie"):
        m = Machine(n, W.network_id, W.chain, W.state1, W.state0, TOP, names, site.log)
        m.my_pid = W.pids[n]
        ms[n] = m
    nb, _dg = O.notice([g.w.tokens["tokA"]], W.network_id, b"n1" + bytes(6), W.pids["bravo"], 0)
    site.session("alpha", "hub")
    site.session("hub", "charlie")

    def handler(frm, to, frame, what, payload):
        m = ms[to]
        n0 = len(site.log)
        m.give_notice(payload, frm, what)
        acted = any(l.startswith("> PASSON %s" % to) for l in site.log[n0:])
        if acted:
            for p in pass_on_targets(site.peers(to), frm):   # §7; §8.2 L585 (draft 77): not back to its sender
                site.send(to, p, "SUSPENSION", what, payload)
            if ms[to].state.hub(ms[to].my_pid) is not None:
                site.log.append("> CUT %s bravo: admit(bravo) is no; relayed traffic for bravo is dropped here (§7, CB2)" % to)
    # the admin's tool on alpha's machine: alpha takes the notice itself and sends it to every hub and peer it reaches
    site.log.append("ISSUE alpha n1 (tokA's notice against bravo)")
    ms["alpha"].give_notice(nb, "console", "n1")
    for p in site.peers("alpha"):
        site.send("alpha", p, "SUSPENSION", "n1", nb)
    site.run(handler)
    end = OrderedDict((n, OrderedDict([("bravo admitted", m.admitted(W.pids["bravo"])),
                                       ("notices in force", [m.names.get(("notice", k), "n1") for k in m.in_force])]))
                      for n, m in ms.items())
    assert all(not e["bravo admitted"] for e in end.values()), end
    assert any(l.startswith("> CUT hub bravo") for l in site.log)
    assert_no_echo(site.log)
    return OrderedDict([
        ("record", "node-notice"), ("rows", "CB2 (in part: three machines, no time)"),
        ("what", "CV2's e1 (the network of tier 2's KD cases). alpha's admin tool issues a suspension notice against bravo, "
                 "approved by tokA (one token suspends a member, §7), and sends it to the hub, the one machine alpha has a session "
                 "with. The hub acts on it and passes it on to every other session; charlie acts and passes it on; the hub cuts "
                 "bravo's relayed traffic"),
        ("grammar", OrderedDict(list(COMMON.items()) + [
            ("ISSUE <machine> <notice>", "the admin's tool on that machine: the machine takes the notice (from its console) and "
                                         "sends it to every hub and peer it has a session with"),
            ("> ACT / > PASSON / > REFUSE <machine> <notice>", "the KD machine's lines (tier 2's format)"),
            ("> CUT <hub> <member>", "a hub at which the member is no longer admitted: relayed traffic for it is dropped")])),
        ("readings", ["§8.2 L585 (control draft 77): a notice is passed on to every session but the one it came on (that "
                      "peer holds what it sent)"]),
        ("notice", OrderedDict([("n1", H(nb))])), ("log", site.log), ("at the end", end)])


# ---------------------------------------------------------------- 2. a pass

def present_to(site, holder, pass_targets, may_talk_pair):
    """§10: the holder presents a pass on the sessions it has. A pass opens no session (control §10 'a pass gives nothing
    but that'; policy §2: no session where no rule connects the two). Returns the peers it has a session
    with when it takes the file."""
    return site.peers(holder)


def node_pass(g):
    from ..policy import maytalk as MT
    from .passholder import Holder
    W = World2(g, 1, 2)
    names = {pid: n for n, pid in W.pids.items()}
    PW = MT.from_state(W.state1, names=names)
    talk = lambda a, b: MT.may_talk(PW, W.pids[a], W.pids[b])
    site = Site()
    ms = {}
    for n in ("charlie", "alpha"):
        m = Machine(n, W.network_id, W.chain, W.state1, W.state0, TOP, names, site.log)
        m.my_pid = W.pids[n]
        ms[n] = m
    head = W.chain[-1][0]
    hb = O.heartbeat(g.w.hybrids["signer_active"], W.network_id, W.state1.signer_gen, TOP, 0, head)
    mk = lambda pid_byte, targets: O.make_pass(W.state1, [g.w.tokens["tokA"], g.w.tokens["tokB"]], network_id=W.network_id,
                                               pass_id=rep(pid_byte, 8), epoch=0, head=head, holder=W.pids["bravo"],
                                               dur=3600, targets=sorted(W.pids[t] for t in targets), hb=hb)[0]
    p1, p2 = mk(0x61, ["alpha"]), mk(0x62, ["charlie"])
    # policy §2: bravo (role 2) may talk with alpha (rule1: role 1 -> any); with charlie (role 4) no rule connects it
    ok_a, why_a = talk("bravo", "alpha")
    ok_c, why_c = talk("bravo", "charlie")
    assert ok_a and not ok_c, (why_a, why_c)
    kd = Machine("bravo", W.network_id, W.chain, W.state1, W.state0, TOP, names, [])   # control draft 108: what bravo
    kd.my_pid = W.pids["bravo"]                                                          # judges its files by
    holder = Holder("bravo", W.pids["bravo"], W.network_id, site.log,
                    lambda peer, b, label: site.send("bravo", peer, "PASS", label, b), kd)
    site.session("bravo", "alpha")
    holder.session_up("alpha", W.pids["alpha"])
    site.log.append("NO SESSION bravo charlie (may_talk false: %s; policy §2: no handshake is answered)" % why_c[0])
    for label, pb, targets, what in (("p1", p1, ["alpha"], "targets alpha"), ("p2", p2, ["charlie"], "targets charlie")):
        site.log.append("FILE bravo %s (a pass for the holder bravo, %s, 3,600 s, approved by tokA and tokB)" % (label, what))
        for p in present_to(site, "bravo", targets, talk):      # a pass opens no session
            if p not in site.peers("bravo"):
                site.session("bravo", p)
                holder.session_up(p, W.pids[p])
        holder.take_file(pb, label)                             # §10, the holder's side: to its targets only, at once

    def handler(frm, to, frame, what, payload):
        ms[to].give_pass(payload, W.pids[frm], what)
    site.run(handler)
    # the negative case: charlie's machine admits nothing from bravo (policy §2's last row), and is presented nothing
    row, admit = MT.admit_at_most(PW, W.pids["charlie"], W.pids["bravo"])
    site.log.append("> ADMIT charlie bravo %s (policy §2: %s)" % (admit, row))
    end = OrderedDict([("bravo (the holder)", OrderedDict([("holds", list(holder.passes))]))] +
                      [(n, OrderedDict([("passes", [H(k) for k in m.passes])])) for n, m in ms.items()])
    sends = [l for l in site.log if l.startswith("> SEND")]
    assert frozenset(("bravo", "charlie")) not in site.sessions, "a pass opens no session the policy forbids"
    assert all(talk(*sorted(s))[0] for s in site.sessions), "every session between members is one may_talk allows"
    assert [l.split()[3:] for l in sends] == [["bravo", "alpha", "PASS", "p1"]], "targets only: p1 to alpha, p2 to no one"
    assert "> PASSED alpha p1" in site.log and not ms["charlie"].passes and not ms["alpha"].why
    assert admit == "no"
    return OrderedDict([
        ("record", "node-pass"), ("rows", "§10 (the holder's side, control draft 88); policy §2 (L45)"),
        ("what", "CV2's e1, whose one rule is role 1 -> any, TCP 22. The holder bravo (role 2) has a session with alpha (role 1): "
                 "may_talk is true. It has none with charlie (role 4): no rule connects them, so policy §2 gives no session, and "
                 "a pass opens none (plan item 249). bravo takes p1 (target alpha) and p2 (target charlie) from files and "
                 "presents each to its targets only (draft 88): p1 goes to alpha, which takes it (§10's steps 1 to 8); p2 goes "
                 "to no one, for bravo has no session with charlie. charlie is presented nothing, and admits nothing from bravo"),
        ("grammar", OrderedDict(list(COMMON.items()) + [
            ("NO SESSION <a> <b> (why)", "the two members have no session: policy §2"),
            ("FILE <holder> <pass> (...)", "the pass in a file at its holder (§5.1, §10)"),
            ("> TAKE FILE <holder> <pass> (...)", "the holder takes it, and presents it to its targets on the sessions up"),
            ("> PASSED / > REFUSE <machine> <pass>", "the KD machine's lines"),
            ("> ADMIT <machine> <peer> <yes|no> (row)", "policy §2's admit at most, for a session with that peer")])),
        ("pass", OrderedDict([("p1", H(p1)), ("p2", H(p2)), ("its heartbeat", H(hb))])), ("log", site.log),
        ("at the end", end)])


# ---------------------------------------------------------------- 3. a hub accepting a heartbeat from a member

def node_hub_heartbeat(g):
    Wk = build_world(g)
    site = Site()
    t = {}
    for n in ("ha", "M", "P"):
        x = TimeMachine(Wk["nid"], [Wk["e0_id"], Wk["e1_id"]], Wk["st1"], Wk["st0"], False, 900, 900, [])
        x.epochs = [0, 1]
        x.is_hub = n == "ha"
        x.hubs = [] if x.is_hub else ["ha"]
        t[n] = x
    hyb, gen = Wk["keys"]["s1"]
    u = O.heartbeat_unsigned(Wk["nid"], gen, 1000, 0, Wk["e1_id"])
    h1000 = u + hyb.sign(b"k5r heartbeat", u)

    def run_on(n, fn):
        x = t[n]
        k = len(x.log)
        fn(x)
        for line in x.log[k:]:
            w = line.split()
            site.log.append(" ".join(w[:2] + [n] + w[3:]) if len(w) > 2 and w[2] == "M" else line)
    site.session("ha", "P")
    site.log.append("GIVE M h1000 (from a file: M is the first to hold it)")
    run_on("M", lambda x: x.give_heartbeat(h1000, "h1000"))
    site.session("ha", "M")
    site.send("M", "ha", "HEARTBEAT", "h1000", h1000)       # a peer hands the newest it holds to each new session

    def handler(frm, to, frame, what, payload):
        before = t[to].held_hb
        run_on(to, lambda x: x.give_heartbeat(payload, what, via=frm if t[frm].is_hub else None))
        if t[to].is_hub and t[to].held_hb is not None and t[to].held_hb != before:
            for p in hub_push_targets(site.peers(to), frm, lambda x: 2):   # §6.1 L421: M and P are role 2
                site.send(to, p, "HEARTBEAT", what, payload)
    site.run(handler)
    end = OrderedDict((n, OrderedDict([("top", x.top), ("est", x.est),
                                       ("holds", "h1000" if x.held_hb == h1000 else "nothing")])) for n, x in t.items())
    sends = [l.split() for l in site.log if l.startswith("> SEND")]
    pushed_to = [w[4] for w in sends if w[3] == "ha" and w[5] == "HEARTBEAT"]
    assert pushed_to == ["M", "P"] and all(e["top"] == 1000 for e in end.values()), (pushed_to, end)
    return OrderedDict([
        ("record", "node-hub-heartbeat"), ("rows", "§6.1 (L420): hubs push each new heartbeat to every peer"),
        ("what", "KC's world (CV2's e0 and e1). A hub ha and members M and P, each the time machine of part KC, saved top and "
                 "est 900. M holds the newest heartbeat, h1000 (issued 1000), which no hub has yet. M's session with ha comes "
                 "up and M hands ha the newest it holds; ha accepts it and pushes it to EVERY peer, M included (no exception for "
                 "the sender); M refuses it as not newer, P accepts it"),
        ("grammar", OrderedDict(list(COMMON.items()) + [
            ("GIVE <machine> <heartbeat>", "the heartbeat reaches that machine other than from a hub (a file, here)"),
            ("> ACCEPT / > REFUSE <machine> <heartbeat>", "§6.2, as the time cases write them")])),
        ("heartbeats", OrderedDict([("h1000", H(h1000))])), ("log", site.log), ("at the end", end)])


# ---------------------------------------------------------------- 4. the return path of a SUBMIT and an INVITE_SIGN

def node_return_path(g):
    site = Site()
    c = {"hub": Carriage("hub", True, signer_machine="S"), "N": Carriage("N", False, hubs=["hub"])}
    for a, b in (("M", "N"), ("N", "hub"), ("hub", "S"), ("hub", "Q"), ("hub", "P")):
        site.session(a, b)
    for n, x in c.items():
        x.sessions = set(site.peers(n))
    now = {"t": 0}

    def handler(frm, to, frame, what, payload):
        if to in c:
            x = c[to]
            if frame in ("SUBMIT", "INVITE_SIGN"):
                for p in x.request(what, frm, now["t"]):
                    site.send(to, p, frame, what)
            else:
                got = x.result(what, frm, now["t"])
                if not got:
                    site.log.append("> DROP %s %s %s from %s (counted)" % (to, frame, what, frm))
                for p in got:
                    site.send(to, p, frame, what)
        elif to == "S" and frame in ("SUBMIT", "INVITE_SIGN"):
            # the signer sends its result to the peer the request came from
            site.send("S", frm, {"SUBMIT": "SUBMIT_RESULT", "INVITE_SIGN": "INVITE_SIGNED"}[frame], what)
        else:
            site.log.append("> GOT %s %s %s" % (to, frame, what))
    site.send("M", "N", "SUBMIT", "b1")                       # M has no hub session; N passes it to its hub
    site.send("Q", "hub", "INVITE_SIGN", "inv2")
    site.send("P", "hub", "SUBMIT_RESULT", "b1")              # a stray result from a member: dropped, the pair stays
    site.run(handler)
    got = [l for l in site.log if l.startswith("> GOT")]
    assert got == ["> GOT Q INVITE_SIGNED inv2", "> GOT M SUBMIT_RESULT b1"], got
    return OrderedDict([
        ("record", "node-return-path"), ("rows", "CN141 to CN143 (§8.1, draft 62)"),
        ("what", "a hub, the signer's machine S, and members M, N, Q and P. M, with no session with a hub, sends a SUBMIT of the "
                 "body b1 to N; N (no hub) passes it to its hub and remembers (b1, M); the hub passes it to S and remembers (b1, N). "
                 "Q sends the hub an INVITE_SIGN of inv2. P, a member, sends the hub a SUBMIT_RESULT for b1: dropped and counted, "
                 "and the pair stays. S answers each to the peer the request came from; each result goes back hop by hop to the "
                 "remembered peer alone"),
        ("who", OrderedDict([("hub", "the hub of CV2's e1"), ("S", "the signer's machine (signer, role 5)"),
                             ("M", "bravo, role 2"), ("N", "alpha, role 1"), ("Q", "charlie, role 4"),
                             ("P", "delta, role 2 (added by the KA world's e1: CV2's e1 and add:delta=kd)")])),
        ("the access policy", "judged (reference job 59): the machines are the members and hub of the KA world's e1 "
                              "(CV2's e1 with delta added); M and N, the one pair of members with a session, are bravo and "
                              "alpha, which its one rule (role 1 -> any, TCP 22) connects"),
        ("grammar", OrderedDict(list(COMMON.items()) + [
            ("> DROP <machine> <frame> <id> from <peer> (counted)", "a result it doesn't take, or that matches no pair"),
            ("> GOT <machine> <frame> <id>", "the result reaches the machine that asked")])),
        ("log", site.log), ("at the end", OrderedDict((n, OrderedDict([("pairs", len(x.pairs)), ("counted", x.counted)]))
                                                      for n, x in c.items()))])


# ---------------------------------------------------------------- 5. a join through a hub

from .joinfetch import JoinerNode, get_entries_body   # noqa: E402  (the joiner's fetch, control drafts 83 and 84)

ROLE_OF = {"alpha": 1, "signer": 5}                    # the members at e8 with a session with the hub (§3.3 roles)


def hand_at_done(hub_t):
    """§9.2 step 6 (control draft 86): with J_DONE the hub hands the join session the newest heartbeat it holds (None: it
    holds none, and J_DONE goes alone)."""
    return hub_t.hand()


def node_join(g, out, later=False):
    """`later`: the signer's next heartbeat (h5060) also comes after the fetch (the tests' stall)."""
    from . import entry as E
    W = JoinWorld(g, out)
    frames, _cc, _cj, add, comp = honest_run(W)
    add_id = E.entry_id(add.body.encode())
    hub_t = TimeMachine(W.nid, [W.head], W.st8, W.st8, False, 900, 900, [])
    hub_t.epochs = [0, 1]
    hub_t.is_hub = True
    hb = lambda i: (lambda u: u + g.w.hybrids["signer_active"].sign(b"k5r heartbeat", u))(
        O.heartbeat_unsigned(W.nid, W.st8.signer_gen, i, add.body.epoch, add_id))
    h5000 = hb(5000)
    # the signer's last heartbeat before the record (§5.2 L336: a running signer has signed one), naming e8
    h4940 = (lambda u: u + g.w.hybrids["signer_active"].sign(b"k5r heartbeat", u))(
        O.heartbeat_unsigned(W.nid, W.st8.signer_gen, 4940, 8, W.head))
    labels = {h4940: "h4940", h5000: "h5000"}
    hub_chain = [("e0", g.e0)] + [("e%d" % i, g.chain["e%d" % i][0]) for i in range(1, 9)]
    hub_state = {"st": W.st8, "done": False}
    site = Site()
    joiner = JoinerNode(W, comp, site.log, send=lambda fr, what, body: site.send("joiner", "hub", fr, what, body))
    who = {"J_HELLO (0x20)": ("joiner", "hub"), "JOIN_WAITING (0x1B)": ("hub", "alpha"), "JOIN_NONCE (0x1C)": ("alpha", "hub"),
           "J_NONCE (0x21)": ("hub", "joiner"), "J_REVEAL (0x22)": ("joiner", "hub"), "JOIN_REVEAL (0x1D)": ("hub", "alpha"),
           "JOIN_DECISION (0x1E)": ("alpha", "hub")}

    def hub_peers():
        """The hub's sessions, and the join session once J_DONE is sent (it carries HEARTBEAT and the fetch, K5P §4.9)."""
        return sorted(site.peers("hub") + (["joiner"] if hub_state["done"] else []))

    def handler(frm, to, frame, what, payload):
        if to == "hub" and frame == "SUBMIT":
            site.send("hub", "signer", "SUBMIT", what, payload)        # §8.1: a hub passes it to the signer's machine
        elif to == "signer" and frame == "SUBMIT":
            # the signer co-signs the add (§5.2) and sends the entry, then the result (draft 76), then its next heartbeat,
            # which names the add
            site.send("signer", "hub", "ENTRY", "add", add.encode())
            site.send("signer", "hub", "SUBMIT_RESULT", "add code=0")
            site.send("signer", "hub", "HEARTBEAT", "h5000", h5000)
        elif to == "hub" and frame == "ENTRY":
            se = E.SignedEntry.decode(payload)
            hub_state["st"] = E.accept_ordinary(hub_state["st"], W.head, 8, W.nid, se)
            hub_chain.append((what, se))
            hub_t.chain.add(add_id)
            hub_t.head = add_id
            site.log.append("> APPLY hub %s" % what)
            for p in pass_on_targets(site.peers("hub"), frm):          # §8.2 (draft 77): no echo
                site.send("hub", p, "ENTRY", what, payload)
            # §9.2 step 6: when the hub accepts the add it sends J_DONE (the add's epoch)
            hub_state["done"] = True
            site.send("hub", "joiner", "J_DONE", H(frames["J_DONE (0x23)"])[:16] + "...", frames["J_DONE (0x23)"])
            held = hand_at_done(hub_t)                                   # draft 86: with J_DONE, the newest it holds
            if held is not None:
                site.send("hub", "joiner", "HEARTBEAT", labels[held], held)
        elif to == "hub" and frame == "SUBMIT_RESULT":
            site.send("hub", "alpha", "SUBMIT_RESULT", what)            # to the remembered peer (§8.1)
        elif to == "hub" and frame == "HEARTBEAT":
            before = hub_t.held_hb
            k0 = len(hub_t.log)
            hub_t.give_heartbeat(payload, what)
            site.log += [l.replace(" M ", " hub ") for l in hub_t.log[k0:]]
            if hub_t.held_hb is not None and hub_t.held_hb != before:     # §6.1 L421 (draft 73): to every peer
                for p in hub_push_targets(hub_peers(), frm, lambda x: ROLE_OF.get(x, 0)):
                    site.send("hub", p, "HEARTBEAT", what, payload)
        elif to == "hub" and frame == "GET_ENTRIES":
            f, count = int.from_bytes(payload[:8], "little"), int.from_bytes(payload[8:10], "little")
            n = 0
            for name, se in hub_chain:                                # §8.1: the next count entries of epoch ≥ from_epoch
                if se.body.epoch >= f and n < count:
                    n += 1
                    site.send("hub", "joiner", "ENTRY", name, se.encode())
        elif to == "joiner" and frame == "J_DONE":
            joiner.on_done(int.from_bytes(payload, "little"))
        elif to == "joiner" and frame == "HEARTBEAT":
            joiner.on_heartbeat(payload, what)
        elif to == "joiner" and frame == "ENTRY":
            joiner.on_entry(what, E.SignedEntry.decode(payload))

    site.session("hub", "alpha")
    site.session("hub", "signer")
    k0 = len(hub_t.log)
    hub_t.give_heartbeat(h4940, "h4940")
    assert hub_t.log[k0:] == ["> ACCEPT M h4940"]
    site.log.append("HELD hub h4940 (the signer's last heartbeat before this record: issued 4940, naming e8)")
    site.log.append("JOIN joiner hub (the join session, K5P §4.9)")
    for k, b in frames.items():
        if k.startswith("J_DONE"):
            continue
        frm, to = who[k]
        fid = site.send(frm, to, k.split()[0], H(b)[:16] + "...", b)
        site.deliver(fid, handler)
    # §9.2 step 6: alpha (the CLI) builds the add from its invite and the record it checked; R tokens approve it; it goes to
    # the signer by SUBMIT, through the hub
    site.send("alpha", "hub", "SUBMIT", "add", add.encode())
    site.run(handler)
    if later:
        h5060 = hb(5060)
        site.log.append("LATER the signer's next heartbeat, h5060")
        site.send("signer", "hub", "HEARTBEAT", "h5060", h5060)
        site.run(handler)
    accepts = [i for i, l in enumerate(site.log) if l.startswith("> ACCEPT joiner")]
    assert "> APPLY joiner add" in site.log, "the joiner fetched the whole log"
    last_entry = max(i for i, l in enumerate(site.log) if l == "> APPLY joiner add")
    assert accepts and accepts[0] > last_entry, "the first heartbeat is taken only after the whole log (step 7)"
    assert joiner.result and all(joiner.result.values()) and joiner.tm.top >= 5000
    assert_no_echo(site.log)
    sends = {l.split()[2]: l for l in site.log if l.startswith("> SEND")}
    to_alpha = [f for f, l in sends.items() if l.endswith(" hub alpha HEARTBEAT h5000")]
    assert len(to_alpha) == 1 and "DELIVER " + to_alpha[0] in site.log, "h5000 is pushed to alpha too (§6.1 L421)"
    assert not any(l.endswith(" hub signer HEARTBEAT h5000") for l in sends.values())
    # draft 86 (CN159): with J_DONE, the heartbeat the hub holds; none on the join session before J_DONE
    jd = next(i for i, l in enumerate(site.log) if l.startswith("> SEND") and " hub joiner J_DONE " in l)
    assert site.log[jd + 1].endswith(" hub joiner HEARTBEAT h4940"), "with J_DONE the hub hands the heartbeat it holds"
    assert not any(" hub joiner HEARTBEAT " in l for l in site.log[:jd])
    if not later:
        assert not joiner.tm.joined and joiner.tm.top == joiner.tm.est == 5000
    return OrderedDict([
        ("record", "node-join"), ("rows", "§9.2 (steps 6 and 7, L660), K5P §4.9, §6.1 (L421), §8.2 (L585)"),
        ("what", "CV8's world (the network at e8, the invite inv1 by alpha). The hub has sessions with alpha and with the "
                 "signer's machine, and holds h4940, the signer's last heartbeat before the record (naming e8). The joiner's join through the hub, J_HELLO to JOIN_DECISION (join.py's honest exchange, the "
                 "frames on both legs). Alpha submits the add entry through the hub; the signer co-signs it and sends the hub "
                 "the entry, the result, and its next heartbeat h5000, which names the add. The hub applies the add, passes it "
                 "on to every session but the signer's (draft 77) and sends J_DONE, and with it h4940, the heartbeat it holds "
                 "(draft 86); it accepts h5000 and pushes it to every "
                 "peer but the signer's machine it came from, alpha and the join session (draft 73). The joiner fetches the "
                 "whole log from entry 0 (§9.2 step 7: GET_ENTRIES on the join session, as draft 83 says), keeping the newest "
                 "heartbeat that comes meanwhile (h4940, then h5000), since it has no state to judge it under; it applies e0 to e8 and the add entry, checks step 7, "
                 "and then takes h5000, its first heartbeat: top and est from it (§6.3 rule 3)"),
        ("grammar", OrderedDict(list(COMMON.items()) + [
            ("JOIN <joiner> <hub>", "the join session"),
            ("HELD <hub> <heartbeat>", "the heartbeat the hub holds as the record begins"),
            ("> APPLY hub add", "the hub applies the add entry (§2.4)"),
            ("> ACCEPT hub <heartbeat>", "§6.2, as the time cases write them"),
            ("> APPLY joiner <entry>", "an entry of the log it fetches, taken as the next of its chain and verified (entry 0 "
                                       "by its id, the others by §2.4)"),
            ("> STEP7 joiner passes", "§9.2 step 7's checks on the whole chain"),
            ("> HOLD joiner <heartbeat>", "a heartbeat that came before the joiner has a state: kept (the newest), judged once "
                                          "the log is applied"),
            ("> ACCEPT joiner <heartbeat>", "§6.3 rule 3: a joiner takes both from it"),
            ("(the hub's order)", "on applying the add, the hub passes it on first and then sends J_DONE; the join session "
                                  "carries no ENTRY before J_DONE (K5P §4.9), so the add is not passed on to it. The order is "
                                  "the reference's")])),
        ("readings", ["the joiner asks GET_ENTRIES from_epoch 0 with count 64 (draft 83); the log here is 10 entries, so the "
                      "add comes in the first answer and it asks no more",
                      "a heartbeat that comes on the join session while the joiner fetches is kept, the newest one, and judged "
                      "after step 7: a heartbeat is judged only under the signer key of a state (§6.2)",
                      "the signer sends its next heartbeat, naming the add, at once after the entry and the result; when it "
                      "sends it is the reference's choice"]),
        ("step 7", joiner.result),
        ("heartbeat", H(h5000)), ("log", site.log),
        ("at the end", OrderedDict([("joiner", OrderedDict([("top", joiner.tm.top), ("est", joiner.tm.est),
                                                            ("head", "add (epoch %d)" % add.body.epoch)])),
                                    ("hub", OrderedDict([("top", hub_t.top), ("head", "add (epoch %d)" % add.body.epoch)]))]))])


# ---------------------------------------------------------------- 6. an invite withdrawn, the name invited again at once

WITHDRAW_PROVISIONAL = OrderedDict([
    ("the second code", "ABCDEFGHJK0123456789 (inv2: inv1's name, role and addresses, life 600, epoch 8, nonce 82..., by alpha, "
                        "approved by tokA and co-signed by the active signer key, as inv1)"),
    ("the hub's clock", "inv1 sent at 100 s, inv2 at 110 s; the INVITE_END at 130 s and inv2 again in the next step, at "
                        "130 s; the joiner's INIT at 131 s; inv1 again at 132 s"),
])


def node_invite_withdraw(g, out):
    from .objects import invite, join_values
    from ..primitives import HASH
    W = JoinWorld(g, out)
    iid2, psk2, _ck2 = join_values(W.nid, "ABCDEFGHJK0123456789")
    inv2, _d, _r = invite(W.st8, W.w.tokens["tokA"], W.w.hybrids["signer_active"], network_id=W.nid, invite_id=iid2,
                          psk_commit=HASH(b"k5p join commit", psk2), name32=W.inv["name"], role=W.inv["role"],
                          v4=W.inv["v4"], v6=W.inv["v6"], life=600, epoch=g.chain["e8"][0].body.epoch,
                          nonce=rep(0x82, 16), issuer=W.alpha)
    hub = HubJoin(W)
    site = Site()
    site.session("hub", "alpha")
    names = {W.invite_id: "inv1", iid2: "inv2"}
    frames = OrderedDict()
    results = []

    def handler(frm, to, frame, what, payload):
        body, now = payload
        if frame == "INVITE":
            why = hub.invite(W.alpha, body, now)
        elif frame == "INVITE_END":
            why = hub.invite_end(W.alpha, body, "member")
        else:
            iv = hub.join_principal(body, W.joiner.S)
            site.log.append("> DROP hub INIT %s (no live invite with this invite_id: K5P §4.9 step 6)" % what if iv is None
                            else "> PRINCIPAL hub %s" % what)
            return
        rb = hub.out[-1][2]
        code = rb[8]
        results.append((what, code))
        frames["%d. INVITE_RESULT %s %d" % (len(frames) + 1, what, code)] = rb
        site.log.append("> HUB %s" % why)
        site.deliver(site.send("hub", "alpha", "INVITE_RESULT", "%s %d" % (what, code), (rb, now)), lambda *a: None)

    def step(frame, what, body, now):
        frames["%d. %s %s" % (len(frames) + 1, frame, what)] = body
        site.deliver(site.send("alpha" if frame != "INIT" else "joiner", "hub", frame, what, (body, now)), handler)

    step("INVITE", "inv1", W.inv1 + W.join_psk, 100)
    step("INVITE", "inv2", inv2 + psk2, 110)                  # before the withdrawal: the name is held by inv1
    step("INVITE_END", "inv1", W.invite_id, 130)
    step("INVITE", "inv2", inv2 + psk2, 130)                  # at once: the name is free
    site.log.append("JOIN joiner hub (a join INIT naming inv1's invite_id, K5P §4.9)")
    site.deliver(site.send("joiner", "hub", "INIT", "inv1", (W.invite_id, 131)), handler)
    step("INVITE", "inv1", W.inv1 + W.join_psk, 132)          # the withdrawn invite sent again
    assert results == [("inv1", 0), ("inv2", 4), ("inv1", 7), ("inv2", 0), ("inv1", 4)], results
    assert W.inv1[137:153] in hub.ended and iid2 in hub.invites and hub.invites[iid2]["state"] == "waiting"
    return OrderedDict([
        ("record", "node-invite-withdraw"), ("rows", "CN149 (§9.1 \"Withdrawing\", §8.1, control drafts 66 and 67)"),
        ("what", "CV8's world (the network at e8; the invite inv1 by alpha, for the name delta). alpha has a member session with "
                 "the hub. alpha sends inv1 (held), then inv2 for the same name and addresses under a new code and nonce (code 4: "
                 "held by inv1). alpha withdraws inv1 with INVITE_END (code 7), and in the next step sends inv2 again (held). A "
                 "joiner that starts with inv1's code finds no invite. alpha sends inv1 again: refused"),
        ("grammar", OrderedDict(list(COMMON.items()) + [
            ("JOIN <joiner> <hub>", "a join INIT to the hub (K5P §4.9)"),
            ("> HUB <reason>: INVITE_RESULT <code>", "the hub's decision on an INVITE or an INVITE_END (§9.1)"),
            ("> DROP hub INIT <invite> (...)", "the join INIT names no live invite: dropped (K5P §4.9 step 6)")])),
        ("provisional", WITHDRAW_PROVISIONAL),
        ("both orders", "CN149 (draft 67): inv1 sent again after inv2 is held fits code 4 (its name is held by inv2) and "
                        "code 5 (its nonce is remembered), and §9.1's lowest-code rule answers 4, as here; sent again before "
                        "inv2 is held, 5 (tests/test_invite_end.py)"),
        ("frames", OrderedDict((k, H(v)) for k, v in frames.items())),
        ("log", site.log),
        ("at the end", OrderedDict([("hub", OrderedDict([
            ("live invites", OrderedDict((names[k], OrderedDict([("state", v["state"]), ("ends at", v["ends_at"])]))
                                         for k, v in hub.invites.items() if v["state"] != "ended")),
            ("ended nonces", [H(n) for n in hub.ended]), ("counted", hub.counted)]))]))])


def all_records():
    g, out = _gen()
    return OrderedDict([("node-notice", node_notice(g)), ("node-pass", node_pass(g)),
                        ("node-hub-heartbeat", node_hub_heartbeat(g)), ("node-return-path", node_return_path(g)),
                        ("node-join", node_join(g, out)), ("node-invite-withdraw", node_invite_withdraw(g, out))])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    for name, rec in all_records().items():
        with open(os.path.join(out_dir, name + ".json"), "w") as f:
            json.dump(rec, f, indent=1)
            f.write("\n")
