"""Relay draft 18's rows EN37 (a machine that is itself suspended sends no RELAY_CLOSE) and EN38 (a new set that repeats
one id of a lane).

EN37 runs on the relay clock (relayclock.RelaySim: seconds; the hub and two peers, A and B, each with its §3 timers). A
opens at 0 s and the hub grants to both; the set's paths are Validated within that second, with traffic both ways. At 5
s a notice against A, given to A alone as a file, is in force at A: A's admit is then no for every member that is not a
hub (Control §6.4), and A is behind the door (§3). A hands the hub the notice in that step (a SUSPENSION frame, Control
§7); in (a) the hub acts on it in the same step (§7's first row: its own admit for A is no; and it erases its end of A's
session, K5P §2). In (b) that frame is lost, and B goes on needing the path: B's envelope at 6 s is forwarded by the hub
and dropped at A, B's relayed path goes to Probing in that step (its probes go the same way), and §3's third case runs.

EN38 is stepped: A's set for {A, B} at the hub, one lane, its path Validated, send_id S (42...) and recv_id R (43...).
A grant made by hand (an honest hub repeats no id, §2) arrives on A's normal session with the hub, with another set_no
whose counter is larger, and (a) send_id S and recv_id R' (63...), (b) send_id S' (62...) and recv_id R. A holds a
cookie and a small_path mark under S's name (K5P's store, as R5.2 holds them)."""

from collections import OrderedDict

from . import handgiven as HG
from . import relay as RL
from . import relayclock as RC
from . import relayvec as X
from .clock import Sim as KSim
from .wire import Drop, rep

H = bytes.hex

T_NOTICE = 5
UNTIL = 50


def en37_run(lost):
    I, R, hub, hub_addr, pa, pb, da, db = RC.world()
    sim = RC.RelaySim(hub, {I.peer_id: da, R.peer_id: db})
    RC.first_open(sim, I, R)
    pb.wanted = {(X.HUB, I.peer_id): 1}                 # B needs the path too
    events = []

    def notice(t):
        pa.admit_relayed = lambda p: "no"               # Control §6.4: no for every member that is not a hub
        frames = pa.own_notice_in_force(t) + pa.state_changed(t)     # its own state changed: §7
        sim.to_hub(I.peer_id, frames, t)
        events.append([t, "A", "the notice against A is in force at A: %d frame(s) of this file sent" % len(frames)])
        events.append([t, "A to hub", "SUSPENSION (the notice against A)" + (": lost" if lost else "")])
        if lost:
            return
        hub.peers[I.peer_id].admit = "no"
        out = hub.admit_changed(I.peer_id, t)
        for s_ in hub.peers[I.peer_id].sessions:
            s_["alive"] = False                         # K5P §2: the hub erases its end of A's session
        events.append([t, "hub", "acts on the notice: its admit for A is no; %d frame(s); its end of A's session "
                                 "erased" % len(out)])
        sim.frames(out, t)

    def b_sends(t):
        assert (X.HUB, I.peer_id) in pb.sets, "B holds no set at %d s: the hub closed it" % t
        d, _name = pb.send(X.HUB, I.peer_id, 0, b"\x06" + bytes(31))
        r = hub.receive(d, X.B_ADDR, t)
        got = None
        if r[0] == "queued":
            (_to, _addr, out, _note), = hub.flush()
            try:
                pa.receive(out, hub_addr)
                got = "taken at A"
            except Drop as e:
                got = "dropped at A: %s (%s)" % (e.step, e.reason)
        events.append([t, "B", "an envelope into the set: the hub %s; %s" % (r[0], got)])
        sim.to_probing(db, t, "what it sends, its probes among it, is dropped at A")

    sim.hand(T_NOTICE, notice)
    if lost:
        sim.hand(T_NOTICE + 1, b_sends)
    sim.run(UNTIL)
    key = (X.HUB, R.peer_id)
    closes = [e for e in sim.trace if e["frame"] == "RELAY_CLOSE"]
    return OrderedDict([
        ("events", events),
        ("RELAY_CLOSE frames (t, to, from)", [[e["t"], e["to"], e.get("from", "hub")] for e in closes]),
        ("B's RELAY_OPENs (s)", [e["t"] for e in sim.trace if e.get("from") == "B" and e["frame"] == "RELAY_OPEN"]),
        ("frames dropped at a peer", sim.dropped),
        ("A's counts", OrderedDict(pa.drops)),
        ("at the end: A's sets, paths, marks", [len(pa.sets), len(pa.paths), len(pa.marks)]),
        ("at the end: the hub holds the set", hub.set_of(I.peer_id, R.peer_id) is not None),
        ("at the end: B holds the set", (X.HUB, I.peer_id) in pb.sets),
        ("at the end: B's wait", pb.waits.get((X.HUB, I.peer_id))),
        ("frames", sim.trace), ("A's log", pa.log), ("B's log", pb.log), ("hub's log", hub.log),
    ]), key


def en37():
    a, _ = en37_run(False)
    b, _ = en37_run(True)
    # (a): exactly one RELAY_CLOSE, from the hub to B; none from A
    assert a["RELAY_CLOSE frames (t, to, from)"] == [[T_NOTICE, "B", "hub"]], a["RELAY_CLOSE frames (t, to, from)"]
    assert a["at the end: A's sets, paths, marks"] == [0, 0, 0], a
    assert not a["at the end: the hub holds the set"] and not a["at the end: B holds the set"], a
    assert a["B's RELAY_OPENs (s)"] == [], a
    # (b): the hub keeps the set; B reopens at once and 10, 20, 40 s later; each grant to A is dropped there
    first = T_NOTICE + 1
    assert b["RELAY_CLOSE frames (t, to, from)"] == [], b["RELAY_CLOSE frames (t, to, from)"]
    assert b["B's RELAY_OPENs (s)"] == [first, first + 10, first + 20, first + 40], b["B's RELAY_OPENs (s)"]
    assert [d["frame"] for d in b["frames dropped at a peer"]] == ["RELAY_GRANT"] * 4, b["frames dropped at a peer"]
    assert all(d["at"] == "A" for d in b["frames dropped at a peer"]), b
    assert b["at the end: the hub holds the set"] and b["at the end: B holds the set"], b
    assert b["at the end: B's wait"] is None, b
    assert b["at the end: A's sets, paths, marks"] == [0, 0, 0], b
    assert any("dropped at A: relay 4/2 (peer)" in e[2] for e in b["events"]), b["events"]
    return RC.rec("EN37", "A and B hold a set through the hub, Validated at both, traffic both ways; A's session with the hub is "
                          "normal and made before. At %d s a notice against A, given to A alone as a file, is in force at A. (a) "
                          "A hands the hub the notice, and the hub acts on it in that step. (b) that SUSPENSION frame is lost; B "
                          "goes on needing the path: its envelope at %d s is forwarded and dropped at A, and its relayed path "
                          "goes to Probing; to %d s" % (T_NOTICE, first, UNTIL),
                  "(a) in the step the notice is in force at A: A erases its ids and relayed paths and sends no RELAY_CLOSE; "
                  "it sends the hub the notice. In the step the hub acts on it: the hub deletes the set, RELAY_CLOSE to B, "
                  "its end of A's session erased; B erases its ids. Exactly one RELAY_CLOSE, from the hub to B. (b) the hub "
                  "still holds the set; what B sends is dropped at A; B sends RELAY_OPEN at once and 10, 20 and 40 s later; "
                  "each RELAY_GRANT that reaches A is dropped and counted, answered with nothing; the hub keeps the set and B's "
                  "wait does not begin",
                  "(a) one RELAY_CLOSE (hub to B, at %d s), none from A; A holds no set, path or mark; neither the hub nor B "
                  "holds the set. (b) no RELAY_CLOSE; B's opens at %s s; %d grants dropped at A; the hub and B hold the set; "
                  "B has no wait" % (T_NOTICE, ", ".join(map(str, b["B's RELAY_OPENs (s)"])),
                                     len(b["frames dropped at a peer"])),
                  cases=OrderedDict([("(a)", a), ("(b) the SUSPENSION frame lost", b)]))


def next_set_no(set_no):
    return set_no[:4] + (int.from_bytes(set_no[4:], "little") + 1).to_bytes(4, "little")


def en38_run(case):
    I, R, hub, hub_addr, pa, pb = X._world()
    X._open(I, R, hub, pa, pb, 1)
    key, lane = (X.HUB, R.peer_id), (X.HUB, R.peer_id, 0)
    pa.paths[lane] = "Validated"
    S, Rr = pa.sets[key]["ids"][0]
    before = list(pa.path_of[lane])
    k = KSim()
    A = k.A
    s_name = RL.source_name(X.HUB, R.peer_id, S)
    A.cookies[s_name] = (rep(0xC0, 16), 1.0)
    A.small[s_name] = 1.0
    pa.k5p = A                                  # its paths use A's cookies and marks (relay draft 20)
    new_ids = {"a": (S, rep(0x63, 8)), "b": (rep(0x62, 8), Rr)}[case]
    g = RL.f_grant(0, R.peer_id, 1, pa.sets[key]["size"], next_set_no(pa.sets[key]["set_no"]), [new_ids])
    out = pa.on_frame(X.HUB, "normal", RL.RELAY_GRANT, g, 2.0)
    after = pa.path_of[lane]
    send_name = (after[1], 0)
    drops = OrderedDict()
    for what, pid_ in (("under the dropped id", Rr if case == "a" else None), ("under the new recv_id", new_ids[1])):
        if pid_ is None:
            continue
        try:
            pa.receive(RL.envelope(pid_, b"\x06" + bytes(31)), hub_addr)
            drops[what] = "taken"
        except Drop as e:
            drops[what] = "dropped: %s (%s)" % (e.step, e.reason)
    return OrderedDict([
        ("old ids (send, recv)", [H(S), H(Rr)]), ("new ids (send, recv)", [H(new_ids[0]), H(new_ids[1])]),
        ("A sent", len(out)), ("A's set_no", H(pa.sets[key]["set_no"])), ("the grant's size", pa.sets[key]["size"]),
        ("the lane's path before (number, send name, recv name)", [before[0], H(before[1]), H(before[2])]),
        ("the lane's path after (number, send name, recv name)", [after[0], H(after[1]), H(after[2])]),
        ("its state after", pa.paths[lane]),
        ("the send name is the new send_id's", after[1] == RL.source_name(X.HUB, R.peer_id, new_ids[0])[0]),
        ("the recv name is the new recv_id's", after[2] == RL.source_name(X.HUB, R.peer_id, new_ids[1])[0]),
        ("K5P: cookie and small_path under the send name", [H(A.cookie_for(send_name, 2.0)) if A.cookie_for(send_name, 2.0)
                                                            else None, A.is_small(send_name, 2.0)]),
        ("envelopes", drops), ("A's log", pa.log)]), before, after, S


def en38():
    a, a0, a1, S = en38_run("a")
    b, b0, b1, _ = en38_run("b")
    for x, p0, p1 in ((a, a0, a1), (b, b0, b1)):
        assert x["A sent"] == 0 and p1[0] != p0[0] and x["its state after"] == "Probing", x
        assert x["the send name is the new send_id's"] and x["the recv name is the new recv_id's"], x
        assert x["envelopes"]["under the new recv_id"] == "taken", x
    assert a1[1] == a0[1] and a1[2] != a0[2], a                 # (a): the same send name, a new recv name
    assert a["envelopes"]["under the dropped id"].startswith("dropped: relay 4/2 (peer)"), a
    assert b1[1] != b0[1] and b1[2] == b0[2], b                 # (b): a new send name
    assert b["K5P: cookie and small_path under the send name"] == [None, False], b
    # (a)'s send name is S's still. Relay draft 20 (EN40 (a)): the cookie for the name is kept; the mark is forgotten with
    # the removed path, and the grant's size (1440, not below 1400) sets none
    assert a["K5P: cookie and small_path under the send name"][0] is not None, a
    assert a["K5P: cookie and small_path under the send name"][1] is False, a
    return RC.rec("EN38", "A holds a set for {A, B} at the hub, one lane, its path Validated, send_id S (42...) and recv_id R "
                          "(43...); A holds a cookie and a small_path mark under S's name. A grant made by hand arrives on A's "
                          "normal session with the hub with another set_no (counter larger) and, for that lane: (a) send_id S "
                          "and a new recv_id R' (63...); (b) a new send_id S' (62...) and recv_id R",
                  "in both: A replaces the set; the lane's path is a new path in Probing, the old one removed with its "
                  "state; its two names are those of the new ids (in (a) the name it receives under is R''s; in (b) the "
                  "name it sends under is S''s: the cookie and small_path mark held for S's name are not used for it). An "
                  "envelope that then arrives under R in (a) is dropped: it is none of A's recv_ids",
                  "(a) path %d replaced by path %d, in Probing; the send name kept (S's), the recv name R''s; the grant's "
                  "size %d: under S's name the cookie kept and no small_path mark (relay draft 20); an envelope under R "
                  "dropped, under R' taken. (b) path %d replaced by path %d, in Probing; the send name S''s, with no "
                  "cookie and no small_path mark; the recv name R's" % (a0[0], a1[0], a["the grant's size"], b0[0], b1[0]),
                  cases=OrderedDict([("(a) send_id S, recv_id R'", a), ("(b) send_id S', recv_id R", b)]))


RECORDS = (en37, en38)


def relay_draft_18():
    return OrderedDict([("what", "relay draft 18: EN37 and EN38"), ("rows", [HG.run_stating(f) for f in RECORDS])])


SETS = [("relay-draft-18", relay_draft_18)]
