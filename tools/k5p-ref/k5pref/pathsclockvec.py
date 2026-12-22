"""Clocked records of paths §4, §5 and §6 (spec/k5p-paths-v1.md): every state change at its millisecond, made by
pathsclock.Sim. Each record asserts its required result."""

from collections import OrderedDict

from . import pathsclock as C


def rec(rid, rows, what, required, sim, extra=None):
    r = OrderedDict([("record", rid), ("spec rows", rows), ("what", what), ("required", required),
                     ("clock", "whole milliseconds; the machine sends an IP packet every 100 ms while it has traffic; "
                               "the peer's packets arrive every 100 ms on a path that carries them")])
    if extra:
        r.update(extra)
    r["log"] = sim.log
    return r


def at(sim, needle):
    """The millisecond of the first log line holding `needle`."""
    for line in sim.log:
        if needle in line:
            return int(line.split()[0])
    raise AssertionError("no line with %r" % needle)


def two_paths():
    s = C.Sim()
    s.add(0, "p1", "direct", 1, 10, samples=[10, 10, 10])
    s.add(0, "p2", "relayed", 3, 40, samples=[40, 40, 40])
    return s


def failover():
    """§4's Validated -> Suspect -> Probing, §5's suspicion and commit, and the 1-second better-rank rule."""
    s = two_paths()
    down = lambda t: (s.net["p1"].update(up=False, inbound=False), s.emit(t, "NET p1 down: no response, no packet"))
    up = lambda t: (s.net["p1"].update(up=True, inbound=True), s.emit(t, "NET p1 up again"))
    s.run(0, 30000, [(2000, down), (12000, up)])
    t_req = at(s, "REQUEST p1 smallest (the path in use")
    t_sus = at(s, "STATE p1 Validated -> Suspect")
    t_dup = at(s, "DUPLICATE on p2")
    t_prb = at(s, "STATE p1 Suspect -> Probing")
    t_com = at(s, "IN USE p2 (commit")
    t_val = at(s, "STATE p1 Probing -> Validated")
    t_back = at(s, "IN USE p1 (a better path: rank 1)")
    assert t_req == 3000 and t_sus == t_req + 25 and t_dup == t_sus             # rto 25 ms (its floor)
    assert t_prb == t_sus + 1000 and t_com == t_prb                             # max(3 x 25 ms, 1 s)
    gaps = [int(l.split()[0]) for l in s.log if "REQUEST p1 smallest (Suspect" in l]
    assert all(b - a == 50 for a, b in zip(gaps, gaps[1:]))                     # rto/2 = 12 ms, at least 50 ms apart
    probes = [int(l.split()[0]) for l in s.log if "REQUEST p1 smallest (the probing schedule)" in l]
    assert probes[:4] == [t_prb + 1000, t_prb + 3000, t_prb + 7000, t_prb + 15000]
    assert t_back == t_val + 1000
    assert s.data_on(0, 2900) == ["p1"] and s.data_on(t_sus + 75, t_prb - 25) == ["p1", "p2"]
    assert s.data_on(t_prb, t_back - 1) == ["p2"] and s.data_on(t_back, 30000) == ["p1"]
    return rec("c1-failover-better-rank", ["§4 rows: Validated + a request unanswered -> Suspect; Suspect + max(3 x rto, "
               "1 s) -> Probing at its 1-second gap; Probing + an accepted response -> Validated", "§5: suspicion "
               "(duplicate on the next-best path, chosen once), commit, and 'it moves to a better rank as soon as that "
               "path has been Validated for 1 second'", "§6: the path in use probed once a second; rto's 25 ms floor"],
               "a direct path in use (rank 1, rtt 10 ms) and a relayed path (rank 3, rtt 40 ms); at 2 s the direct path "
               "goes down; at 12 s it comes back",
               "Suspect at rto after the unanswered request, every packet duplicated on the relayed path; Probing after "
               "max(3 x rto, 1 s), data committed to the relayed path; the direct path's probing restarts at its 1-second "
               "gap; Validated again when a request is answered; data back on it 1 second later", s,
               OrderedDict([("at (ms)", OrderedDict([("request unanswered, sent", t_req), ("Suspect, duplicating", t_sus),
                                                     ("Probing, committed", t_prb), ("Validated again", t_val),
                                                     ("data back on p1", t_back)]))]))


def hysteresis(other_rtt, label):
    s = C.Sim()
    s.add(0, "pa", "direct", 1, 10, samples=[10, 10, 10, 10])
    s.add(0, "pb", "direct", 1, other_rtt, samples=[other_rtt] * 4)
    s.in_use = s.paths["pa"]
    s.emit(0, "IN USE pa")
    s.run(0, 8000)
    return s


def c_hysteresis():
    s20 = hysteresis(8, "20 %")
    t = at(s20, "IN USE pb")
    assert t == 3000, t                      # 10 -> 8 ms: lower by exactly 20 % and exactly 2 ms, held for 3 s
    s15 = hysteresis(9, "10 %")
    assert not [l for l in s15.log if "IN USE pb" in l]
    r = rec("c2-hysteresis", ["§5: hysteresis: 'only if the other's smoothed round-trip time has been lower by at least "
            "20 % and at least 2 ms for 3 seconds'"],
            "two direct paths of rank 1: pa in use (srtt 10 ms) and pb (srtt 8 ms, exactly 20 % and 2 ms lower); then pb "
            "at 9 ms (10 % and 1 ms lower)",
            "with 8 ms: data moves to pb 3 seconds after the condition began (at least, not more than); with 9 ms: it "
            "never moves", s20, OrderedDict([("moved to pb at (ms)", t), ("the 9 ms run", s15.log)]))
    return r


def c_suspect_larger():
    s = C.Sim()
    s.add(0, "p1", "direct", 1, 10, samples=[10, 10, 10])
    s.add(0, "p2", "relayed", 3, 40, samples=[40, 40, 40])
    large_lost = lambda t: (s.net["p1"].update(large=False, inbound=False), s.emit(t, "NET p1 drops larger packets; "
                                                                                       "the peer's packets stop"))
    size = lambda t: s.request(t, s.paths["p1"], small=False, why="(a size probe of 1408)")
    down = lambda t: (s.net["p1"].update(up=False), s.emit(t, "NET p1 drops every request"))
    s.run(0, 5000, [(1000, large_lost), (1500, size), (2500, down)])
    sus = at(s, "STATE p1 Validated -> Suspect")
    # the size probe at 1.5 s goes unanswered at its rto (1525) and changes nothing; the smallest requests are answered
    # until 2.5 s (the one at 2.0 s too), so the path in use is next probed at 4.0 s, and that one's rto makes it Suspect
    assert sus == 4025, sus
    return rec("c3-suspect-smallest-only", ["§4: 'Only a request of the smallest size can make a path Suspect'"],
               "a size probe of 1408 on the path in use goes unanswered (the path drops larger packets); later a "
               "smallest request goes unanswered", "the size probe changes no state; the smallest request's rto makes "
               "the path Suspect", s, OrderedDict([("Suspect at (ms)", sus)]))


def c_silent30():
    s = C.Sim()
    s.add(0, "p1", "direct", 1, 10, samples=[10, 10, 10])
    s.add(0, "p2", "relayed", 3, 40, samples=[40, 40, 40])
    s.traffic = False
    s.net["p1"]["inbound"] = False

    def data_due(t):
        s.traffic = True
        p = s.paths["p1"]
        if p.last_auth is None or t - p.last_auth >= 30000:
            s.request(t, p, why="(about to carry data, direct, nothing authenticated for 30 s)")
            p.suspect_at, p.next_suspect_req = t, t + max(p.rto() // 2, 50)
            s.set_state(t, p, "Suspect", "about to carry data on a direct path silent for 30 s")
    s.run(0, 31500, [(31000, data_due)])
    assert at(s, "STATE p1 Validated -> Suspect") == 31000
    assert at(s, "STATE p1 Suspect -> Validated") == 31010
    assert s.data_on(31000, 31000) == ["p1", "p2"]
    return rec("c4-silent-30-s", ["§4: 'Validated + about to carry data or a control frame, direct, and nothing has "
               "authenticated on it for 30 seconds: send a request; start duplicating: Suspect'", "§4: Suspect + an "
               "accepted response -> Validated"],
               "a pair with no traffic for 31 s; then data is due on its direct path, silent since 0",
               "a request goes with it, the path is Suspect and the data duplicated on the relayed path; the response "
               "makes it Validated again", s)


def c_rtt():
    rows = []
    for series in ((10, 10, 10, 10, 10, 10), (100, 120, 80, 3500)):
        srtt = rttvar = None
        for r in series:
            srtt, rttvar = C.sample(srtt, rttvar, r * 1000)
            rows.append(OrderedDict([("series", list(series)), ("sample ms", r), ("srtt us", srtt), ("rttvar us", rttvar),
                                     ("srtt + 4 rttvar, us", srtt + 4 * rttvar), ("rto ms", C.rto_ms(srtt, rttvar))]))
    assert rows[0]["srtt us"] == 10000 and rows[0]["rttvar us"] == 5000 and rows[0]["rto ms"] == 30
    assert any(r["srtt + 4 rttvar, us"] < 25000 and r["rto ms"] == 25 for r in rows)          # the floor
    assert rows[-1]["rto ms"] == 3000 and rows[-1]["srtt + 4 rttvar, us"] > 3000000            # the cap
    return OrderedDict([("record", "pv6-rtt"), ("spec rows", ["PV6", "§6: srtt, rttvar and rto, the arithmetic fixed"]),
                        ("what", "srtt, rttvar and rto for a scripted series of samples, including ones that give less "
                                 "than 25 ms"), ("required", "§6's integer arithmetic; rto rounded up to a whole ms, at "
                                                             "least 25 ms and at most 3 s"), ("rows", rows)])


def c_roam():
    """PA9.2: the peer learns of a move from the new list, never from where packets come from."""
    s = C.Sim()
    s.add(0, "p1", "direct", 1, 10, samples=[10, 10, 10])
    s.add(0, "p2", "relayed", 3, 40, samples=[40, 40, 40])
    moved = lambda t: (s.net["p1"].update(up=False, inbound=False),
                       s.emit(t, "NET the peer moves: its packets now come from a new address; p1 gets nothing"))

    def new_list(t):
        s.emit(t, "CAND from the peer: its new address (p3); the path in use is probed at once")
        s.request(t, s.paths["p1"], why="(the peer's list changed: the path in use probed at once)")
        s.add(t, "p3", "direct", 1, 40, validated=False)
    s.run(0, 3000, [(1000, moved), (1200, new_list)])
    assert s.data_on(1000, 1199) == ["p1"] and "p3" not in [x for _t, on in s.data if _t < 1200 for x in on]
    t_sus = at(s, "STATE p1 Validated -> Suspect")
    t_dup = at(s, "DUPLICATE on p2")
    t_v3 = at(s, "STATE p3 Probing -> Validated")
    t_com = at(s, "IN USE p3 (commit")
    assert t_sus == 1225 and t_dup == 1225 and t_v3 == 1240 and t_com == 2225
    assert s.data_on(t_sus, t_com - 1) == ["p1", "p2"] and s.data_on(t_com, 3000) == ["p3"]
    return rec("c5-roaming", ["§9: 'The peer learns of the move from the new candidate list, never from the new source "
               "address of the packets'", "§6: the path in use probed at once when the list changes", "§5"],
               "the peer moves at 1 s (its packets come from elsewhere; nothing changes); at 1.2 s its new list arrives",
               "nothing changes on the packets alone; on the list: the path in use is probed at once, fails and goes "
               "Suspect, its traffic duplicated on the relayed path (the next-best Validated path then); the new address "
               "is probed and validated; when the old path goes to Probing, data commits to the next-best Validated path, "
               "which is now the new address (rank 1)", s)


def c_replay():
    """PA0.1: a replayed packet never arrived: data replayed from a gone peer's path marks nothing alive."""
    s = C.Sim()
    s.add(0, "p1", "direct", 1, 10, samples=[10, 10, 10])
    s.add(0, "p2", "relayed", 3, 40, samples=[40, 40, 40])
    gone = lambda t: (s.net["p1"].update(up=False, inbound=False),
                      s.emit(t, "NET the peer is gone; a third party replays its old packets from p1's remote address, "
                                "1,000 times: the replay window drops each, so none authenticates"))
    s.run(0, 5000, [(1000, gone)])
    assert at(s, "STATE p1 Validated -> Suspect") == 2025 and at(s, "STATE p1 Suspect -> Probing") == 3025
    return rec("pn5-replay-marks-nothing", ["PN5 (its second case)", "§0: 'A packet authenticates only if its tag "
               "verifies and the replay window accepts it as new': a replay answers nothing, marks nothing alive"],
               "a data packet replayed 1,000 times from the remote address of a path whose peer has gone",
               "the path is not marked alive and goes Suspect, then Probing, on time", s)


RECORDS = (failover, c_hysteresis, c_suspect_larger, c_silent30, c_rtt, c_roam, c_replay)
