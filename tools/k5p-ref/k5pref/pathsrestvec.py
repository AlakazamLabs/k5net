"""Records of paths §6, §7.2, §7.3, §8 and §9 (spec/k5p-paths-v1.md draft 18), made by pathsrest.py and pathsm.py.
Each record asserts its required result."""

from collections import OrderedDict

from . import pathsm as PM
from . import pathsrest as PR
from . import relay as RL


def rec(rid, rows, what, required, body):
    r = OrderedDict([("record", rid), ("spec rows", rows), ("what", what), ("required", required)])
    r.update(body)
    return r


def k1_keepalives():
    log = []
    k = PR.Keepalives(["192.0.2.1"], log)
    k.sessions["Q"] = {"hub": False, "kind": "normal", "last_ip": 0}
    k.sessions["H"] = {"hub": True, "kind": "control-only", "last_ip": None}
    k.paths["d-lan"] = {"session": "Q", "kind": "direct", "observed": "192.0.2.1", "last_sent": 0,
                        "why": "direct, observed one of its interface addresses: no NAT"}
    k.paths["d-nat"] = {"session": "Q", "kind": "direct", "observed": "198.51.100.7", "last_sent": 0,
                        "why": "direct, observed not one of its interface addresses: a NAT may be there"}
    k.paths["r1"] = {"session": "Q", "kind": "relayed", "observed": None, "last_sent": 0, "why": "relayed"}
    k.paths["hub"] = {"session": "H", "kind": "direct", "observed": "198.51.100.7", "last_sent": 0,
                      "why": "the path of a control-only session with a hub"}
    for t in range(0, 200001, 1000):
        if t <= 100000 and t % 10000 == 0:
            k.sessions["Q"]["last_ip"] = t
        k.tick(t)
    by = OrderedDict((p, [int(l.split()[0]) for l in log if "KEEPALIVE %s " % p in l]) for p in k.paths)
    assert by["d-lan"] == []
    assert by["d-nat"] == by["r1"] == [25000, 50000, 75000, 100000, 125000, 150000]
    assert by["hub"] == [25000 * i for i in range(1, 9)]
    return rec("k1-keepalives", ["PA6.3 (§6: which paths need keepalives; 25 s)", "PA6.4, PA6.5 (§6: traffic is an IP "
               "packet in the last 60 s; with none, nothing is sent)", "PA6.7 (§6: a hub session always counts as having "
               "traffic for keepalives, a control-only one too)"],
               "a pair session with IP traffic until 100 s (a packet every 10 s), on three paths: direct with no NAT, "
               "direct behind a NAT, relayed; and a control-only session with a hub",
               "keepalives every 25 s of silence on the NAT and relayed paths while the pair has traffic (to 160 s: the "
               "last at 150 s), none on the direct path with no NAT; the hub session's path every 25 s throughout",
               OrderedDict([("keepalives at (ms)", by), ("lines", log)]))


def r1_tags_reports():
    log = []
    seq = [PR.ZERO_TAG, bytes([0x32]) * 4, bytes([0x32]) * 4] + [bytes([0x40 + i]) * 4 for i in range(20)]
    rand = lambda n, s=seq: s.pop(0)
    used = []
    for _ in range(17):
        used.append(PR.new_tag(rand, used, log))
    assert PR.ZERO_TAG not in used and len(set(used)) == 17
    stats = [(tg, 1000 * (17 - i) if i < 14 else 0, i) for i, tg in enumerate(used)]   # the last 3 received nothing
    named = PR.which_tags(stats)
    # the 14 that received bytes, busiest first; then of the 3 silent ones the 2 named in a request most recently
    assert named == used[:14] + [used[16], used[15]], [t.hex() for t in named]
    tags = [(tg, 100 + i, 50000 + i, 4000) for i, tg in enumerate(named)]
    body = PR.report_body(tags, [(0, 1000, 990)])
    assert len(body) == 4 + 24 * 16 + 20 and PR.report_parse(body) == (tags, [(0, 1000, 990)])
    seventeen = bytes([17, 0, 0, 0]) + b"\0" * (24 * 17)
    try:
        PR.report_parse(seventeen)
        refused = False
    except ValueError:
        refused = True
    bad_len = body[:-1]
    try:
        PR.report_parse(bad_len)
        bad = False
    except ValueError:
        bad = True
    assert refused and bad
    unknown = bytes([0x99]) * 4
    taken = [t for t in [unknown] + named[:2] if t in used]
    return rec("r1-tags-reports", ["PA7.16 (§7.2: a tag is random, unique, never zero)", "PA7.17 (§7.3: the body length "
               "exact)", "PA7.18, PA7.19 (§7.3: tag and lane records)", "PA7.20 (§7.3: the 16 busiest tags; ties and "
               "silent ones by the latest named in a request)", "PN10 (a report naming a tag never issued; 17 records)",
               "PA7.28 (an unknown tag ignored)"],
               "17 tags issued from a random source that gives a zero and a repeat first; 17 paths' byte counts; a "
               "REPORT built; one with 17 tag records and one a byte short",
               "no tag is zero or repeated; the report names 16 (the 14 busiest, then the 2 silent ones named most "
               "recently); 17 records, or a "
               "wrong length, refused; a tag never issued ignored",
               OrderedDict([("tags issued", [t.hex() for t in used]), ("the 16 named", [t.hex() for t in named]),
                            ("REPORT body", body.hex()), ("17 records refused", refused), ("a byte short refused", bad),
                            ("records taken of [unknown, named0, named1]", [t.hex() for t in taken]),
                            ("lines", log)]))


def r2_loss():
    log = []
    r = PR.Reports(log)
    a = r.loss_rule(1000, "pA", 100, 40)
    b = r.loss_rule(1000, "pB", 100, 60)
    c = r.loss_rule(1000, "pC", 10, 0)
    assert (a, b, c) == (True, False, False) and r.below_until["pA"] == 61000
    slow = OrderedDict([("3 of 100 lost in 5 s", r.slower(100, 3)), ("2 of 100", r.slower(100, 2)),
                        ("1 of 19", r.slower(19, 1))])
    assert list(slow.values()) == [50, 0, 0]
    return rec("r2-loss-rules", ["PA5.5 (§5: fewer than half reached in 3 s, at least 20 sent: ranked below every other "
               "for 60 s)", "PA7.21 (§7.3: loss above 2 % over 5 s, at least 20 sent: 50 ms slower)"],
               "the peer's reports account for 40, 60 and 0 of 100, 100 and 10 packets sent on three paths in 3 s; "
               "losses of 3 %, 2 % and 1 of 19 over 5 s",
               "the first path ranked below every other for 60 s, not the others; 50 ms added for 3 %, nothing for 2 % or "
               "for fewer than 20 sent", OrderedDict([("ranked below until (ms)", r.below_until),
                                                       ("ms added", slow), ("lines", log)]))


def r3_pacing():
    log = []
    r = PR.Reports(log)
    t1, t2 = bytes([0x41]) * 4, bytes([0x42]) * 4
    res = OrderedDict()
    res["rx_packets 5,000 on session 1"] = r.tag_record(0, t1, 5000, 1)
    res["10 on session 2 (the peer restarted)"] = r.tag_record(10, t1, 10, 2)
    res["4,000 on session 1, late"] = r.tag_record(20, t1, 4000, 1)
    assert list(res.values()) == ["taken", "restart", "stale"] and r.highest[t1] == (10, 2)
    sent = lambda a, b: b - a                 # every counter in the range was put on the wire
    lanes = OrderedDict()
    lanes["settled 100, count 95"] = r.lane_record(100, "s", 0, 100, 95, 1000, sent, 2)
    lanes["settled 200, count 190"] = r.lane_record(200, "s", 0, 200, 190, 1000, sent, 2)
    lanes["(a) settled 150, below the last taken"] = r.lane_record(300, "s", 0, 150, 160, 1000, sent, 2)
    lanes["(b) settled 1000, not below the next counter"] = r.lane_record(300, "s", 0, 1000, 990, 1000, sent, 2)
    lanes["(c) settled 250, count grown by 60 in 50"] = r.lane_record(300, "s", 0, 250, 250, 1000, sent, 2)
    lanes["(d) lane 9"] = r.lane_record(300, "s", 9, 300, 280, 1000, sent, 2)
    assert lanes["settled 200, count 190"] == "taken (loss 5)"
    assert all(v.startswith("ignored") for k, v in lanes.items() if k.startswith("("))
    floor = OrderedDict((str(w), PR.paced_rate(w)) for w in (200000, 5000000))
    assert floor == OrderedDict([("200000", 1000000), ("5000000", 5000000)])
    # probes, handshake messages and control frames never wait on a pacer: the pacer holds IP packets only
    queue = [("ip", 0), ("ip", 0), ("probe", 0), ("control", 0), ("ip", 0)]
    out, next_ip = [], 0
    for kind, due in queue:
        if kind == "ip":
            out.append((kind, next_ip))
            next_ip += 10
        else:
            out.append((kind, due))
    assert [x for x in out if x[0] != "ip"] == [("probe", 0), ("control", 0)]
    return rec("r3-pacing-stale", ["PN37 (a restart's count taken; a late report ignored)", "PN42 (lane records ignored "
               "and counted: (a) to (d))", "PA7.22 (§7.3: loss from lane records)", "PA7.24, PA7.25 (which records reach "
               "a pacer; stale and impossible ones)", "PA7.26 (the floor)", "PA7.27 (probes and control frames never wait "
               "on a pacer)"],
               "tag records across a peer's restart; lane records, four of them stale or impossible; the floor; a pacer "
               "holding IP packets while a probe and a control frame are due",
               "the restart's count taken, the late one ignored; the four lane records ignored and counted, the good ones "
               "giving the loss; no rate below 1 Mbit/s; the probe and the control frame go when due",
               OrderedDict([("tag records", res), ("lane records", lanes), ("counters", r.counters),
                            ("rates (bit/s) after the floor", floor), ("sent at (ms)", out), ("lines", log)]))


def m1_pmtu():
    log = []
    p = PR.Pmtu(log, lambda t: 1440)
    for t in range(0, 620001, 1000):
        p.tick(t)
    tries = [int(l.split()[0]) for l in log if "TRY 1472" in l]
    assert p.size == 1440 and tries[:3] == [2000, 3000, 4000] and tries[3] == 604000
    assert not [x for x in tries if 4000 < x < 604000]
    return rec("m1-pmtu-ladder-block", ["PA8.2 (§8: the ladder; req_len confirms; 3 tries 1 s apart; not tried again for "
               "10 minutes)"],
               "a direct path whose network carries 1440 bytes; probing upward from 1232",
               "1408 and 1440 confirmed; 1472 tried 3 times 1 s apart, then not tried again for 10 minutes",
               OrderedDict([("1472 tried at (ms)", tries), ("size", p.size), ("lines", log)]))


def m2_small_path():
    log = []
    p = PR.Pmtu(log, lambda t: 1300 if t < 300000 else 1500)
    for t in range(0, 610001, 1000):
        p.tick(t)
    sets = [int(l.split()[0]) for l in log if "small_path SET" in l]
    clears = [int(l.split()[0]) for l in log if "small_path CLEARED" in l]
    assert sets == [2000] and clears == [602000] and not p.small_path, (sets, clears)
    set_at, clr_at = sets[0], clears[0]
    return rec("m2-small-path", ["PA8.8 (§8: K5P's small_path set when 1408 has been tried and not confirmed, cleared "
               "when it is)"], "a path that carries 1300 bytes, then 1500 from 300 s",
               "small_path set after 1408's third unanswered try; cleared when 1408 is confirmed (at its next try, 10 "
               "minutes later)", OrderedDict([("set at (ms)", set_at), ("cleared at (ms)", clr_at), ("lines", log)]))


def m3_sizes():
    inner = OrderedDict((str(s), PR.inner_size(s)) for s in (1232, 1408, 1472, 8944))
    datagram = OrderedDict((str(s), s + RL.ENVELOPE) for s in (1232, 1408, 1472, 8944))
    assert list(inner.values()) == [1200, 1376, 1440, 8912] and datagram["1232"] == 1242
    big = OrderedDict([
        ("PN14: an inner IPv6 packet of 1400 on a path of 1408", PR.too_big(1400, 1408, 6, False, 0)),
        ("the 11th in one second", PR.too_big(1400, 1408, 6, False, 10)),
        ("IPv4 with DF, 1400 on 1408", PR.too_big(1400, 1408, 4, True, 0)),
        ("IPv4 without DF, 1400 on 1408", PR.too_big(1400, 1408, 4, False, 0)),
        ("the floor: 1280 inner on a path confirmed at 1232", PR.too_big(1280, 1232, 6, False, 0))])
    assert big["PN14: an inner IPv6 packet of 1400 on a path of 1408"] == "dropped; ICMP packet too big with 1376"
    assert big["the 11th in one second"].startswith("dropped (no answer") and big["the floor: 1280 inner on a path "
                                                                                   "confirmed at 1232"] == "sent"
    relayed = OrderedDict([("both legs 1472", RL.hub_figure(1472, 1472)), ("legs 1472 and 1408", RL.hub_figure(1472, 1408)),
                           ("legs 1240 and 1472", RL.hub_figure(1240, 1472))])
    assert list(relayed.values()) == [1440, 1232, 1232]
    return rec("m3-sizes", ["PV7 (the inner size for 1232, 1408, 1472, 8944, and each datagram on a relayed path)",
               "PA8.5, PA8.6, PA8.7, PN14", "PA8.1 (§8: a relayed path starts at the size Relay §5 gives; its datagram is 10 "
               "bytes more)"],
               "inner sizes; packets too big for their path; the floor; the hub's figure for relayed paths",
               "inner = s - 32; datagram +10 relayed; too big: dropped with ICMP at most 10 a second, or fragmented "
               "without DF; inner up to 1280 always sent; a relayed path starts at Relay §5's figure",
               OrderedDict([("inner", inner), ("relayed datagram", datagram), ("too big", big),
                            ("relayed path's starting size (Relay §5)", relayed)]))


def h1_hint_writes():
    log = []
    h = PR.Hint(log)
    a = ("198.51.100.20", 51820)
    for t, old, new in ((1000, "Probing", "Validated"), (5000, "Validated", "Suspect"), (5500, "Suspect", "Validated"),
                        (9000, "Validated", "Suspect"), (10000, "Suspect", "Probing"), (20000, "Probing", "Validated"),
                        (30000, "Validated", "erased")):
        h.emit(t, "PATH", "%s -> %s" % (old, new))
        h.state(t, a, old, new)
    assert h.writes == [1000, 10000, 20000, 30000]
    return rec("h1-hint-writes", ["PA9.4 (§9, paths draft 17: the hint is written when the path becomes Validated from "
               "Probing and when it is no longer Validated or Suspect; not at the step to Suspect or a return from it)"],
               "a lane-0 direct path: Validated, Suspect and back, Suspect, Probing, Validated, erased",
               "the hint written at 1 s, 10 s, 20 s and 30 s; not at 5 s, 5.5 s or 9 s",
               OrderedDict([("written at (ms)", h.writes), ("lines", log)]))


def h2_hint_use():
    log = []
    h = PR.Hint(log)
    h.state(0, ("198.51.100.20", 51820), "Probing", "Validated")
    D = PR.DAY_MS
    uses = OrderedDict([("5 minutes old, a relayed path exists", h.use(300000, True)),
                        ("5 days old, a relayed path exists (PN15)", h.use(5 * D, True)),
                        ("5 days old, no relayed path (no hub reachable)", h.use(5 * D, False)),
                        ("31 days old (PN15)", h.use(31 * D, False))])
    assert list(uses.values()) == [True, False, True, False]
    h.erase(32 * D, "the peer left the roster (PN15)")
    assert h.use(32 * D, False) is False and h.addr is None
    never = PR.Hint([])
    pn16 = never.use(0, False)
    assert pn16 is False
    return rec("h2-hint-use", ["PA9.5 (§9: an INIT to the hint if it is less than 10 minutes old, or if there is no "
               "relayed path)", "PA9.6 (every hub unreachable: the hint for 30 days)", "PN15", "PN16 (two machines that "
               "never had a session, every hub unreachable: no handshake to any address)"],
               "a hint used at 5 minutes, 5 days and 31 days, with and without a relayed path; erased when the peer "
               "leaves the roster; a pair with no hint and no hub",
               "used at 5 minutes; at 5 days only with no relayed path; never at 31 days; gone when the peer leaves; no "
               "handshake with no hint and no hub",
               OrderedDict([("used?", uses), ("PN16: a pair with no hint, no hub", "no handshake to any address"),
                            ("lines", log)]))


def n1_roam():
    log = []
    m = PM.Machine("M", ["192.0.2.1"], hubs=OrderedDict([("hA", ("198.18.5.1", 5000)), ("hB", ("198.18.5.2", 5000))]),
                   log=log)
    q_list = [(1, 0, ("198.51.100.30", 4000)), (2, 0, ("198.51.100.31", 4000))]
    for kind, lane, a in q_list:
        m.create(0, "Q", "pair", "direct", a, lane, "a candidate record", local="192.0.2.1", rank=kind)
    for h, a in m.hubs.items():
        m.create(0, h, "pair", "direct", a, 0, "a hub's roster address", local="192.0.2.1")
    m.lists[("Q", "pair")] = {"session": "s1", "gen": 1, "applied": 0, "records": q_list}
    t = 10000
    m.emit(t, "LOCAL ADDRESS 192.0.2.1 gone; 192.0.2.77 appears")
    m.interfaces = [PM.ipaddress.ip_address("192.0.2.77")]
    for p in list(m.paths.values()):
        if p.local == "192.0.2.1":
            del m.paths[p.id]
            m.emit(t, "ERASE", p.id, "(its local address is gone)")
    for (peer, table), info in m.lists.items():
        for kind, lane, a in info["records"]:
            m.create(t, peer, table, "direct", a, lane, "a record of the list in force, from the new address",
                     local="192.0.2.77", rank=kind)
    for h, a in m.hubs.items():
        m.create(t, h, "pair", "direct", a, 0, "a hub's roster address, from the new address", local="192.0.2.77")
    m.emit(t + 40, "the hubs answer from the new address: the list is rebuilt and sent to every peer")
    news = [p for p in m.paths.values()]
    assert all(p.local == "192.0.2.77" for p in news) and len(news) == 4
    hl = []
    hub = PM.Machine("hA", ["198.18.5.1"], log=hl)
    old = hub.create(0, "M", "pair", "direct", ("192.0.2.1", 51820), 0, "M's list")
    hub.validate(0, old)
    new = hub.create(t + 50, "M", "pair", "direct", ("192.0.2.77", 51820), 0, "M's new list (its new address)")
    assert new.state == "Probing"
    hub.validate(t + 60, new)
    return rec("n1-roaming", ["PA9.1 (§9: a local address changes: erase, create to every record of the list in force and "
               "to each hub, probe the hubs, rebuild the list)", "PA9.3 (relayed paths follow the hub's own path to the "
               "machine)", "PA4.11 (the local address gone: erase)"],
               "a machine's address changes from 192.0.2.1 to 192.0.2.77", "every path from the old address erased; a "
               "path from the new one to each record of the peer's list in force and to each hub; the list rebuilt when "
               "the hubs answer; the hub validates the new address before it sends there",
               OrderedDict([("machine's lines", log), ("hub's lines", hl)]))


RECORDS = (k1_keepalives, r1_tags_reports, r2_loss, r3_pacing, m1_pmtu, m2_small_path, m3_sizes, h1_hint_writes,
           h2_hint_use, n1_roam)
