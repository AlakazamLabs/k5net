"""Relay drafts 23 to 26: EN42 and EN43, the hub's own shaper and the floors of its queue and bucket (§5, §6).

The hub is k5pref.relay's, shaped (Hub.shape): every datagram it forwards goes through its send queue toward its link,
which its shaper lets through at link-rate. Time is exact (fractions of a second). The open is relayvec's (one lane,
RELAY_OPEN by hand at 0 s).

EN42: H's link-rate is 8 Mbit/s, so 1 ms of it is 1,000 bytes; H's confirmed size toward A and toward B is 1,472, so
the set's figure is 1440 and the queue's bound 1,450 bytes. A sends B an
envelope of 1,400 bytes every 0.7 ms (16 Mbit/s) from 0 s to 9,999.5 ms; no other pair has traffic.

EN43: H's link-rate is 8 Mbit/s and its per-set bucket is set 1,000 bytes deep; H's confirmed size toward A and toward B
is 8,944. A and B open a path set, and at 1 s A sends B one envelope of 4,010 bytes (a K5P data packet of 4,000 bytes
sealed on V2's session) on an idle hub."""

from collections import OrderedDict
from fractions import Fraction

from . import fixtures as F
from . import handgiven as HG
from . import relay as RL
from . import relayclock as RC
from . import relayvec as X
from . import stated as ST
from .wire import rep

H = bytes.hex
RATE = 8 * 10 ** 6                       # both rows: link-rate 8 Mbit/s
EN42_GAP = Fraction(7, 10000)            # 1,400 bytes at 16 Mbit/s
EN42_SENT = 14286                        # one each 0.7 ms from 0 s while below 10 s
EN42_LEN = 1400


def world(size, bucket_depth=None):
    I, R, hub, hub_addr, pa, pb = X._world(lanes=1, size_a=size, size_b=size)
    if bucket_depth is not None:
        hub.bucket_depth = bucket_depth
    shaper = hub.shape(RATE)
    frames = X._open(I, R, hub, pa, pb, 1)
    return I, R, hub, hub_addr, pa, pb, shaper, frames


def let_through(out, s, until):
    """Bytes the shaper let through in [s, until): each counted at the instant it was let through (§6, draft 26)."""
    import bisect
    ts = [o[0] for o in out]
    return sum(len(o[3]) for o in out[bisect.bisect_left(ts, s):bisect.bisect_left(ts, until)])


def one_second_bounds(out, first=0, last=9):
    """The most and the least the shaper let through in any one second [s, s + 1) with first <= s <= last: s at each
    instant one was let through, and just after it, are where the count changes."""
    tiny = Fraction(1, 10 ** 9)
    starts = sorted({first, last} | {o[0] for o in out if first <= o[0] <= last}
                    | {o[0] + tiny for o in out if first <= o[0] + tiny <= last})
    got = [let_through(out, s, s + 1) for s in starts]
    return max(got), min(got)


def num(x):
    return int(x) if x == int(x) else float(x)


def en42_run():
    I, R, hub, hub_addr, pa, pb, shaper, frames = world(1472)
    inner = ST.state("the K5P packet each envelope carries (1,390 bytes; the hub reads none of it)", rep(0x5E, 1390))
    ps = hub.set_of(I.peer_id, R.peer_id)
    sent, index = [], {}
    for i in range(EN42_SENT):
        now = i * EN42_GAP
        d, _name = pa.send(X.HUB, R.peer_id, 0, inner)
        assert len(d) == EN42_LEN
        sent.append(d)
        index[id(d)] = i
        r = hub.receive(d, X.A_ADDR, now)
        assert r[0] == "queued", (i, r)
        hub.flush(now=now)
    shaper.run(EN42_SENT * EN42_GAP + 1)           # what is still queued at the end is let through after it
    fw = [index[id(o[3])] for o in shaper.out]
    most, least = one_second_bounds(shaper.out)
    to_a = [s for s in hub.sent if s[0] == I.peer_id]
    return OrderedDict([
        ("the open (relayvec's, at 0 s)", [X.frame_rec(ct, body) for _to, ct, body in frames]),
        ("H's confirmed size toward A and toward B", [hub.peers[I.peer_id].size, hub.peers[R.peer_id].size]),
        ("H's figure for the set", ps.size),
        ("H's queue toward its link: its bound (bytes)", OrderedDict([
            ("1 ms of link-rate", RATE // 8 // 1000),
            ("one datagram of the largest size H forwards, max(figure + 10, 1322)", hub.largest_forwarded()),
            ("in use", shaper.limit())])),
        ("the envelope A sends, each time (bytes)", H(sent[0])),
        ("envelopes sent", EN42_SENT),
        ("forwarded", len(fw)),
        ("dropped and counted at H, by reason", OrderedDict(ps.counts)),
        ("which were forwarded (by the order sent, from 0)", summary(fw)),
        ("which were dropped", dropped_summary(fw)),
        ("the first six let through (t in ms, which)", [[num(o[0] * 1000), index[id(o[3])]] for o in shaper.out[:6]]),
        ("the last let through (t in ms, which)", [num(shaper.out[-1][0] * 1000), fw[-1]] if shaper.out else None),
        ("bytes let through in each whole second, 0 s to 9 s", [let_through(shaper.out, k, k + 1) for k in range(10)]),
        ("bytes let through in any one second of the ten: the most, the least", [most, least]),
        ("the bounds (§6): link-rate + one queue's bound + 1 ms of the rate; nine tenths of link-rate",
         [RATE // 8 + shaper.limit() + RATE // 8 // 1000, RATE // 8 * 9 // 10]),
        ("what H sent A", [H(s[2]) for s in to_a]),
    ]), fw


def summary(fw):
    """The forwarded indices in words, checked against the list."""
    want = [0, 1] + list(range(2, EN42_SENT, 2))
    if fw == want:
        return "0 and 1, then every other one: 2, 4, ... %d (%d)" % (fw[-1], len(fw))
    return fw


def dropped_summary(fw):
    gone = sorted(set(range(EN42_SENT)) - set(fw))
    if gone == list(range(3, EN42_SENT, 2)):
        return "3, 5, ... %d (%d): each arrived while one waited, its sender having the most queued" % (gone[-1], len(gone))
    return gone


def en42():
    x, fw = en42_run()
    check42(x)
    return RC.rec(
        "EN42", __doc__.split("\n\n")[2].replace("\n", " "),
        "H forwards them, over any one second of the ten at no more than 8 Mbit/s, one queue's bound and 1 ms of the rate "
        "(1,002,450 bytes) and at no less than nine tenths of 8 Mbit/s (900,000 bytes), and drops and counts the rest: its "
        "queue holds one datagram though that is more than 1 ms of the rate, and an envelope that arrives while one waits "
        "is the one dropped (its sender has the most queued). It never forwards nothing: a queue held to 1,000 bytes would "
        "hold none of them. H sends A nothing about the drops",
        "the queue's bound is 1,450 bytes (max(1440 + 10, 1322); 1 ms of the rate is 1,000): it holds one envelope of "
        "1,400 and never two. Of %d envelopes %d are forwarded (%s) and %d are dropped and counted at H (%s). Each is let "
        "through once the one before has had its 1.4 ms at link-rate: %s bytes in any one second of the ten at the most "
        "and %s at the least (bounds 1,002,450 and 900,000). H sends A nothing"
        % (x["envelopes sent"], x["forwarded"], x["which were forwarded (by the order sent, from 0)"],
           x["envelopes sent"] - x["forwarded"], x["which were dropped"],
           "{:,}".format(x["bytes let through in any one second of the ten: the most, the least"][0]),
           "{:,}".format(x["bytes let through in any one second of the ten: the most, the least"][1])),
        readings=[
            "relay draft 26 (§5): the largest size the hub forwards on a set is max(its figure + 10, 1322), the largest "
            "over the sets for the queue: 1,450",
            "relay draft 26 (§6): a datagram the shaper has let through is not in the queue. So at 0.7 ms the first is "
            "let through and the second waits; from then on one waits while the one before has its time at link-rate",
            "relay draft 26 (§6): bytes are counted at the instant each is let through; 'any one second of the ten' is "
            "each [s, s + 1) with s from 0 s to 9 s",
            "relay draft 26 (§6): full, the arriving envelope is dropped when its sender, counted with it, has the most "
            "queued (here every time: one sender)",
            "at one instant, what is due to be let through goes before a datagram that arrives then (1.4 ms: the second "
            "is let through, then the third waits)",
            "the shaper lets a datagram through once the time at link-rate of the one before it has passed, the "
            "reference's way of spacing them within §6's two bounds",
            "the envelope's 1,390 inner bytes are no length a K5P data packet has (32 plus a multiple of 16); the hub reads "
            "none of them, and A sends the same bytes each time"],
        observed_detail=x)


def check42(x):
    assert x["H's confirmed size toward A and toward B"] == [1472, 1472], x
    assert x["H's figure for the set"] == 1440, x
    assert x["H's queue toward its link: its bound (bytes)"]["in use"] == 1450, x
    assert x["envelopes sent"] == EN42_SENT and x["forwarded"] == 7144, x
    assert x["dropped and counted at H, by reason"] == OrderedDict([(RL.QUEUE_FULL, 7142)]), x
    w = x["which were forwarded (by the order sent, from 0)"]
    assert isinstance(w, str) and w.startswith("0 and 1, then every other one"), x
    g = x["which were dropped"]
    assert isinstance(g, str) and g.startswith("3, 5, "), x
    most, least = x["bytes let through in any one second of the ten: the most, the least"]
    upper, lower = x["the bounds (§6): link-rate + one queue's bound + 1 ms of the rate; nine tenths of link-rate"]
    assert (upper, lower) == (1002450, 900000), x
    assert lower <= least <= most <= upper, x
    assert x["what H sent A"] == [], x


def en43_inner():
    """A K5P data packet of 4,000 bytes: §10's IP packet sealed by A on V2's session, with zeros after it to 3,968."""
    from . import vectors as VEC         # vectors imports this module: imported here, when it runs
    x = VEC.chain_run(X.SUITE)
    pt = F.ip_packet + bytes(3968 - len(F.ip_packet))
    inner = x["si2"].seal(pt, lane=0)
    assert len(inner) == 4000
    return inner, x["sr2"]


def en43_run(bucket_depth=1000):
    I, R, hub, hub_addr, pa, pb, shaper, frames = world(8944, bucket_depth)
    ps = hub.set_of(I.peer_id, R.peer_id)
    grants = [RL.parse_grant(body) for _to, ct, body in frames if ct == RL.RELAY_GRANT]
    inner, sr2 = en43_inner()
    d, _name = pa.send(X.HUB, R.peer_id, 0, inner)
    r = hub.receive(d, X.A_ADDR, Fraction(1))
    if r[0] == "queued":
        hub.flush(now=Fraction(1))
    out = [o for o in shaper.out if o[3] == d]
    opened = None
    if out:
        _hub, other, _lane, inner_b, _name_b = pb.receive(out[0][3], hub_addr)
        kind, pt = sr2.open(inner_b)
        opened = "%s, from %s" % (kind, "A" if other == I.peer_id else other.hex())
    return OrderedDict([
        ("the open (relayvec's, at 0 s)", [X.frame_rec(ct, body) for _to, ct, body in frames]),
        ("the figure in each RELAY_GRANT", [g["size"] for g in grants]),
        ("the envelope (bytes)", H(d)),
        ("its length", len(d)),
        ("at H", r[0] if r[0] == "queued" else r[1]),
        ("forwarded to B at (s)", [num(o[0]) for o in out]),
        ("B opens it", opened),
        ("the bucket's depth (bytes): as set, in use", [num(hub.bucket_depth), num(hub.bucket_depth_in_use(ps))]),
        ("the queue's bound (bytes): 1 ms of link-rate, in use", [RATE // 8 // 1000, shaper.limit()]),
        ("dropped and counted at H, by reason", OrderedDict(ps.counts)),
        ("H's status", hub.status()),
    ])


def en43():
    x = en43_run()
    unset = en43_run(bucket_depth=None)
    at_floor = en43_run(bucket_depth=4010)
    check43(x, unset, at_floor)
    return RC.rec(
        "EN43", __doc__.split("\n\n")[3].replace("\n", " "),
        "the RELAY_GRANT carries the figure 4000 (the largest in Paths §8's list at most 8,944 - 10). The envelope is "
        "forwarded: the queue and the bucket each hold one datagram of 4,010 bytes though 1 ms of the rate is 1,000 bytes "
        "and the bucket was set to 1,000. A hub that held either to its setting would grant 4000 and drop every full-size "
        "packet. H's status shows the bucket's depth as set (1,000) and as used (4,010), and nothing of the kind for a "
        "setting at or above its floor, nor for the queue's bound, which is no setting",
        "both grants carry 4000; the envelope of 4,010 bytes passes the bucket (depth in use 4,010, set 1,000) and the "
        "queue (bound in use 4,010; 1 ms of the rate is 1,000; not in the status) and is forwarded to B at 1 s, the same bytes, which B opens "
        "(the IP packet, from A). H's status: the per-set bucket's depth, set 1,000, in use 4,010, for the set. With the "
        "depth unset (2,000,000) or set 4,010, the same envelope is forwarded and the status shows nothing",
        readings=[
            "relay draft 26 (§5): the floor of the set's bucket is one datagram of the largest size the hub forwards on "
            "the set, max(4000 + 10, 1322) = 4,010; the queue's is the same, the largest over the sets",
            "relay draft 26 (§6): the queue's bound is no setting (link-rate is, and no floor changes it), so the status "
            "shows only the bucket's depth",
            "the bucket starts full, at its depth in use"],
        observed_detail=x,
        **{"the same, the bucket's depth unset (2,000,000)": unset, "the same, the bucket's depth set 4,010": at_floor})


def check43(x, unset, at_floor):
    assert x["the figure in each RELAY_GRANT"] == [4000, 4000], x
    assert x["its length"] == 4010 and x["at H"] == "queued", x
    assert x["forwarded to B at (s)"] == [1] and x["B opens it"] == "ip, from A", x
    assert x["the bucket's depth (bytes): as set, in use"] == [1000, 4010], x
    assert x["the queue's bound (bytes): 1 ms of link-rate, in use"] == [1000, 4010], x
    assert x["dropped and counted at H, by reason"] == OrderedDict(), x
    raised = x["H's status"]["settings raised to a floor (§5)"]
    assert [(e["set"], e["in use"]) for e in raised] == [(1000, 4010)], x
    for y in (unset, at_floor):
        assert y["forwarded to B at (s)"] == [1], y
        assert y["H's status"]["settings raised to a floor (§5)"] == [], y


RECORDS = (en42, en43)


def relay_drafts_23_26():
    return OrderedDict([("what", "relay drafts 23 to 26: EN42 and EN43"),
                        ("rows", [ST.row(lambda f=f: HG.run_stating(f)) for f in RECORDS])])


SETS = [("relay-drafts-23-26", relay_drafts_23_26)]
