"""Relay drafts 23 to 26 (EN42, EN43): the hub's shaper, the floors of its queue and bucket, and its status; with
mutations, each of which the records' checks must refuse."""

import unittest
from collections import OrderedDict

from k5pref import relay as RL
from k5pref import relay25 as R25


class FakeSet:
    def __init__(self, a, b):
        self.a, self.b, self.set_no, self.counts = a, b, bytes(8), OrderedDict()

    def count(self, why):
        self.counts[why] = self.counts.get(why, 0) + 1


class FakeHub:
    def __init__(self, largest):
        self.largest, self.log, self.sent = largest, [], []

    def largest_forwarded(self):
        return self.largest

    def set_of(self, a, b):
        return self.sets[frozenset((a, b))]


def shaper(rate, largest, *pairs):
    h = FakeHub(largest)
    h.sets = {frozenset(p): FakeSet(*p) for p in pairs}
    return RL.Shaper(h, rate), h


def drops_from_the_most(t):
    """Relay draft 26 (§6): the bytes queued counted for each sending peer, the arriving datagram with its sender's."""
    s, h = shaper(8 * 10 ** 6, 1500, ("X", "B"), ("Y", "B"))
    px, py = h.set_of("X", "B"), h.set_of("Y", "B")
    t.assertEqual(s.offer("X", px, ("B", None, bytes(1000), ""), 0), "queued")      # let through at once
    t.assertEqual(s.offer("X", px, ("B", None, bytes(1000), ""), 0), "queued")      # waits: 1,000 of 1,500
    t.assertEqual(s.offer("Y", py, ("B", None, bytes(600), ""), 0), "queued")       # Y with it 600, X 1,000: X's newest
    t.assertEqual((dict(px.counts), dict(py.counts)), ({RL.QUEUE_FULL: 1}, {}))
    t.assertEqual(s.offer("X", px, ("B", None, bytes(1000), ""), 0), "dropped")     # X with it 1,000, Y 600: the arriving
    t.assertEqual(dict(px.counts), {RL.QUEUE_FULL: 2})
    t.assertEqual(s.offer("Y", py, ("B", None, bytes(400), ""), 0), "queued")       # fits: 1,000 of 1,500
    t.assertEqual(s.offer("X", px, ("B", None, bytes(1000), ""), 0), "dropped")     # X 1,000 ties Y 1,000: the arriving
    t.assertEqual(dict(px.counts), {RL.QUEUE_FULL: 3})


def largest_size_forwarded(t):
    I, R, hub, hub_addr, pa, pb = R25.X._world(lanes=1, size_a=1232, size_b=1232)
    R25.X._open(I, R, hub, pa, pb, 1)
    ps = hub.set_of(I.peer_id, R.peer_id)
    t.assertEqual((ps.size, hub.largest_forwarded(), hub.largest_on(ps)), (1232, 1322, 1322))
    hub.bucket_depth = 1000
    t.assertEqual(hub.bucket_depth_in_use(ps), 1322)


class TestShaper(unittest.TestCase):
    def test_round_robin_by_bytes(self):
        # §6: sending peers served in turn, a quantum of one datagram of the largest size
        s, h = shaper(8 * 10 ** 9, 1500, ("X", "B"), ("Y", "B"))
        px, py = h.set_of("X", "B"), h.set_of("Y", "B")
        for k in range(3):
            s.offer("X", px, ("B", None, b"x%d" % k + bytes(997), ""), 0)
        for k in range(3):
            s.offer("Y", py, ("B", None, b"y%d" % k + bytes(997), ""), 0)
        s.run(1)
        self.assertEqual([o[3][:2] for o in s.out], [b"x0", b"x1", b"y0", b"x2", b"y1", b"y2"])

    def test_drops_from_the_peer_with_the_most_queued(self):
        drops_from_the_most(self)

    def test_largest_size_forwarded(self):
        # relay draft 26 (§5): max(the set's figure + 10, 1322)
        largest_size_forwarded(self)

    def test_never_less_than_one_datagram(self):
        s, _h = shaper(8 * 10 ** 6, 1450)
        self.assertEqual(s.limit(), 1450)
        s2, _h2 = shaper(8 * 10 ** 9, 1450)
        self.assertEqual(s2.limit(), 1000000)


class TestRecords(unittest.TestCase):
    def test_en42(self):
        R25.en42()

    def test_en43(self):
        R25.en43()

    def test_unshaped_hub_unchanged(self):
        # a hub not shaped sends at once, as every record before draft 23 has it
        I, R, hub, hub_addr, pa, pb = R25.X._world(lanes=1)
        R25.X._open(I, R, hub, pa, pb, 1)
        self.assertIsNone(hub.shaper)
        self.assertEqual(hub.status(), OrderedDict([("settings raised to a floor (§5)", [])]))


def mutant_offer_drop_oldest(self, sender, ps, item, now):
    """The other reading: full, the oldest queued datagram of the sender goes, and the newcomer is queued."""
    self.run(now)
    n = len(item[2])
    while self.queued() + n > self.limit():
        if not self.q.get(sender):
            ps.count(RL.QUEUE_FULL)
            return "dropped"
        _a, _n, vps, _i = self.q[sender].pop(0)
        vps.count(RL.QUEUE_FULL)
        if not self.q[sender]:
            self._leave(sender)
    if sender not in self.q or not self.q[sender]:
        self.q[sender] = []
        self.active.append(sender)
        self.deficit[sender] = 0
    self.q[sender].append((now, n, ps, item))
    self.run(now)
    return "queued"


def mutant_offer_arrival_first(self, sender, ps, item, now):
    """A datagram that arrives at the instant one is due is judged before the shaper lets that one through."""
    n = len(item[2])
    if self.queued() + n > self.limit():
        ps.count(RL.QUEUE_FULL)
        self.run(now)
        return "dropped"
    if sender not in self.q or not self.q[sender]:
        self.q[sender] = []
        self.active.append(sender)
        self.deficit[sender] = 0
    self.q[sender].append((now, n, ps, item))
    self.run(now)
    return "queued"


class TestMutants(unittest.TestCase):
    def fails(self, obj, attr, new, record):
        old = getattr(obj, attr)
        setattr(obj, attr, new)
        try:
            with self.assertRaises(AssertionError):
                record()
        finally:
            setattr(obj, attr, old)

    def test_arriving_not_counted(self):
        # the arriving datagram left out of its sender's count: Y (600) does not outweigh X (1,000) and keeps its place,
        # but X arriving with 1,000 against Y's 600 would have X's own newest dropped and the arriving one queued
        def offer(self, sender, ps, item, now):
            self.run(now)
            n = len(item[2])
            while self.queued() + n > self.limit():
                by = OrderedDict((s, sum(x[1] for x in items)) for s, items in self.q.items() if items)
                most = max(by.values(), default=0)
                if by.get(sender, 0) >= most:
                    ps.count(RL.QUEUE_FULL)
                    return "dropped"
                victim = next(s for s, b in by.items() if b == most)
                _a, _n, vps, _i = self.q[victim].pop()
                vps.count(RL.QUEUE_FULL)
                if not self.q[victim]:
                    self._leave(victim)
            if sender not in self.q or not self.q[sender]:
                self.q[sender] = []
                self.active.append(sender)
                self.deficit[sender] = 0
            self.q[sender].append((now, n, ps, item))
            self.run(now)
            return "queued"
        self.fails(RL.Shaper, "offer", offer, lambda: drops_from_the_most(self))

    def test_no_1322_floor(self):
        self.fails(RL.Hub, "largest_on", lambda self, ps: ps.size + RL.ENVELOPE, lambda: largest_size_forwarded(self))

    def test_shaper_leaves_the_link_idle(self):
        # draft 26's lower bound: a shaper that spends only on 2 ms steps forwards 1,400 bytes each 2 ms (700,000 a second)
        from fractions import Fraction
        self.fails(RL.Shaper, "link_time", lambda self, n: Fraction(2, 1000), R25.en42)

    def test_queue_held_to_1_ms(self):
        # draft 23's floor gone: EN42 forwards nothing, and EN43's envelope is dropped
        held = lambda self: self.link_rate // 8 // 1000
        self.fails(RL.Shaper, "limit", held, R25.en42)
        self.fails(RL.Shaper, "limit", held, R25.en43)

    def test_no_shaping(self):
        # a datagram's time at link-rate taken as nothing: every envelope goes through at once
        self.fails(RL.Shaper, "link_time", lambda self, n: 0, R25.en42)

    def test_drop_the_oldest(self):
        self.fails(RL.Shaper, "offer", mutant_offer_drop_oldest, R25.en42)

    def test_arrival_before_release(self):
        self.fails(RL.Shaper, "offer", mutant_offer_arrival_first, R25.en42)

    def test_bucket_held_to_its_setting(self):
        # draft 24's floor gone: the 4,010-byte envelope is refused at §4 step 4
        self.fails(RL.Hub, "bucket_depth_in_use", lambda self, ps: self.bucket_depth, R25.en43)

    def test_status_silent(self):
        # draft 25: a raised setting not shown
        self.fails(RL.Hub, "status", lambda self: OrderedDict([("settings raised to a floor (§5)", [])]), R25.en43)

    def test_status_for_every_setting(self):
        # a setting at or above its floor shown too
        def every(self):
            return OrderedDict([("settings raised to a floor (§5)", [
                OrderedDict([("setting", "the per-set bucket's depth (bytes, each direction)"), ("set", self.bucket_depth),
                             ("in use", self.bucket_depth_in_use(ps))]) for ps in self.sets.values()])])
        self.fails(RL.Hub, "status", every, R25.en43)


if __name__ == "__main__":
    unittest.main()
