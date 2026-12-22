"""Control drafts 83 and 84, §9.2 step 7 "The fetch." (L660): CN158 as node records (node-fetch, node-fetch-big), the
log check that reads a record by itself, each rule, and the mutations."""

import unittest

from k5pref.cplane import joinfetch as F
from k5pref.cplane.join import World, honest_run
from k5pref.cplane.tier1 import Gen
from tests.test_control82 import HERE

import os

_W = []


def world():
    if not _W:
        g = Gen(os.path.join(HERE, "cases", "control"))
        W = World(g, g.run())
        _W.append((W, honest_run(W)[4]))
    return _W[0]


_R = {}


def rec(big):
    if big not in _R:
        W, comp = world()
        _R[big] = F.node_fetch(W, comp, big=big, lose=() if big else ("p128",))
    return _R[big]


def asks(log):
    return [l.split("GET_ENTRIES ")[1] for l in log if l.startswith("> SEND") and " joiner hub GET_ENTRIES " in l]


class TestFetch(unittest.TestCase):
    def test_asks(self):
        """From 0, then after the 64th frame from p63's epoch (63), then after the 64th frame from p126's (125: R shares
        p63's epoch), then 5 s after p127 was taken (p128 lost) from p127's epoch (126)."""
        r = rec(False)
        self.assertEqual(asks(r["log"]), ["from_epoch=0 count=64 want=0", "from_epoch=63 count=64 want=0",
                                          "from_epoch=125 count=64 want=0", "from_epoch=126 count=64 want=0"])
        self.assertEqual(sum(1 for l in r["log"] if l.startswith("> IDLE joiner")), 1)
        self.assertEqual(r["entries"]["R"]["epoch"], r["entries"]["p63"]["epoch"])

    def test_the_entry_it_has_comes_again_and_is_dropped(self):
        log = rec(False)["log"]
        self.assertIn("> DROP joiner p63 (not the next of its chain)", log)
        self.assertEqual(log.count("> APPLY joiner p63"), 1)

    def test_big_announcement_again_starts_no_fetch(self):
        log = rec(True)["log"]
        parts0 = [l for l in log if l.startswith("> SEND") and "GET_PART R offset=0" in l]
        self.assertEqual(len(parts0), 1)
        self.assertGreaterEqual(log.count("> DROP joiner R (an announcement of an entry on its chain: no fetch)"), 1)

    def test_joined_then_asks(self):
        log = rec(True)["log"]
        j = log.index(next(l for l in log if l.startswith("> JOINED joiner R")))
        nxt = next(l for l in log[j:] if l.startswith("> SEND") and " joiner hub " in l)
        self.assertIn("GET_ENTRIES from_epoch=63 ", nxt)

    def test_no_ask_after_the_add(self):
        for big in (False, True):
            log = rec(big)["log"]
            a = log.index("> APPLY joiner add")
            self.assertFalse([l for l in log[a:] if " joiner hub GET_ENTRIES " in l])

    def test_the_check_reads_faults(self):
        """The log check finds an ask from one above, a missing ask, and a twice-taken entry, in an edited log."""
        r = rec(False)
        epochs = {n: e["epoch"] for n, e in r["entries"].items()}
        log = list(r["log"])
        i = next(i for i, l in enumerate(log) if "GET_ENTRIES from_epoch=63 " in l)
        bad = log[:i] + [log[i].replace("from_epoch=63", "from_epoch=64")] + log[i + 1:]
        self.assertTrue(any("not 63" in f for f in F.check_fetch_log(bad, epochs)))
        self.assertTrue(F.check_fetch_log(log[:i] + log[i + 1:], epochs))
        k = log.index("> APPLY joiner p5")
        self.assertTrue(any("taken twice" in f for f in F.check_fetch_log(log + [log[k]], epochs)))


class TestMutants(unittest.TestCase):
    def _fails(self, attr, new, big=False):
        W, comp = world()
        old = getattr(F.JoinerNode, attr)
        setattr(F.JoinerNode, attr, new)
        try:
            with self.assertRaises(AssertionError):
                F.node_fetch(W, comp, big=big, lose=() if big else ("p128",), until_ms=30000)
        finally:
            setattr(F.JoinerNode, attr, old)

    def test_asks_once(self):
        old = F.JoinerNode.ask

        def once(self):
            if self.asks == 0:
                old(self)
        self._fails("ask", once)

    def test_from_one_above(self):
        """It never fetches R (at p63's epoch): every answer after the first starts above it."""
        self._fails("ask_from", lambda self: self.chain[-1][1].body.epoch + 1 if self.chain else 0)

    def test_counts_its_chain(self):
        self._fails("full", lambda self: len(self.chain) - self.chain_at_ask >= F.COUNT)

    def test_never_asks_after_a_loss(self):
        self._fails("tick", lambda self, now: None)

    def test_a_repeated_announcement_is_fetched_again(self):
        self._fails("on_chain_announcement", lambda self, eid: False, big=True)


if __name__ == "__main__":
    unittest.main()
