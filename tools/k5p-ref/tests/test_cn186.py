"""Control draft 128: CN186 (a machine that starts as the signer and was not the signer before, §5.2), with mutations,
two of which are the row's own and are checked against its words."""

import unittest

from k5pref.cplane import cn186 as C
from k5pref.cplane.signer import Signer

W = None


def world():
    global W
    if W is None:
        W = C.World()
    return W


def run_all():
    return {"(%s)" % k: C.run(world(), k) for k in C.CASES}


class Patched:
    def __init__(self, start):
        self.start = start

    def __enter__(self):
        self.old = Signer.start
        Signer.start = self.start
        return self

    def __exit__(self, *a):
        Signer.start = self.old


ORIG = Signer.start


def from_nothing(self, lost, est=None):
    """Draft 127's rule: the saved value and nothing else; with none, 0."""
    rt, self.reroot_time = self.reroot_time, None
    ORIG(self, lost, est=None)
    self.reroot_time = rt


def reroot_alone(self, lost, est=None):
    """The saved value or the last re-root's time, the machine's est left out."""
    ORIG(self, lost, est=None)


def est_replaces_saved(self, lost, est=None):
    if est is not None:
        self.time = None
    ORIG(self, lost, est=est)


def times(test):
    """§5.2 L378: the highest of the saved value, the machine's est and the last re-root's time."""
    for saved, est, rr, want in ((1000, 900, None, 1000), (None, 10030, 10000, 10030), (None, None, 10000, 10000),
                                 (11000, 10500, 10000, 11000), (None, 11000, None, 11000)):
        s = C.FirstSigner(world(), [])
        s.time, s.reroot_time = saved, rr
        s.start(False, est=est)
        test.assertEqual(s.time, want, (saved, est, rr))


class TestRecord(unittest.TestCase):
    def test_record(self):
        rec = C.cn186()
        self.assertEqual(rec["record"], "node-signer-first-start")
        self.assertEqual(list(rec["cases"]), ["(a)", "(b)", "(c)"])

    def test_times(self):
        times(self)


class TestMutants(unittest.TestCase):
    def test_from_nothing(self):
        with Patched(from_nothing):
            x = run_all()
        with self.assertRaises(AssertionError):
            C.check(x)
        # the row: issued 1, 2, 3 ..., M refuses each, and no lease holds again
        for k in ("(a)", "(b)", "(c)"):
            hb = x[k]["S2's heartbeats (t, issued, signer_gen, at M, bytes)"]
            self.assertEqual([h[1] for h in hb], [1, 61, 121], k)
            self.assertTrue(all(h[3] == "REFUSE" for h in hb), k)
        self.assertFalse(any(r["M's lease of 900 s holds"] for r in x["(b)"]["trace"] if r["t"] > 1000))

    def test_reroot_alone(self):
        with Patched(reroot_alone):
            x = run_all()
        with self.assertRaises(AssertionError):
            C.check(x)
        # the row: in (b) the first heartbeat has issued 10,001, M accepts it with est - top 999 or more, and the lease
        # of 900 s does not hold, then or later
        b = x["(b)"]
        hb = b["S2's heartbeats (t, issued, signer_gen, at M, bytes)"]
        self.assertEqual(hb[0][1:4], [10001, 2, "ACCEPT"])
        later = [r for r in b["trace"] if r["t"] > 1000]
        self.assertTrue(later and all(r["M's est - top"] >= 999 and not r["M's lease of 900 s holds"] for r in later))

    def test_est_replaces_saved(self):
        with Patched(est_replaces_saved):
            with self.assertRaises(AssertionError):
                times(self)


if __name__ == "__main__":
    unittest.main()
