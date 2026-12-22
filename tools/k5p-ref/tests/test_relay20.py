"""Relay draft 20 and K5P draft 86 (§4.8): EN40 (a removed path's small_path mark is forgotten; the cookie for its name is
kept), and EN38 (a) under it, with mutations."""

import unittest

from k5pref import relay as RL, relay18, relay20 as R


class TestEN40(unittest.TestCase):
    def test_record(self):
        R.en40()

    def test_en38_under_draft_20(self):
        relay18.en38()


class TestMutants(unittest.TestCase):
    def switch(self, name, value, fn):
        old = getattr(RL, name)
        setattr(RL, name, value)
        try:
            with self.assertRaises(AssertionError):
                fn()
        finally:
            setattr(RL, name, old)

    def test_mark_kept_with_the_name(self):
        """Before draft 20: the mark stays with the name: (a), (c) and EN38 (a) fail."""
        for c in "ac":
            self.switch("FORGET_MARK", False, lambda: R.check(c, R.run(c)))
        self.switch("FORGET_MARK", False, relay18.en38)

    def test_no_mark_from_the_grant(self):
        """A new path's mark not taken from its grant's size: (b) fails."""
        self.switch("SMALL_BELOW", 0, lambda: R.check("b", R.run("b")))

    def test_cookie_forgotten_with_the_path(self):
        """The cookie taken as a fact about the path: every case fails."""
        orig = RL.RelayPeer.__dict__["_path_gone"]

        def gone(self, k, now):
            p = self.path_of.get(k)
            if p is not None and self.k5p is not None:
                self.k5p.cookies.pop((p[1], 0), None)
            return orig(self, k, now)
        RL.RelayPeer._path_gone = gone
        try:
            for c in "abc":
                with self.assertRaises(AssertionError):
                    R.check(c, R.run(c))
        finally:
            RL.RelayPeer._path_gone = orig


if __name__ == "__main__":
    unittest.main()
