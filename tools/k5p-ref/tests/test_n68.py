"""K5P draft 68: N68, a previous session's limit holds from its instant, with mutations."""

import unittest

from k5pref import clock as CK, n68 as N
from k5pref.mstime import ms


class TestRecord(unittest.TestCase):
    def test_n68(self):
        N.n68()


class TestMutants(unittest.TestCase):
    def _fails(self, new):
        orig = CK.TMachine._past_keep
        CK.TMachine._past_keep = new
        try:
            with self.assertRaises(AssertionError):
                N.n68()
        finally:
            CK.TMachine._past_keep = orig

    def test_judged_only_by_the_timer(self):
        """A previous session is refused only once KEEP_PREVIOUS's timer has erased it (the machine before draft 68)."""
        self._fails(lambda self, sess, now: False)

    def test_taken_at_the_limit(self):
        """The limit's own instant taken as inside it."""
        def after(self, sess, now):
            if sess not in self.previous:
                return False
            last = max(sess.last_rx, sess.prev_at if sess.prev_at is not None else sess.last_rx)
            return ms(now) > ms(last) + ms(CK.KEEP_PREVIOUS)
        self._fails(after)


if __name__ == "__main__":
    unittest.main()
