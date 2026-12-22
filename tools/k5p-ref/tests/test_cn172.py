"""Control drafts 104, 105 and 107: CN172 (a machine behind the door carries notices), with mutations."""

import os
import tempfile
import unittest

from k5pref.cplane import cn172 as C


def world(**kw):
    return type("Mutant", (C.World,), kw)


class TestRecord(unittest.TestCase):
    def test_the_file(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as d:
            C.main(d)
            with open(os.path.join(d, "node-door-notices.json")) as a, \
                    open(os.path.join(here, "vectors", "control", "node", "node-door-notices.json")) as b:
                self.assertEqual(a.read(), b.read())


class TestMutants(unittest.TestCase):
    def test_no_handshake_after_its_own_notice(self):
        with self.assertRaises(AssertionError):
            C.case_a(world(HANDSHAKE="never"))
        with self.assertRaises(AssertionError):
            C.case_c(world(HANDSHAKE="never"))

    def test_a_handshake_every_time(self):
        with self.assertRaises(AssertionError):
            C.case_a(world(HANDSHAKE="every"))

    def test_passed_back_to_the_hub_it_came_from(self):
        """(d), draft 107: the notice from H1 passed back to H1, and a handshake with it."""
        with self.assertRaises(AssertionError):
            C.case_d(world(PASS_BACK=True))

    def test_a_file_treated_as_from_one_hub(self):
        """(b), draft 107: a file came on no session; a build that counts it as from H1 passes it to H2 only."""
        orig = C.World.m_acts

        def m_acts(self, now, who, came_from=None):
            return orig(self, now, who, came_from if came_from is not None else "H1")
        with self.assertRaises(AssertionError):
            C.case_b(False, world(m_acts=m_acts))

    def test_own_notice_first_on_a_new_session(self):
        """The notice against M given before X: at a hub that lacked both, X goes into the erased session."""
        orig = C.World.on_new_session

        def first(self, h, sess, now):
            held = self.m_held
            self.m_held = [w for w in held if w == "M"] + [w for w in held if w != "M"]
            try:
                frames = orig(self, h, sess, now)
            finally:
                self.m_held = held
            return sorted(frames, key=lambda f: f[2] != C.body("M"))
        with self.assertRaises(AssertionError):
            C.case_b(True, world(on_new_session=first))


if __name__ == "__main__":
    unittest.main()
