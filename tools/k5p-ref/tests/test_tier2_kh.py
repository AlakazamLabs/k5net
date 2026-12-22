"""Part KH, the end of a hold (control §4.3, §5.4, §8.1): all 24 tier 2 cases judged line for line by the reference's own
machine and hubs, and six mutations."""

import glob
import json
import os
import unittest

from k5pref.cplane import heldcase as K

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = sorted(glob.glob(os.path.join(HERE, "cases", "control", "tier2", "t2-kh-*.json")))


def load():
    out = []
    for p in CASES:
        with open(p) as f:
            out.append(json.load(f))
    return out


def disagreeing(full=False):
    """The cases that disagree: by m1's lines and the end (the harness's rule), or by every line of the trace."""
    bad = []
    for c in load():
        try:
            r = K.judge(c)
        except AssertionError:
            bad.append(c["id"])
            continue
        ok = (r["trace agrees"] if full else r["m1's lines agree"]) and r["at the end agrees"]
        if not ok:
            bad.append(c["id"])
    return bad


def two_hubs(answers):
    """HUBLIST h1,h2; one ended hold; `answers` of the two hubs answer whole. Returns what m1 applied."""
    log = []
    m = K.Machine("m1", "b0", [], ["h1", "h2"], log)
    m.hold("ht", ["t3"], "one", True)
    sent = []
    send = lambda frm, to, f: sent.append((frm, to, f))
    for h in answers:
        m.ask(h, send)
        m.receive(h, ("END", "1", "b0", "-", "-", "-"), send)
    return m.applied


class TestKH(unittest.TestCase):
    def test_all_24(self):
        self.assertEqual(len(CASES), 24)
        self.assertEqual(disagreeing(full=True), [])

    def test_two_hubs_need_both(self):
        self.assertIsNone(two_hubs(["h1"]))
        self.assertEqual(two_hubs(["h1", "h2"]), "ht")


class TestMutants(unittest.TestCase):
    def _fails(self, cls, attr, new, full=False, check=None):
        old = getattr(cls, attr)
        setattr(cls, attr, new)
        try:
            if check is not None:
                with self.assertRaises(AssertionError):
                    check()
            else:
                self.assertTrue(disagreeing(full=full), "the mutant is caught by no case")
        finally:
            setattr(cls, attr, old)

    def test_an_answer_counts_before_its_held_end(self):
        """The rule of drafts up to 58: an answer ends with its HEAD."""
        self._fails(K.Machine, "ends_answer", lambda self, f: f[0] in ("END", "HEAD"))

    def test_a_held_end_for_another_nonce_counts(self):
        """The nonce is not checked: a HELD_END is taken as the answer to the hub's last ask."""
        self._fails(K.Machine, "which_ask", lambda self, hub, n: self.nonce.get(hub))

    def test_half_the_hubs_suffice(self):
        """Half is not more than half: caught by the two-hub test of the reference's own, and by T2-KH-22 to 24 (CN140,
        even hub lists), each of them."""
        def check():
            assert two_hubs(["h1"]) is None
        self._fails(K.Machine, "enough", lambda self, c: c * 2 >= len(self.hublist), check=check)
        old = K.Machine.enough
        K.Machine.enough = lambda self, c: c * 2 >= len(self.hublist)
        try:
            self.assertEqual(disagreeing(), ["T2-KH-22", "T2-KH-23", "T2-KH-24"])
        finally:
            K.Machine.enough = old

    def test_an_objection_binds_by_entry_id(self):
        """Drafts 60 to 64: an objection stops the one re-root it names, and marks no key."""
        def by_entry_id(self, rr, keys, base):
            if base == self.base and rr in self.held:
                self.drop(rr)
        self._fails(K.Machine, "on_objection", by_entry_id)

    def test_a_kept_objection_is_evicted(self):
        """A store by entry_id that keeps one and evicts the oldest (at the hubs): T2-KH-20's hub then answers with sn2,
        not sn. m1's own lines do not move (the objection marks the same two keys), so this is caught on the whole
        trace."""
        def evicting(self, rr, keys):
            if any(r == rr for r, _k in self.objections):
                return False
            self.objections = [(rr, list(keys))]
            return True
        self._fails(K.Hub, "keep_objection", evicting, full=True)

    def test_named_objected_keys_ignored(self):
        self._fails(K.Machine, "named_objected", lambda self, objected: [])


if __name__ == "__main__":
    unittest.main()
