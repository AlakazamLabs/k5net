"""Control draft 146 (§7, "Two notices against one machine"): a machine that holds a notice in force remembers the ids of
the other notices against the same target that it refused only as a repeat, at most 15, the first that came, and forgets
them when its own notice ends; with mutations."""

import unittest

from k5pref.cplane import groupa78 as A, machine as MC, objects as O


def world():
    _g, W, chain, st, pids, _se, _st = A.world()
    return W, A.machine(W, chain, st, pids, []), pids


def notice(W, tok, b, target):
    n, _ = O.notice([W.w.tokens[tok]], W.network_id, bytes([b]) * 8, target, 0)
    return n


def run():
    W, m, pids = world()
    bravo = pids["bravo"]
    m.give_notice(notice(W, "tokA", 0x71, bravo), "hub", "n1 against bravo")
    for i in range(17):
        m.give_notice(notice(W, "tokB", 0x80 + i, bravo), "hub", "a repeat %d" % i)
    m.give_notice(notice(W, "tokA", 0x71, bravo), "hub", "n1 again")          # the same id: held, not a repeat
    first = m.known_notices(bravo)
    nid = bytes([0x71]) * 8
    del m.in_force[nid]                                                     # n1 ends here
    ended = m.known_notices(bravo)
    m.give_notice(notice(W, "tokC", 0x99, bravo), "hub", "n3 against bravo")
    again = m.known_notices(bravo)
    return first, ended, again


def check(r):
    first, ended, again = r
    assert first == [bytes([0x71]) * 8] + [bytes([0x80 + i]) * 8 for i in range(15)], [x.hex() for x in first]
    assert ended == [], ended
    assert again == [bytes([0x99]) * 8], again


class TestControl146(unittest.TestCase):
    def test_rule(self):
        check(run())

    def _fails(self, obj, attr, new):
        old = getattr(obj, attr)
        setattr(obj, attr, new)
        try:
            self.assertRaises(AssertionError, lambda: check(run()))
        finally:
            setattr(obj, attr, old)

    def test_no_memory(self):
        self._fails(MC.Machine, "remember_repeat", lambda self, n: None)

    def test_no_limit(self):
        self._fails(MC, "OTHER_NOTICES", 64)

    def test_not_forgotten(self):
        self._fails(MC.Machine, "known_notices", lambda self, target: [nid for nid, n in sorted(self.in_force.items())
                                                                         if n["target"] == target]
                    + list(self.other_notices.get(target, [])))


if __name__ == "__main__":
    unittest.main()
