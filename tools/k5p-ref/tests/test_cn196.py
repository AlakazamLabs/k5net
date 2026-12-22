"""Control draft 136: CN196 (the machine whose device key is replaced, §3.4), with mutations: each rule has one, and
the record's check must refuse it."""

import unittest

from k5pref.cplane import cn196 as C


class KeepsSessions(C.Device):
    """Its sessions and pair keys kept across the new peer_id."""

    def becomes_new(self, now):
        s, k = dict(self.sessions), dict(self.pair_keys)
        super().becomes_new(now)
        self.sessions.update(s)
        self.pair_keys.update(k)


class NoTakeUpAtStart(C.Device):
    def start_after_stop(self):
        self.up = True


class TakesAnyKey(C.Device):
    """An entry naming a key it does not hold taken up all the same."""

    def takes_up(self, record_device):
        return True


class RotationSurvives(C.Device):
    def end_rotation_for_old_id(self, old):
        pass


class KeepsOldPrivate(C.Device):
    def becomes_new(self, now):
        old = self.device
        super().becomes_new(now)
        self.private.append(old)


class HeadStays(C.Device):
    """The 0x04 applied without moving M's head: a binding after it is built on E5."""

    def take_entry(self):
        pass


class TestCN196(unittest.TestCase):
    def test_record(self):
        self.assertEqual(C.cn196()["record"], "node-device-key-replaced")

    def refused(self, case, cls):
        self.assertRaises(AssertionError, C.check, C.run(case, cls), case)

    def test_keeps_sessions(self):
        self.refused("a", KeepsSessions)

    def test_keeps_old_private(self):
        self.refused("a", KeepsOldPrivate)

    def test_no_take_up_at_start(self):
        self.refused("b", NoTakeUpAtStart)

    def test_takes_any_key(self):
        self.refused("c", TakesAnyKey)

    def test_head_stays(self):
        x = C.run("d", HeadStays)
        self.assertEqual([s[1] for s in x["submissions (t, body, SUBMIT_RESULT)"] if s[0] == 200],
                         ["B2 (on E5, counter 5, K')"])
        self.assertRaises(AssertionError, C.check, x, "d")

    def test_rotation_survives(self):
        self.refused("d", RotationSurvives)


if __name__ == "__main__":
    unittest.main()
