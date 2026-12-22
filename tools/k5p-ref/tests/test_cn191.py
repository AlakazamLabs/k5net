"""Control draft 131: CN191 (a machine that slept a day), with mutations; the row's own is checked against its words."""

import unittest

from k5pref.cplane import cn191 as C

W = None


def world():
    global W
    if W is None:
        W = C.World()
    return W


def second_by_second(cls):
    """The row's own: the day is run second by second in the second the timers run again."""
    class Mut(cls):
        def sleep(self, gap):
            self.stamp = self.t + gap
            for _ in range(gap - 1):
                self.second()
            self.stamp = None
            self.second()
    return Mut


def gap_not_counted(cls):
    """The clock stops with the timers: signer time and est do not go on by the gap."""
    class Mut(cls):
        def sleep(self, gap):
            self.t += gap - 1
            self.second()
    return Mut


def grid_save(cls):
    """Saves only on the 60-second grid it kept before the sleep, not at once on waking."""
    class Mut(cls):
        def on_save(self, timer):
            if self.t % C.SAVE_EVERY:
                self.due[timer] = self.t - self.t % C.SAVE_EVERY + C.SAVE_EVERY
                return
            super().on_save(timer)
    return Mut


def minutes_moved(cls):
    """Draft 131's record: the save made on waking moves the minutes; the next is 60 s after it."""
    class Mut(cls):
        def on_save(self, timer):
            super().on_save(timer)
            self.due[timer] = self.t + C.SAVE_EVERY
    return Mut


def no_save_before_heartbeat(cls):
    """Draft 131's signer: its time saved only at the minutes (and on waking), not before each heartbeat is sent."""
    class Mut(cls):
        def save(self, why):
            if why != "before its heartbeat is sent":
                super().save(why)
    return Mut


class TestCN191(unittest.TestCase):
    def test_record(self):
        self.assertEqual(C.cn191()["record"], "node-slept-a-day")

    def test_once(self):
        a = C.run(C.SignerBox(world()))
        C.check_a(a)
        d = a["done in that second"]
        self.assertEqual([d["HEAD to ha"], d["HEAD to hb"], d["TIME to ha"], d["TIME to hb"], d["heartbeats signed"]],
                         [1, 1, 1, 1, 1])
        self.assertEqual(a["at the end of the second they run again"]["signer time"], 96630)
        b = C.run(C.MemberBox(world()))
        C.check_b(b)
        self.assertEqual(b["at the end of the second they run again"]["est"], 95600)

    def test_second_by_second(self):
        # the row's own: about 1,200 TIME rounds and 1,440 HEADs to each hub, and 1,440 heartbeats, in that second
        a = C.run(second_by_second(C.SignerBox)(world()))
        d = a["done in that second"]
        self.assertEqual([d["HEAD to ha"], d["HEAD to hb"], d["heartbeats signed"]], [1440, 1440, 1440])
        self.assertTrue(1200 <= d["TIME to ha"] == d["TIME to hb"] <= 1240, d)
        self.assertRaises(AssertionError, C.check_a, a)
        b = C.run(second_by_second(C.MemberBox)(world()))
        self.assertEqual(b["done in that second"]["HEAD to ha"], 1440)
        self.assertRaises(AssertionError, C.check_b, b)

    def test_gap_not_counted(self):
        self.assertRaises(AssertionError, C.check_a, C.run(gap_not_counted(C.SignerBox)(world())))
        self.assertRaises(AssertionError, C.check_b, C.run(gap_not_counted(C.MemberBox)(world())))

    def test_grid_save(self):
        # M only: S's heartbeat in its waking second saves its time anyway (draft 132)
        self.assertRaises(AssertionError, C.check_b, C.run(grid_save(C.MemberBox)(world())))

    def test_saved_values(self):
        # draft 132, as the replay found them: (a) 10,211 before the sleep, not 10,210; (a) and (b) the
        # saves after the waking second at 86,640 s and 86,700 s, not 86,660 s and 86,720 s
        a = C.run(C.SignerBox(world()))
        self.assertEqual(a["before the sleep"]["saved signer time"], 10211)
        mins = [l[0] for l in a["lines (t, machine, what)"] if l[0] > 86600 and l[2] == C.SignerBox.SAVES
                and l[4] == "(a whole minute of its running time)"]
        self.assertEqual(mins, [86640, 86700])
        b = C.run(C.MemberBox(world()))
        self.assertEqual([l[0] for l in b["lines (t, machine, what)"] if l[0] > 86600 and l[2] == C.MemberBox.SAVES],
                         [86640, 86700])

    def test_minutes_moved(self):
        for cls, check in ((C.SignerBox, C.check_a), (C.MemberBox, C.check_b)):
            x = C.run(minutes_moved(cls)(world()))
            self.assertRaises(AssertionError, check, x)

    def test_no_save_before_heartbeat(self):
        x = C.run(no_save_before_heartbeat(C.SignerBox)(world()))
        self.assertEqual(x["before the sleep"]["saved signer time"], 10210)
        self.assertRaises(AssertionError, C.check_a, x)


if __name__ == "__main__":
    unittest.main()
