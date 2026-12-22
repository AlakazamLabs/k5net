"""Control draft 147: CN201 (a suspended machine asks each hub what is on hold, §7 and §8's table), with mutations: each
rule has one, and a case's check must refuse it."""

import unittest

from k5pref.cplane import cn201 as C


def member(**rules):
    """A Member whose named rules answer as given (a mutation of each)."""
    return type("Mutant", (C.Member,), {k: (lambda v: lambda self, *a: v)(v) for k, v in rules.items()})


class NoNewNonce(C.Member):
    """A repeat with the nonce of the ask it repeats."""

    def new_nonce(self):
        return self.nonce or C.Member.new_nonce(self)


class ForTheHub(C.Member):
    """The repeats counted for the hub (as a hold's end counts them), on its newest session, and a new session's ask
    leaving them running."""

    def new_ask_ends_older(self):
        return False

    def repeat_on(self, s):
        return self.hub_session()


class AsksGoOn(C.Member):
    def on_session(self, s):
        if not self.in_force and s.other("M") == "H":
            self.ask(s, "a later session (the suspension over)")
            return
        C.Member.on_session(self, s)


class AnnouncingHub(C.Hub):
    def announces_new_reroot(self):
        return True


class TestCN201(unittest.TestCase):
    def test_record(self):
        self.assertEqual(C.cn201()["record"], "node-asks-behind-the-door")

    def fails(self, case, cls):
        self.assertRaises(AssertionError, C.check, C.run(case, cls), case)

    def test_no_ask_on_a_later_session(self):
        for case in "abe":
            self.fails(case, member(asks_on_each_session=False))

    def test_no_ask_when_it_comes_into_force(self):
        self.fails("c", member(asks_at_in_force=False))

    def test_an_ask_at_a_head(self):
        self.fails("b", member(asks_at_head=True))
        self.fails("d", member(asks_at_head=True))

    def test_the_notice_before_the_ask(self):
        self.fails("c", member(ask_before_notice=False))
        self.fails("a", member(ask_before_notice=False))

    def test_the_older_sessions_repeats_go_on(self):
        self.fails("c", ForTheHub)

    def test_one_nonce(self):
        self.fails("d", NoNewNonce)

    def test_asks_after_the_reinstate(self):
        """The asks go on after the suspension has ended (at a later session; the reinstate's erasures, K5P §2, leave
        the older session's repeats nowhere to go)."""
        self.fails("f", AsksGoOn)

    def test_no_repeats(self):
        old = C.RESENDS
        C.RESENDS = ()
        try:
            self.fails("d", C.Member)
        finally:
            C.RESENDS = old

    def test_a_reroot_announced_on_the_door(self):
        old = C.Hub
        C.Hub = AnnouncingHub
        try:
            self.fails("b", C.Member)
        finally:
            C.Hub = old

    def test_the_door_drops_the_veto(self):
        orig = C.door_in_takes
        C.door_in_takes = lambda ct, body: ct != 0x1A and orig(ct, body)
        try:
            self.fails("g", C.Member)
        finally:
            C.door_in_takes = orig


if __name__ == "__main__":
    unittest.main()
