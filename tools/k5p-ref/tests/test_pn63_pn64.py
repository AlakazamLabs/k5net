"""Paths draft 32 (with K5P draft 109 and control drafts 146 and 147): PN63 on the clock and PN64 stepped, with mutations:
each rule has one, and a check must refuse it."""

import unittest

from k5pref import pathsm as PM, pn63 as P63, pn64 as P64, scenarios as SC


class NoTrim(PM.Machine):
    """Before draft 32: the hub's end of the door drops a list over 4 records or with a lane-1 record whole."""

    def on_cand(self, *a, **kw):
        kw["door"] = False
        return PM.Machine.on_cand(self, *a, **kw)


class HostFirst(PM.Machine):
    """The trimmed list's paths made host first, as on any other session."""

    def replace(self, t, peer, table, keep):
        self.as_listed.discard((peer, table))
        return PM.Machine.replace(self, t, peer, table, keep)


class ListOrder(PM.Machine):
    """The trim takes lane 0 in the list's order, reflexive and host alike."""

    def trim_door(self, records):
        out = []
        for r in records:
            if r[1] == 0 and r[2] not in [x[2] for x in out] and len(out) < 4:
                out.append(r)
        return out


class Twice(PM.Machine):
    """An address listed twice is used twice."""

    def trim_door(self, records):
        return ([r for r in records if r[0] == 2 and r[1] == 0] + [r for r in records if r[0] == 1 and r[1] == 0])[:4]


class TakesShort(PM.Machine):
    """A body one byte short read as far as it goes."""

    def on_cand_body(self, t, peer, session, newest, table, body, lanes, **kw):
        body = body + b"\0" * ((20 - (len(body) - 8) % 20) % 20)
        return PM.Machine.on_cand_body(self, t, peer, session, newest, table, body, lanes, **kw)


class Uncounted(PM.Machine):
    def count(self, why):
        if "limited session" not in why:
            PM.Machine.count(self, why)


class FullListWhenSuspended(P64.Member):
    def list_for(self, s):
        return self.full_list(s)


class OnEverySession(P64.Member):
    def sends_on(self, s):
        return True


class OrderMatters(PM.Machine):
    @staticmethod
    def same_list(a, b):
        return b is not None and a == b


def fails(test, fn):
    with test.assertRaises(AssertionError):
        fn()


class TestPN64(unittest.TestCase):
    def test_record(self):
        self.assertEqual(P64.pn64()["record"], "pn64-a-list-at-the-door")

    def test_no_trim(self):
        fails(self, lambda: P64.check_a(P64.case_a(NoTrim)))

    def test_host_first(self):
        fails(self, lambda: P64.check_a(P64.case_a(HostFirst)))

    def test_list_order(self):
        fails(self, lambda: P64.check_b(P64.case_b(ListOrder)))

    def test_twice(self):
        fails(self, lambda: P64.check_b(P64.case_b(Twice)))

    def test_short_body(self):
        fails(self, lambda: P64.check_c(P64.case_c(TakesShort)))

    def test_limited_uncounted(self):
        fails(self, lambda: P64.check_e(P64.case_e(Uncounted)))

    def test_member_full_list(self):
        fails(self, lambda: P64.check_f_both(P64.case_f(member=FullListWhenSuspended)))

    def test_member_every_session(self):
        fails(self, lambda: P64.check_f_both(P64.case_f(member=OnEverySession)))

    def test_member_order_matters(self):
        fails(self, lambda: P64.check_f_both(P64.case_f(cls=OrderMatters)))


class NoAskFromBehind(P63.Member):
    def asks_from_behind(self):
        return False


class TestPN63(unittest.TestCase):
    def test_record(self):
        self.assertEqual(P63.pn63()["record"], "pn63-the-door")

    def _patched(self, obj, attr, new):
        old = getattr(obj, attr)
        setattr(obj, attr, new)
        try:
            fails(self, lambda: P63.check(P63.pn63_run()))
        finally:
            setattr(obj, attr, old)

    def test_door_takes_no_cand(self):
        orig = SC.door_in_takes
        self._patched(SC, "door_in_takes", lambda ct, body: ct != 0x30 and orig(ct, body))

    def test_member_takes_no_cand_ack(self):
        orig = SC.door_from_hub_takes
        self._patched(SC, "door_from_hub_takes", lambda ct, body: ct != 0x31 and orig(ct, body))

    def test_no_trim(self):
        orig = PM.Machine.on_cand

        def no_trim(self, *a, **kw):
            kw["door"] = False
            return orig(self, *a, **kw)
        self._patched(PM.Machine, "on_cand", no_trim)

    def test_host_first_at_the_door(self):
        orig = PM.Machine.on_cand

        def host_first(self, *a, **kw):
            r = orig(self, *a, **kw)
            self.as_listed.clear()
            return r
        self._patched(PM.Machine, "on_cand", host_first)

    def test_replaced_session_kept(self):
        """K5P draft 109 (§5): the control-only session a newer one replaces kept beside it: H's frames on it are taken
        and M asks for the entry twice."""
        self._patched(P63.Member, "replace_in_slot", lambda self, sid: None)

    def test_frames_before_a_path(self):
        """M's frames on a new limited session sent before its table holds a Validated path."""
        self._patched(P63.Member, "has_path", lambda self, sid: True)

    def test_no_ask_from_behind(self):
        fails(self, lambda: P63.check(P63.pn63_run(member=NoAskFromBehind)))


if __name__ == "__main__":
    unittest.main()
