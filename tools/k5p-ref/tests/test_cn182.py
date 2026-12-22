"""Control draft 126: CN182's last sentence (every machine accepts the switch's re-root with the old signer's machine
removed or kept, §5.3), with mutations."""

import unittest

from k5pref.cplane import cn182 as C
from k5pref.cplane import entry as E

W = None


def world():
    global W
    if W is None:
        W = C.World()
    return W


def fails(test, patches):
    old = [(obj, attr, getattr(obj, attr)) for obj, attr, _new in patches]
    for obj, attr, new in patches:
        setattr(obj, attr, new)
    try:
        with test.assertRaises(AssertionError):
            C.check(C.run(world()))
    finally:
        for obj, attr, v in old:
            setattr(obj, attr, v)


ORIG = E.accept_reroot_two_tokens


class TestRecord(unittest.TestCase):
    def test_record(self):
        rec = C.cn182()
        self.assertEqual(list(rec["cases"]), ["RS- (S removed)", "RS+ (S kept)"])

    def test_the_two_differ_in_s_alone(self):
        a, b = (world().switch[n][1] for n in ("RS-", "RS+"))
        self.assertEqual([m.peer_id for m in b.members if m.peer_id != world().s_pid], [m.peer_id for m in a.members])
        self.assertEqual(a.removed, sorted(b.removed + [world().s_pid]))


class TestMutants(unittest.TestCase):
    def test_judges_by_the_rule(self):
        # a machine that refuses a switch whose state keeps two machines of role 5
        def accept(base, held_max, nid, se):
            rr = ORIG(base, held_max, nid, se)
            if rr.state.active == base.standby and len([m for m in rr.state.members if m.role == 5]) > 1:
                raise E.Rejected("mutant: a switch that keeps the old signer's machine")
            return rr
        fails(self, [(E, "accept_reroot_two_tokens", accept)])

    def test_refuses_the_removal(self):
        # a machine that refuses a re-root removing the signer's machine (the signer's own rule for ordinary entries)
        def accept(base, held_max, nid, se):
            rr = ORIG(base, held_max, nid, se)
            if any(m.role == 5 and m.peer_id in rr.state.removed for m in base.members):
                raise E.Rejected("mutant: the signer's machine removed")
            return rr
        fails(self, [(E, "accept_reroot_two_tokens", accept)])


if __name__ == "__main__":
    unittest.main()
