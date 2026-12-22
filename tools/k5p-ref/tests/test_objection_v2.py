"""Control draft 65, §5.4: the objection is version 2 and binds by approving key (CN80's new part, CN113, CN148)."""

import os
import unittest

from k5pref.cplane import rerootcase as RC, tier1

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = os.path.join(HERE, "cases", "control")

DEFS = ["DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF sn 30 t1,t2 n1 t1,t2,t3 n1,n2",       # two tokens, brand-new signer keys: held
        "DEF sn2 31 t1,t2 n2 t1,t2,t3 n2,n1",      # ANOTHER brand-new re-root by the same two tokens
        "DEF sn3 32 t1,t3 s3 t1,t2,t3 s3,s5",      # one objected key and a third token
        "DEF sb 33 t1,t2 s2 t1,t2,t3 s2,s1",       # co-signed by the base's standby (§5.3): not brand-new
        "BASE m1 e0"]


_G = []


def gen():
    if not _G:
        g = tier1.Gen(CASES)
        g.run()
        _G.append(g)
    return _G[0]


def run(events):
    g = gen()
    case = {"id": "draft-65", "definitions": DEFS, "events": events, "trace": [], "at the end": {}}
    W, _o, log, end, _why = RC.run_case(g, case)
    return log, end


class TestObjectionByKey(unittest.TestCase):
    def test_marks_keys(self):
        log, end = run(["m1 VETO obj:sn@s1", "m1 DELIVER sn", "m1 DELIVER sn2", "m1 DELIVER sn3", "m1 DELIVER sb"])
        out = [l for l in log if l.startswith(">")]
        self.assertEqual(out, ["> REFUSE m1 sn", "> REFUSE m1 sn2", "> REFUSE m1 sn3", "> APPLY m1 sb"])
        self.assertEqual(end["m1"]["last re-root"], "sb")

    def test_old_rule_fails(self):
        gen()
        """Mutant (draft 64): an objection stops only the re-root its entry_id names. sn2 is then held, and the test
        above fails."""
        orig = RC.Machine._objected_stops

        def by_entry_id(self, name):
            return any(ob[34:66] == self.W.ent[name]["id"] for ob in self.objected.values())
        RC.Machine._objected_stops = by_entry_id
        try:
            log, _end = run(["m1 VETO obj:sn@s1", "m1 DELIVER sn", "m1 DELIVER sn2"])
            self.assertIn("> HOLD m1 sn2", log)
        finally:
            RC.Machine._objected_stops = orig

    def test_version_1_refused(self):
        g = gen()
        W = RC.World(g, {"id": "v1", "definitions": DEFS})
        hyb = W.K.sig["s1"]
        head = bytes([0x14, 1]) + W.nid + W.ent["sn"]["id"] + hyb.ed_pk
        v1 = head + hyb.sign(b"k5r object", head)
        self.assertEqual(len(v1), RC.OBJ_V1_LEN)
        self.assertIsNone(RC.objection_check(v1, W.nid, W.ent["e0"]["state"]))
        self.assertIsNotNone(RC.objection_check(W.objection("sn", "s1"), W.nid, W.ent["e0"]["state"]))
        self.assertEqual(len(W.objection("sn", "s1")), 3539)


if __name__ == "__main__":
    unittest.main()
