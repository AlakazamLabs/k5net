"""Control draft 126: CN183 (a tool's signature is no object's, §1), with mutations."""

import unittest

from k5pref.cplane import cn183 as C, entry as E, objects as O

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


def label_blind(orig):
    """A verifier that also takes the tool's label where the spec's is asked: the label not part of what is judged."""
    return lambda public, label, obj, sig: orig(public, label, obj, sig) or orig(public, C.TOOL_LABEL, obj, sig)


class TestRecord(unittest.TestCase):
    def test_record(self):
        rec = C.cn183()
        self.assertEqual(rec["tool label"], "k5net tool")
        self.assertTrue(rec["tool label"].startswith("k5net "))


class TestMutants(unittest.TestCase):
    def test_heartbeat_label_blind(self):
        fails(self, [(O, "hybrid_verify", label_blind(O.hybrid_verify))])

    def test_cosign_label_blind(self):
        fails(self, [(E, "hybrid_verify", label_blind(E.hybrid_verify))])


if __name__ == "__main__":
    unittest.main()
