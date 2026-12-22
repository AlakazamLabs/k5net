"""The ML-DSA-65 edge vectors (vectors/control/mldsa-edge): the production verifier refuses
each edge signature and accepts the valid ones; each has a correct challenge (the lax
verifier accepts it); the signatures come again from their stated inputs; and the
production signer has no test switch."""

import inspect
import json
import os
import unittest

from k5pref import mldsa_edge as X
from k5pref.primitives import mldsa as M

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(HERE, "vectors", "control", "mldsa-edge")


def load(name):
    with open(os.path.join(OUT, name + ".json")) as f:
        return json.load(f)


class TestZBound(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = load("z-bound")
        cls.pk, cls.sk = M.keygen(bytes.fromhex(cls.v["key"]["seed"]))
        cls.msg = bytes.fromhex(cls.v["message"])

    def test_verdicts(self):
        self.assertEqual(self.v["key"]["pk"], self.pk.hex())
        want = {"z_over": False, "z_exactly_at_the_bound": False, "z_just_below": True}
        for name, ok in want.items():
            with self.subTest(name):
                sig = bytes.fromhex(self.v["cases"][name]["signature"])
                self.assertEqual(M.verify(self.pk, self.msg, sig), ok)
                self.assertTrue(X.lax_verify(self.pk, M._m_prime(self.msg, b""), sig))

    def test_norms(self):
        c = self.v["cases"]
        for name in c:
            sig = bytes.fromhex(c[name]["signature"])
            _ct, z, _h = M.sig_decode(sig)
            self.assertEqual(max(abs(x) for p in z for x in p), c[name]["max_abs_z"])
        self.assertGreater(c["z_over"]["max_abs_z"], X.BOUND)
        self.assertEqual(c["z_exactly_at_the_bound"]["max_abs_z"], X.BOUND)
        self.assertLess(c["z_just_below"]["max_abs_z"], X.BOUND)

    def test_made_again_from_the_inputs(self):
        Mp = M._m_prime(self.msg, b"")
        for name in ("z_over", "z_exactly_at_the_bound", "z_just_below"):
            r = self.v["cases"][name]
            sig, _zc, kappa, _t = X.sign_test_only(self.sk, Mp, bytes.fromhex(r["rnd"]), skip_z_check=True)
            self.assertEqual(sig.hex(), r["signature"], name)
            self.assertEqual(kappa, r["kappa_of_the_attempt_taken"])
        r = self.v["cases"]["z_just_below"]
        self.assertEqual(M.sign(self.sk, self.msg, b"", bytes.fromhex(r["rnd"])).hex(), r["signature"])
        r = self.v["cases"]["z_over"]
        self.assertNotEqual(M.sign(self.sk, self.msg, b"", bytes.fromhex(r["rnd"])).hex(), r["signature"])


class TestHint(unittest.TestCase):
    def test_verdicts(self):
        v = load("hint-noncanonical")
        pk, _sk = M.keygen(bytes.fromhex(v["key"]["seed"]))
        msg = bytes.fromhex(v["message"])
        good = bytes.fromhex(v["valid"]["signature"])
        self.assertTrue(M.verify(pk, msg, good))
        h = M.hint_bit_unpack(good[X.HINT_OFF:])
        for name, r in v["cases"].items():
            with self.subTest(name):
                sig = bytes.fromhex(r["signature"])
                self.assertEqual(sig[:X.HINT_OFF], good[:X.HINT_OFF])
                self.assertIsNone(M.hint_bit_unpack(sig[X.HINT_OFF:]))
                self.assertEqual(X.lax_hint_unpack(sig[X.HINT_OFF:]), h)
                self.assertFalse(M.verify(pk, msg, sig))
                self.assertTrue(X.lax_verify(pk, M._m_prime(msg, b""), sig))


class TestNoSwitchInProduction(unittest.TestCase):
    def test_signer_and_verifier_take_no_flag(self):
        self.assertEqual(list(inspect.signature(M.sign).parameters), ["sk", "M", "ctx", "rnd"])
        self.assertEqual(list(inspect.signature(M.sign_internal).parameters), ["sk", "Mp", "rnd", "mu"])
        self.assertEqual(list(inspect.signature(M.verify).parameters), ["pk", "M", "sig", "ctx"])
        self.assertNotIn("skip", inspect.getsource(M))

    def test_only_the_generator_and_its_test_name_it(self):
        users = []
        for root, _dirs, files in os.walk(os.path.join(HERE, "k5pref")):
            for f in files:
                if f.endswith(".py") and f != "mldsa_edge.py":
                    with open(os.path.join(root, f)) as fh:
                        if "mldsa_edge" in fh.read():
                            users.append(f)
        self.assertEqual(users, [])


if __name__ == "__main__":
    unittest.main()
