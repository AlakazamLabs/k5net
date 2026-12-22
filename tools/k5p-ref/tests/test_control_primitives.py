"""Known-answer tests for the control plane's signature primitives
(control spec §1). A failing KAT stops everything.

Sources:
- Ed25519: RFC 8032 §7.1 (kat/ed25519_rfc8032.json), plus strict-verification
  cases built here (control §1, RFC 8032 §5.1.7).
- ECDSA P-256: RFC 6979 §A.2.5, the two SHA-256 cases, plus the low-s and
  high-s twin cases of control §1.
- ML-DSA-65: NIST ACVP-Server (kat/mldsa65_acvp.json; URLs inside), keyGen,
  sigGen (deterministic and hedged, external pure and internal) and sigVer.
"""

import hashlib
import json
import os
import unittest

from k5pref.primitives import ed25519 as E, p256 as P, mldsa as M

KAT = os.path.join(os.path.dirname(__file__), "kat")
h = bytes.fromhex


def _load(name):
    with open(os.path.join(KAT, name)) as f:
        return json.load(f)


class TestEd25519(unittest.TestCase):
    def test_rfc8032_7_1(self):
        tests = _load("ed25519_rfc8032.json")["tests"]
        self.assertEqual([t["name"] for t in tests], ["1", "2", "3", "1024", "SHA(abc)"])
        for t in tests:
            with self.subTest(t["name"]):
                sk, pk, msg, sig = h(t["sk"]), h(t["pk"]), h(t["msg"]), h(t["sig"])
                self.assertEqual(E.public_key(sk), pk)
                self.assertEqual(E.sign(sk, msg), sig)
                self.assertTrue(E.verify(pk, msg, sig))
                self.assertFalse(E.verify(pk, msg + b"\x00", sig))
                bad = bytearray(sig)
                bad[0] ^= 1
                self.assertFalse(E.verify(pk, msg, bytes(bad)))

    def _t1(self):
        t = _load("ed25519_rfc8032.json")["tests"][0]
        return h(t["sk"]), h(t["pk"]), h(t["msg"]), h(t["sig"])

    def test_s_not_below_L(self):
        sk, pk, msg, sig = self._t1()
        S = int.from_bytes(sig[32:], "little")
        twin = sig[:32] + (S + E.L).to_bytes(32, "little")
        # The cofactorless equation still holds for S + L ...
        k = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), "little") % E.L
        lhs = E._mul(S + E.L, E.G)
        rhs = E._add(E.decode_point(sig[:32]), E._mul(k, E.decode_point(pk)))
        self.assertTrue(E._eq(lhs, rhs))
        # ... and strict verification refuses it.
        self.assertFalse(E.verify(pk, msg, twin))

    def test_non_canonical_point_encodings(self):
        # y >= p: every y < 19 has a second encoding y + p below 2^255.
        seen = 0
        for y in range(19):
            enc = y.to_bytes(32, "little")
            alt = (y + E.p).to_bytes(32, "little")
            self.assertIsNone(E.decode_point(alt))
            if E.decode_point(enc) is not None:
                seen += 1
        self.assertGreater(seen, 0)
        # x = 0 with the sign bit set (y = 1 and y = p - 1 have x = 0).
        for y in (1, E.p - 1):
            self.assertIsNotNone(E.decode_point(y.to_bytes(32, "little")))
            self.assertIsNone(E.decode_point((y | (1 << 255)).to_bytes(32, "little")))

    def test_small_order_A_refused(self):
        # A = the identity: [S]B = R + [k]A holds for S = r, R = [r]B, any message.
        A = E.encode_point(E.IDENT)
        r = 12345
        R = E.encode_point(E._mul(r, E.G))
        sig = R + r.to_bytes(32, "little")
        self.assertTrue(E._eq(E._mul(r, E.G), E._add(E.decode_point(R), E._mul(7, E.decode_point(A)))))
        self.assertFalse(E.verify(A, b"any message", sig))

    def test_small_order_R_refused(self):
        # R = the identity, S = k*a: the equation holds; strict refuses R.
        sk, pk, msg, _ = self._t1()
        a, _ = E._expand(sk)
        R = E.encode_point(E.IDENT)
        k = int.from_bytes(hashlib.sha512(R + pk + msg).digest(), "little") % E.L
        S = k * a % E.L
        sig = R + S.to_bytes(32, "little")
        self.assertTrue(E._eq(E._mul(S, E.G), E._add(E.decode_point(R), E._mul(k, E.decode_point(pk)))))
        self.assertFalse(E.verify(pk, msg, sig))

    def test_eight_small_order_points(self):
        pts = set()
        for y in range(0, 2 ** 8):
            for cand in (y, E.p - y):
                for sign in (0, 1):
                    enc = (cand | (sign << 255)).to_bytes(32, "little")
                    P_ = E.decode_point(enc)
                    if P_ is not None and E.is_small_order(P_):
                        pts.add(enc)
        # y in {1, p-1, 0} and the two order-8 y's are not all small integers;
        # what matters: none of the found ones is accepted as A or R.
        self.assertGreaterEqual(len(pts), 4)
        sk, pk, msg, sig = self._t1()
        for enc in pts:
            self.assertFalse(E.verify(enc, msg, sig))
            self.assertFalse(E.verify(pk, msg, enc + sig[32:]))


class TestP256(unittest.TestCase):
    X = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    UX = 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
    UY = 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299
    CASES = [  # RFC 6979 §A.2.5, SHA-256
        (b"sample", 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60,
         0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
         0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8),
        (b"test", 0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0,
         0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
         0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083),
    ]

    def test_public_key(self):
        U = P.mul(self.X, P.G)
        self.assertEqual(U, (self.UX, self.UY))
        pk = P.public_key(self.X)
        self.assertEqual(pk, bytes([2 | (self.UY & 1)]) + self.UX.to_bytes(32, "big"))
        self.assertEqual(P.decompress(pk), U)

    def test_rfc6979_a_2_5_sha256(self):
        for msg, k, r, s in self.CASES:
            with self.subTest(msg):
                digest = hashlib.sha256(msg).digest()
                self.assertEqual(P.sign_raw(self.X, digest), (k, r, s))

    def test_low_s_and_high_s_twin(self):
        pk = P.public_key(self.X)
        highs = 0
        for msg, _, r, s in self.CASES:
            digest = hashlib.sha256(msg).digest()
            low = min(s, P.n - s)
            high = P.n - low
            highs += s > P.HALF_N
            sig = P.sign(self.X, digest)
            self.assertEqual(sig, r.to_bytes(32, "big") + low.to_bytes(32, "big"))
            self.assertTrue(P.verify(pk, digest, sig))
            twin = r.to_bytes(32, "big") + high.to_bytes(32, "big")
            self.assertFalse(P.verify(pk, digest, twin))        # high s: refused
            self.assertFalse(P.verify(pk, hashlib.sha256(msg + b"x").digest(), sig))
        self.assertEqual(highs, 1)   # "sample" gives a high s, "test" a low one

    def test_encodings_refused(self):
        pk = P.public_key(self.X)
        digest = hashlib.sha256(b"test").digest()
        sig = P.sign(self.X, digest)
        r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")

        def der(i):
            b = i.to_bytes((i.bit_length() + 8) // 8, "big")
            return b"\x02" + bytes([len(b)]) + b
        body = der(r) + der(s)
        self.assertFalse(P.verify(pk, digest, b"\x30" + bytes([len(body)]) + body))
        self.assertFalse(P.verify(pk, digest, sig + b"\x00"))
        self.assertFalse(P.verify(pk, digest, sig[:63]))
        self.assertFalse(P.verify(pk, digest, bytes(32) + sig[32:]))           # r = 0
        self.assertFalse(P.verify(pk, digest, sig[:32] + bytes(32)))           # s = 0
        self.assertFalse(P.verify(pk, digest, P.n.to_bytes(32, "big") + sig[32:]))  # r = n
        U = P.mul(self.X, P.G)
        unc = b"\x04" + U[0].to_bytes(32, "big") + U[1].to_bytes(32, "big")
        self.assertFalse(P.verify(unc, digest, sig))                           # uncompressed key
        self.assertIsNone(P.decompress(b"\x05" + pk[1:]))
        self.assertIsNone(P.decompress(b"\x02" + P.p.to_bytes(32, "big")))   # x = p
        flipped = bytes([pk[0] ^ 1]) + pk[1:]
        self.assertFalse(P.verify(flipped, digest, sig))                       # the other y


class TestMLDSA65(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kat = _load("mldsa65_acvp.json")

    def test_sizes(self):
        self.assertEqual((M.PK_LEN, M.SK_LEN, M.SIG_LEN), (1952, 4032, 3309))

    def test_keygen(self):
        cases = self.kat["keyGen"]
        self.assertEqual(len(cases), 3)
        for c in cases:
            with self.subTest(c["tcId"]):
                pk, sk = M.keygen(h(c["seed"]))
                self.assertEqual(pk, h(c["pk"]))
                self.assertEqual(sk, h(c["sk"]))

    def test_siggen(self):
        cases = self.kat["sigGen"]
        kinds = set()
        for c in cases:
            with self.subTest(c["tcId"]):
                sk, pk = h(c["sk"]), h(c["pk"])
                rnd = bytes(32) if c["deterministic"] else h(c["rnd"])
                kinds.add((c["deterministic"], c["signatureInterface"]))
                if c["signatureInterface"] == "external":
                    self.assertEqual(c["preHash"], "pure")
                    ctx = h(c["context"])
                    sig = M.sign(sk, h(c["message"]), ctx, rnd)
                    self.assertTrue(M.verify(pk, h(c["message"]), sig, ctx))
                else:
                    sig = M.sign_internal(sk, h(c["message"]), rnd)
                    self.assertTrue(M.verify_internal(pk, h(c["message"]), sig))
                self.assertEqual(sig, h(c["signature"]))
        self.assertEqual(kinds, {(True, "external"), (False, "external"),
                                 (True, "internal"), (False, "internal")})
        self.assertIn(0, [len(c.get("context", "")) for c in cases if c["signatureInterface"] == "external"])

    def test_sigver(self):
        cases = self.kat["sigVer"]
        self.assertEqual(sorted({c["testPassed"] for c in cases}), [False, True])
        for c in cases:
            with self.subTest(c["tcId"], reason=c["reason"]):
                got = M.verify(h(c["pk"]), h(c["message"]), h(c["signature"]), h(c["context"]))
                self.assertEqual(got, c["testPassed"])

    def test_deterministic_and_hedged_both_verify(self):
        pk, sk = M.keygen(bytes(range(32)))
        m = b"k5r test"
        det = M.sign(sk, m, b"", bytes(32))
        self.assertEqual(det, M.sign(sk, m, b"", bytes(32)))
        hed = M.sign(sk, m, b"", os.urandom(32))
        for s in (det, hed):
            self.assertTrue(M.verify(pk, m, s))
            self.assertFalse(M.verify(pk, m + b"!", s))
            self.assertFalse(M.verify(pk, m, s, b"x"))
        bad = bytearray(det)
        bad[-1] = 0xFF            # a hint count above omega
        self.assertFalse(M.verify(pk, m, bytes(bad)))
        self.assertFalse(M.verify(pk, m, det[:-1]))


if __name__ == "__main__":
    unittest.main()
