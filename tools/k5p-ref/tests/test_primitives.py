"""Official known-answer tests for every primitive of spec §1.

Sources:
- X25519: RFC 7748 §5.2 and §6.1.
- ChaCha20, Poly1305, ChaCha20-Poly1305: RFC 8439 §2.4.2, §2.5.2, §2.8.2, A.3.
- HChaCha20, XChaCha20-Poly1305: draft-irtf-cfrg-xchacha-03 §2.2.1 and A.3.1.
- AES-256-GCM: NIST CAVP gcmtestvectors.zip (kat/aes256gcm_cavp.json).
- HKDF-SHA256: RFC 5869 Appendix A.1 to A.3.
- ML-KEM-768: NIST ACVP-Server (kat/mlkem768_acvp.json; URLs inside).
"""

import json
import os
import unittest

from k5pref.primitives import curve25519 as X, chacha as C, aesgcm as A, kdf as D, mlkem as M

KAT = os.path.join(os.path.dirname(__file__), "kat")
h = bytes.fromhex


class TestX25519(unittest.TestCase):
    def test_rfc7748_5_2(self):
        self.assertEqual(
            X.x25519(h("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                     h("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")),
            h("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"))
        self.assertEqual(
            X.x25519(h("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
                     h("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")),
            h("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"))

    def test_rfc7748_5_2_iterated(self):
        # RFC 7748 §5.2: after 1 and 1,000 iterations.
        k = u = X.BASE
        k, u = X.x25519(k, u), k
        self.assertEqual(k, h("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"))
        for _ in range(999):
            k, u = X.x25519(k, u), k
        self.assertEqual(k, h("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"))

    def test_rfc7748_6_1(self):
        a = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        b = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        ka = X.public_key(a)
        kb = X.public_key(b)
        self.assertEqual(ka, h("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))
        self.assertEqual(kb, h("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"))
        k = h("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        self.assertEqual(X.x25519(a, kb), k)
        self.assertEqual(X.x25519(b, ka), k)


SUNSCREEN = h("4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e")


class TestChaCha(unittest.TestCase):
    def test_block_2_3_2(self):
        key = bytes(range(32))
        nonce = h("000000090000004a00000000")
        out = C.chacha20_block(key, 1, nonce)
        self.assertEqual(out, h(
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
            "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"))

    def test_encrypt_2_4_2(self):
        key = bytes(range(32))
        nonce = h("000000000000004a00000000")
        ct = C.chacha20_encrypt(key, 1, nonce, SUNSCREEN)
        self.assertEqual(ct, h("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d"))

    def test_poly1305_2_5_2(self):
        key = h("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
        msg = h("43727970746f6772617068696320466f72756d2052657365617263682047726f7570")
        self.assertEqual(C.poly1305_mac(msg, key), h("a8061dc1305136c6c22b8baf0c0127a9"))

    def test_poly1305_edge_a3(self):
        # RFC 8439 A.3 test vectors #5 to #11 (key = R ‖ S).
        z16 = "00" * 16
        one = "01" + "00" * 15
        two = "02" + "00" * 15
        r10 = "0100000000000000" + "0400000000000000"
        cases = [
            (two + z16, "ff" * 16, "03" + "00" * 15),
            (two + "ff" * 16, two, "03" + "00" * 15),
            (one + z16, "ff" * 16 + "f0" + "ff" * 15 + "11" + "00" * 15, "05" + "00" * 15),
            (one + z16, "ff" * 16 + "fb" + "fe" * 15 + "01" * 16, z16),
            (two + z16, "fd" + "ff" * 15, "fa" + "ff" * 15),
            (r10 + z16, "e33594d7505e43b9" + "00" * 8 + "3394d7505e4379cd01" + "00" * 7 + z16 + one,
             "14000000000000005500000000000000"),
            (r10 + z16, "e33594d7505e43b9" + "00" * 8 + "3394d7505e4379cd01" + "00" * 7 + z16,
             "13" + "00" * 15),
        ]
        for key, msg, tag in cases:
            self.assertEqual(C.poly1305_mac(h(msg), h(key)), h(tag))

    def test_aead_2_8_2(self):
        key = bytes(range(0x80, 0xA0))
        nonce = h("070000004041424344454647")
        aad = h("50515253c0c1c2c3c4c5c6c7")
        sealed = C.chacha20poly1305_seal(key, nonce, aad, SUNSCREEN)
        ct = h("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116")
        tag = h("1ae10b594f09e26a7e902ecbd0600691")
        self.assertEqual(sealed, ct + tag)
        self.assertEqual(C.chacha20poly1305_open(key, nonce, aad, sealed), SUNSCREEN)
        bad = bytearray(sealed); bad[-1] ^= 1
        self.assertIsNone(C.chacha20poly1305_open(key, nonce, aad, bytes(bad)))

    def test_hchacha20(self):
        key = bytes(range(32))
        out = C.hchacha20(key, h("000000090000004a0000000031415927"))
        self.assertEqual(out, h("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"))

    def test_xchacha_aead(self):
        key = bytes(range(0x80, 0xA0))
        nonce = bytes(range(0x40, 0x58))
        aad = h("50515253c0c1c2c3c4c5c6c7")
        sealed = C.xchacha20poly1305_seal(key, nonce, aad, SUNSCREEN)
        ct = h("bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
               "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
               "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
               "21f9664c97637da9768812f615c68b13b52e")
        self.assertEqual(sealed, ct + h("c0875924c1c7987947deafd8780acf49"))
        self.assertEqual(C.xchacha20poly1305_open(key, nonce, aad, sealed), SUNSCREEN)


class TestAESGCM(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(KAT, "aes256gcm_cavp.json")) as f:
            self.kat = json.load(f)

    def test_encrypt(self):
        self.assertGreaterEqual(len(self.kat["encrypt"]), 4)
        for c in self.kat["encrypt"]:
            sealed = A.aes256gcm_seal(h(c["Key"]), h(c["IV"]), h(c["AAD"]), h(c["PT"]))
            self.assertEqual(sealed, h(c["CT"]) + h(c["Tag"]), c)
            self.assertEqual(A.aes256gcm_open(h(c["Key"]), h(c["IV"]), h(c["AAD"]), sealed), h(c["PT"]))

    def test_decrypt(self):
        self.assertEqual(len(self.kat["decrypt_fail"]), 1)
        self.assertEqual(len(self.kat["decrypt_ok"]), 1)
        for c in self.kat["decrypt_ok"]:
            self.assertEqual(A.aes256gcm_open(h(c["Key"]), h(c["IV"]), h(c["AAD"]), h(c["CT"]) + h(c["Tag"])), h(c["PT"]))
        for c in self.kat["decrypt_fail"]:
            self.assertIsNone(A.aes256gcm_open(h(c["Key"]), h(c["IV"]), h(c["AAD"]), h(c["CT"]) + h(c["Tag"])))

    def test_fips197_c3(self):
        # FIPS 197 Appendix C.3, AES-256.
        self.assertEqual(
            A.aes256_encrypt_block(bytes(range(32)), h("00112233445566778899aabbccddeeff")),
            h("8ea2b7ca516745bfeafc49904b496089"))


class TestHKDF(unittest.TestCase):
    def test_rfc5869(self):
        cases = [
            ("0b" * 22, "000102030405060708090a0b0c", "f0f1f2f3f4f5f6f7f8f9", 42,
             "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
             "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
            (bytes(range(0x00, 0x50)).hex(), bytes(range(0x60, 0xB0)).hex(), bytes(range(0xB0, 0x100)).hex(), 82,
             "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
             "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09"
             "da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"),
            ("0b" * 22, "", "", 42,
             "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
             "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"),
        ]
        for ikm, salt, info, L, prk, okm in cases:
            p = D.hkdf_extract(h(salt), h(ikm))
            self.assertEqual(p, h(prk))
            self.assertEqual(D.hkdf_expand(p, h(info), L), h(okm))


class TestMLKEM768(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(KAT, "mlkem768_acvp.json")) as f:
            self.kat = json.load(f)

    def test_keygen(self):
        self.assertEqual(len(self.kat["keygen"]), 2)
        for t in self.kat["keygen"]:
            ek, dk = M.keygen_internal(h(t["d"]), h(t["z"]))
            self.assertEqual(ek.hex().upper(), t["ek"].upper(), t["tcId"])
            self.assertEqual(dk.hex().upper(), t["dk"].upper(), t["tcId"])

    def test_encap(self):
        self.assertEqual(len(self.kat["encap"]), 2)
        for t in self.kat["encap"]:
            kk, c = M.encaps(h(t["ek"]), h(t["m"]))
            self.assertEqual(c.hex().upper(), t["c"].upper(), t["tcId"])
            self.assertEqual(kk.hex().upper(), t["k"].upper(), t["tcId"])
            self.assertEqual(M.decaps(h(t["dk"]), c), kk)

    def test_decap(self):
        self.assertEqual(len(self.kat["decap"]), 3)
        for t in self.kat["decap"]:
            self.assertEqual(M.decaps(h(t["dk"]), h(t["c"])).hex().upper(), t["k"].upper(), (t["tcId"], t["reason"]))

    def test_ek_check(self):
        self.assertEqual(len(self.kat["ek_check"]), 3)
        for t in self.kat["ek_check"]:
            self.assertEqual(M.ek_check(h(t["ek"])), t["testPassed"], (t["tcId"], t["reason"]))
        self.assertFalse(M.ek_check(b"\x00" * 1183))


if __name__ == "__main__":
    unittest.main()
