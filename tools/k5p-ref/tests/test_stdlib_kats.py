"""Official known-answer tests for the three primitives of spec §1 that the reference takes from Python's standard library
(job 81): SHA-256 (HASH), HMAC-SHA256 (HMAC) and keyed BLAKE2s with a 16-byte output (MAC). Each is tested through the
reference's own function, so nothing the reference uses is unchecked.

Sources:
- SHA-256: FIPS 180-4, its examples (NIST CSRC "SHA256.pdf": "abc", the 448-bit message) and the 1,000,000 "a" message
  of FIPS 180-2's appendix (also NIST's long-message example); the empty message as NIST CAVP's SHA256ShortMsg Len = 0.
- HMAC-SHA256: RFC 4231 §4.2 to §4.8 (test cases 1 to 7; case 5 truncated to 128 bits).
- BLAKE2s: RFC 7693 Appendix B (BLAKE2s-256 of "abc") and Appendix E (the self-test: unkeyed and keyed hashes of output
  lengths 16, 20, 28 and 32 over inputs of 0, 3, 64, 65, 255 and 1,024 bytes, hashed into one BLAKE2s-256 grand hash).
"""

import hashlib
import unittest

from k5pref.primitives.kdf import HASH, HMAC, MAC

h = bytes.fromhex


class TestSHA256(unittest.TestCase):
    def test_fips180_examples(self):
        self.assertEqual(HASH(b"abc"), h("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"))
        self.assertEqual(HASH(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
                         h("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"))

    def test_empty(self):
        self.assertEqual(HASH(b""), h("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))

    def test_one_million_a(self):
        self.assertEqual(HASH(b"a" * 1000000), h("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"))

    def test_parts_are_concatenated(self):
        """§1 and the reference's HASH(*parts): the hash of the concatenation."""
        self.assertEqual(HASH(b"a", b"bc"), HASH(b"abc"))


class TestHMACSHA256(unittest.TestCase):
    """RFC 4231, the SHA-256 lines of test cases 1 to 7."""

    CASES = [
        (b"\x0b" * 20, b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
        (b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
        (b"\xaa" * 20, b"\xdd" * 50, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
        (bytes(range(1, 26)), b"\xcd" * 50, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
        (b"\x0c" * 20, b"Test With Truncation", "a3b6167473100ee06e0c796c2955552b"),
        (b"\xaa" * 131, b"Test Using Larger Than Block-Size Key - Hash Key First",
         "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
        (b"\xaa" * 131, b"This is a test using a larger than block-size key and a larger than block-size data. The key "
                        b"needs to be hashed before being used by the HMAC algorithm.",
         "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
    ]

    def test_rfc4231(self):
        for n, (key, data, out) in enumerate(self.CASES, 1):
            want = h(out)
            self.assertEqual(HMAC(key, data)[:len(want)], want, "RFC 4231 test case %d" % n)


def selftest_seq(length, seed):
    """RFC 7693 Appendix E: the deterministic sequence the self-test fills its buffers with."""
    a = (0xDEAD4BAD * seed) & 0xFFFFFFFF
    b = 1
    out = bytearray()
    for _ in range(length):
        t = (a + b) & 0xFFFFFFFF
        a, b = b, t
        out.append((t >> 24) & 0xFF)
    return bytes(out)


class TestBLAKE2s(unittest.TestCase):
    def test_rfc7693_appendix_b(self):
        self.assertEqual(hashlib.blake2s(b"abc").digest(),
                         h("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"))

    def test_rfc7693_appendix_e_self_test(self):
        grand = hashlib.blake2s(digest_size=32)
        for outlen in (16, 20, 28, 32):
            for inlen in (0, 3, 64, 65, 255, 1024):
                data = selftest_seq(inlen, inlen)
                grand.update(hashlib.blake2s(data, digest_size=outlen).digest())
                key = selftest_seq(outlen, outlen)
                md = hashlib.blake2s(data, digest_size=outlen, key=key).digest()
                if outlen == 16:
                    self.assertEqual(MAC(key, data), md)       # §1's MAC is exactly this: keyed, 16 bytes
                grand.update(md)
        self.assertEqual(grand.digest(), h("6a411f08ce25adcdfb02aba641451cec53c598b24f4fc787fbdc88797f4c1dfe"))

    def test_mac_is_keyed_blake2s_16(self):
        key, msg = bytes(range(32)), b"k5p"
        self.assertEqual(MAC(key, msg), hashlib.blake2s(msg, digest_size=16, key=key).digest())
        self.assertEqual(len(MAC(key, msg)), 16)


if __name__ == "__main__":
    unittest.main()
