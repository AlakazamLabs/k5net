"""Control §1: keys, hybrid signatures and token signatures."""

from ..primitives import ed25519, mldsa, p256
from ..primitives.kdf import HASH, hkdf_expand, hkdf_extract

ED_LEN, MLDSA_PK_LEN = 32, 1952
HYBRID_PK_LEN = ED_LEN + MLDSA_PK_LEN            # 1984
HYBRID_SIG_LEN = 64 + mldsa.SIG_LEN              # 3373
DETERMINISTIC = bytes(32)                        # rnd of §1's deterministic variant


class Hybrid:
    """A hybrid key pair (signer or device) made from one seed (§1, "where
    one seed makes both keys")."""

    def __init__(self, seed):
        prk = hkdf_extract(b"", seed)
        self.ed_sk = hkdf_expand(prk, b"k5p ed25519", 32)
        self.mldsa_seed = hkdf_expand(prk, b"k5p ml-dsa", 32)
        self.ed_pk = ed25519.public_key(self.ed_sk)
        self.mldsa_pk, self.mldsa_sk = mldsa.keygen(self.mldsa_seed)

    @property
    def public(self):
        return self.ed_pk + self.mldsa_pk

    def sign(self, label, obj, rnd=DETERMINISTIC):
        """Ed25519's 64 bytes then ML-DSA-65's 3,309, each over label ‖ obj.
        The vectors use rnd = 32 zero bytes (§1)."""
        m = label + obj
        return ed25519.sign(self.ed_sk, m) + mldsa.sign(self.mldsa_sk, m, b"", rnd)


def hybrid_verify(public, label, obj, sig):
    """Both MUST verify (§1)."""
    if len(public) != HYBRID_PK_LEN or len(sig) != HYBRID_SIG_LEN:
        return False
    m = label + obj
    return (ed25519.verify(public[:32], m, sig[:64])
            and mldsa.verify(public[32:], m, sig[64:], b""))


# --- approval keys --------------------------------------------------------

ALG_ED25519, ALG_P256, ALG_SEED = 1, 2, 3


class Token:
    """An approval key: alg 1 (Ed25519, the seed is the RFC 8032 private
    key), alg 2 (P-256, the scalar), alg 3 (a recovery seed key, signing as
    alg 1)."""

    def __init__(self, alg, secret):
        self.alg = alg
        if alg in (ALG_ED25519, ALG_SEED):
            self.sk = secret
            self.pub33 = ed25519.public_key(secret) + b"\x00"
        elif alg == ALG_P256:
            self.d = int.from_bytes(secret, "big")
            self.pub33 = p256.public_key(self.d)
        else:
            raise ValueError("alg")

    @property
    def record(self):
        """The 34-byte key record: alg[1] then 33 bytes."""
        return bytes([self.alg]) + self.pub33

    def sign_digest(self, digest):
        if self.alg in (ALG_ED25519, ALG_SEED):
            return ed25519.sign(self.sk, digest)
        return p256.sign(self.d, digest)


def token_digest(label, obj):
    """§1: digest = HASH(label ‖ object bytes)."""
    return HASH(label, obj)


def token_verify(record, digest, sig):
    """Verify a token signature under a 34-byte key record. alg 4 and any
    other value are refused."""
    if len(record) != 34 or len(sig) != 64:
        return False
    alg, k = record[0], record[1:]
    if alg in (ALG_ED25519, ALG_SEED):
        return k[32] == 0 and ed25519.verify(k[:32], digest, sig)
    if alg == ALG_P256:
        return p256.verify(k, digest, sig)
    return False
