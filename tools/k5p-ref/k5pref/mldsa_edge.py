"""Fixtures only: ML-DSA-65 signatures that catch an over-accepting verifier.

TEST ONLY. Nothing outside this generator and its test imports this module.
The production signer and verifier (primitives/mldsa.py) gain no switch: the
signing loop below is a copy of FIPS 204's Algorithm 7 with one switch of its
own, `skip_z_check`, and the "lax" verifier below exists only to show what an
over-accepting verifier would accept. Both use mldsa.py's own primitives.

(1) z at the bound: Algorithm 7 with the check ||z||inf >= gamma1 - beta
    skipped (every other step as FIPS 204), run over rnd = 0, 1, 2, ... for one
    key and message. The challenge is computed as always, so the signature
    differs from a valid one only in its z norm.
(2) A non-canonical hint: a valid signature whose hint field (Algorithm 20's
    output) is re-encoded so that Algorithm 21 refuses it, while a decoder that
    skips Algorithm 21's checks gets the same h, hence the same w1.
"""

import json
import os

from .wire import rep
from .primitives import mldsa as M
from .primitives.kdf import HASH

BOUND = M.gamma1 - M.beta                        # 524,092: z is refused at or above this
def seed():
    """The key's seed (32 bytes, the byte 0x42)."""
    return rep(0x42, 32)
MSG_Z = b"k5p mldsa-edge: z at the bound"
MSG_H = b"k5p mldsa-edge: a non-canonical hint"
SEARCH = 20000                                   # rnd values tried for (1)
HINT_OFF = M.CT_LEN + 640 * M.l                  # 3,248: where the hint field starts

H = bytes.hex


def rnd_of(n):
    return n.to_bytes(32, "little")


def _centered(v):
    return [[M._mod_pm(x, M.q) for x in p] for p in v]


def _encodable(zc):
    """sig_encode packs z with BitPack(z, gamma1 - 1, gamma1): -(gamma1 - 1) <= z <= gamma1."""
    return all(-(M.gamma1 - 1) <= x <= M.gamma1 for p in zc for x in p)


def sign_test_only(sk, Mp, rnd, skip_z_check):
    """Algorithm 7 (ML-DSA.Sign_internal). With skip_z_check the check
    ||z||inf >= gamma1 - beta is not made; a z that BitPack could not
    encode (|z| beyond gamma1) still sends the loop round again. Returns the
    signature, the centered z, the kappa of the attempt taken, and how many
    attempts ran."""
    rho, K, tr, s1, s2, t0 = M.sk_decode(sk)
    s1_hat = [M.ntt(x) for x in s1]
    s2_hat = [M.ntt(x) for x in s2]
    t0_hat = [M.ntt(x) for x in t0]
    A = M.expand_a(rho)
    mu = M.H(tr + Mp, 64)
    rho_pp = M.H(K + rnd + mu, 64)
    kappa, tries = 0, 0
    while True:
        tries += 1
        y = M.expand_mask(rho_pp, kappa)
        w = [M.ntt_inv(x) for x in M._mat_vec(A, [M.ntt(x) for x in y])]
        w1 = [[M.high_bits(x) for x in p] for p in w]
        c_tilde = M.H(mu + M.w1_encode(w1), M.CT_LEN)
        c_hat = M.ntt(M.sample_in_ball(c_tilde))
        cs1 = [M.ntt_inv(M._pmul(c_hat, x)) for x in s1_hat]
        cs2 = [M.ntt_inv(M._pmul(c_hat, x)) for x in s2_hat]
        z = [M._padd(a_, b_) for a_, b_ in zip(y, cs1)]
        w_cs2 = [M._psub(a_, b_) for a_, b_ in zip(w, cs2)]
        r0 = [[M.low_bits(x) for x in p] for p in w_cs2]
        this = kappa
        kappa += M.l
        zc = _centered(z)
        z_bad = M._inf_norm(z) >= BOUND
        if (z_bad and not skip_z_check) or not _encodable(zc):
            continue
        if max(abs(x) for p in r0 for x in p) >= M.gamma2 - M.beta:
            continue
        ct0 = [M.ntt_inv(M._pmul(c_hat, x)) for x in t0_hat]
        h = [[M.make_hint((M.q - a_) % M.q, (b_ + a_) % M.q) for a_, b_ in zip(p0, p1)]
             for p0, p1 in zip(ct0, w_cs2)]
        if M._inf_norm(ct0) >= M.gamma2 or sum(map(sum, h)) > M.omega:
            continue
        return M.sig_encode(c_tilde, z, h), zc, this, tries


def lax_hint_unpack(y):
    """What a decoder that skips Algorithm 21's three checks reads: each row's
    positions are set however they are ordered or repeated, and the bytes after
    the last row's count are not looked at."""
    h = [[0] * 256 for _ in range(M.k)]
    idx = 0
    for i in range(M.k):
        end = min(y[M.omega + i], M.omega)
        while idx < end:
            h[i][y[idx]] = 1
            idx += 1
    return h


def lax_verify(pk, Mp, sig):
    """Algorithm 8 with the z-norm check left out and the lax hint decoder: what
    an over-accepting verifier would do. Only the challenge is checked."""
    rho, t1 = M.pk_decode(pk)
    c_tilde = sig[:M.CT_LEN]
    z = [M.bit_unpack(sig[M.CT_LEN + 640 * i:M.CT_LEN + 640 * (i + 1)], M.gamma1 - 1, M.gamma1) for i in range(M.l)]
    h = lax_hint_unpack(sig[HINT_OFF:])
    A = M.expand_a(rho)
    mu = M.H(M.H(pk, 64) + Mp, 64)
    c_hat = M.ntt(M.sample_in_ball(c_tilde))
    az = M._mat_vec(A, [M.ntt(x) for x in z])
    t1_hat = [M.ntt([x << M.d for x in p]) for p in t1]
    w_approx = [M.ntt_inv(M._psub(a_, M._pmul(c_hat, b_))) for a_, b_ in zip(az, t1_hat)]
    w1 = [[M.use_hint(hh, x) for hh, x in zip(hp, wp)] for hp, wp in zip(h, w_approx)]
    return M.H(mu + M.w1_encode(w1), M.CT_LEN) == c_tilde


def _max_z(zc):
    return max(abs(x) for p in zc for x in p)


def _at_or_over(zc):
    return [{"poly": i, "index": j, "flat_index": 256 * i + j, "value": x}
            for i, p in enumerate(zc) for j, x in enumerate(p) if abs(x) >= BOUND]


def _record(pk, sk, Mp, msg, n, sig, zc, kappa, tries, how):
    real = M.sign(sk, msg, b"", rnd_of(n))
    return {
        "rnd": H(rnd_of(n)), "rnd_is": "%d as 32 bytes little-endian" % n,
        "how": how, "kappa_of_the_attempt_taken": kappa, "attempts": tries,
        "max_abs_z": _max_z(zc), "coefficients_at_or_over_the_bound": _at_or_over(zc),
        "signature": H(sig), "signature_sha256": H(HASH(sig)),
        "verdict_of_this_verifier": "accepts" if M.verify(pk, msg, sig) else "refuses",
        "verdict_without_the_z_check": "accepts" if lax_verify(pk, Mp, sig) else "refuses",
        "the_conforming_signature_for_this_rnd": (
            "this one" if real == sig else "another (sha256 %s), taken at a later attempt" % H(HASH(real))),
    }


def z_bound():
    pk, sk = M.keygen(seed())
    Mp = M._m_prime(MSG_Z, b"")
    over = exact = below = None
    tried = 0
    for n in range(SEARCH):
        tried = n + 1
        sig, zc, kappa, tries = sign_test_only(sk, Mp, rnd_of(n), skip_z_check=True)
        m = _max_z(zc)
        if m >= BOUND and over is None:
            over = (n, sig, zc, kappa, tries)
        if m == BOUND and exact is None:
            exact = (n, sig, zc, kappa, tries)
        if m < BOUND and (below is None or m > _max_z(below[2])):
            below = (n, sig, zc, kappa, tries)
        if over and exact and below and _max_z(below[2]) == BOUND - 1:
            break
    assert over and exact and below
    skip = ("FIPS 204 Algorithm 7 with its check ||z||inf >= gamma1 - beta not made; every other "
            "step as FIPS 204, the challenge included; a z beyond BitPack's range (|z| > gamma1) would go round "
            "again, as a rejection")
    out = {
        "z_over": _record(pk, sk, Mp, MSG_Z, *over, how=skip + "; the first rnd whose signature has a "
                          "coefficient at or over the bound"),
        "z_exactly_at_the_bound": _record(pk, sk, Mp, MSG_Z, *exact, how=skip + "; the first rnd whose "
                                          "signature has max |z| exactly gamma1 - beta"),
        "z_just_below": _record(pk, sk, Mp, MSG_Z, *below, how=(
            "the same loop; this rnd's signature passed every check, so it is the conforming ML-DSA.Sign output "
            "for this rnd (checked); the highest max |z| below the bound among the rnd values tried")),
    }
    for name, r in out.items():
        assert r["verdict_without_the_z_check"] == "accepts", name
    assert out["z_over"]["verdict_of_this_verifier"] == "refuses"
    assert out["z_exactly_at_the_bound"]["verdict_of_this_verifier"] == "refuses"
    assert out["z_just_below"]["verdict_of_this_verifier"] == "accepts"
    assert out["z_just_below"]["the_conforming_signature_for_this_rnd"] == "this one"
    return {
        "what": "signatures with a correct challenge whose z is at or over gamma1 - beta, and one just below",
        "key": {"seed": H(seed()), "is": "ML-DSA.KeyGen_internal(seed) (FIPS 204 Algorithm 6)",
                "pk_sha256": H(HASH(pk)), "sk_sha256": H(HASH(sk)), "pk": H(pk)},
        "message": H(MSG_Z), "context": "", "message_prime": "0x00 0x00 || message (pure ML-DSA, empty context)",
        "gamma1": M.gamma1, "beta": M.beta, "bound": BOUND,
        "rnd_values_tried": tried,
        "cases": out,
        "expect": {"z_over": "refused by a conforming verifier (Algorithm 8's check ||z||inf < gamma1 - beta)",
                   "z_exactly_at_the_bound": "refused by a conforming verifier (the check is >=)",
                   "z_just_below": "accepted"},
    }


# --- (2) the hint field ------------------------------------------------------

def _positions(y):
    """Each row's positions in a canonical hint field."""
    rows, idx = [], 0
    for i in range(M.k):
        rows.append(list(y[idx:y[M.omega + i]]))
        idx = y[M.omega + i]
    return rows


def _encode_rows(rows, pad=b""):
    flat = [j for r in rows for j in r]
    assert len(flat) + len(pad) <= M.omega
    y = bytes(flat) + pad + bytes(M.omega - len(flat) - len(pad))
    counts, c = [], 0
    for r in rows:
        c += len(r)
        counts.append(c)
    return y + bytes(counts)


def hint():
    pk, sk = M.keygen(seed())
    Mp = M._m_prime(MSG_H, b"")
    rnd = bytes(32)
    sig = M.sign(sk, MSG_H, b"", rnd)
    assert M.verify(pk, MSG_H, sig)
    y = sig[HINT_OFF:]
    rows = _positions(y)
    assert _encode_rows(rows) == y
    total = sum(map(len, rows))
    assert total < M.omega
    last = max(i for i, r in enumerate(rows) if r)
    two = min(i for i, r in enumerate(rows) if len(r) >= 2)
    h = M.hint_bit_unpack(y)
    v = {}
    # (a) a position after the last row's count: Algorithm 21's final loop refuses a non-zero byte there
    extra = rows[last][-1]
    v["extra_position_after_the_last_count"] = (
        _encode_rows(rows, pad=bytes([extra])),
        "byte %d of the hint field (the first after the last row's count, %d) set to %d, row %d's last position; "
        "no count changed. Algorithm 21 refuses a non-zero byte after the last count; a decoder that does not "
        "look there reads the same h" % (total, total, extra, last))
    # (b) the last non-empty row's last position written twice, its count and the later counts one more
    rows_b = [list(r) for r in rows]
    rows_b[last].append(extra)
    v["repeated_position_in_the_last_row"] = (
        _encode_rows(rows_b),
        "row %d's last position (%d) written again after it, so row %d's count and every later count is one more "
        "(%d positions in all). Algorithm 21 refuses positions that do not increase within a row; a decoder that "
        "sets each bit again reads the same h" % (last, extra, last, total + 1))
    # (c) two positions of one row swapped
    rows_c = [list(r) for r in rows]
    rows_c[two][0], rows_c[two][1] = rows_c[two][1], rows_c[two][0]
    v["swapped_positions_in_a_row"] = (
        _encode_rows(rows_c),
        "row %d's first two positions (%d, %d) swapped; no count changed. Algorithm 21 refuses them out of order; "
        "a decoder that does not check the order reads the same h" % (two, rows[two][0], rows[two][1]))
    cases = {}
    for name, (yy, how) in v.items():
        s2 = sig[:HINT_OFF] + yy
        assert len(s2) == M.SIG_LEN and s2 != sig
        assert M.hint_bit_unpack(yy) is None
        assert lax_hint_unpack(yy) == h
        own, lax = M.verify(pk, MSG_H, s2), lax_verify(pk, Mp, s2)
        assert not own and lax, name
        diff = [i for i in range(M.omega + M.k) if yy[i] != y[i]]
        cases[name] = {"how": how, "hint_field": H(yy), "hint_bytes_changed": diff,
                       "signature": H(s2), "signature_sha256": H(HASH(s2)),
                       "verdict_of_this_verifier": "refuses (Algorithm 21 returns no h)",
                       "a_lax_decoder_reads": "the same h, so the same w1 and the same challenge: it accepts"}
    return {
        "what": "a valid signature, then its hint field re-encoded so that Algorithm 21 refuses it while a lax "
                "decoder reconstructs the same h",
        "key": {"seed": H(seed()), "is": "ML-DSA.KeyGen_internal(seed) (FIPS 204 Algorithm 6)",
                "pk_sha256": H(HASH(pk)), "pk": H(pk)},
        "message": H(MSG_H), "context": "", "rnd": H(rnd), "rnd_is": "32 zero bytes (deterministic)",
        "valid": {"signature": H(sig), "signature_sha256": H(HASH(sig)), "verdict_of_this_verifier": "accepts",
                  "hint_field": H(y), "hint_field_starts_at": HINT_OFF, "positions_per_row": [len(r) for r in rows],
                  "positions_in_all": total, "omega": M.omega},
        "cases": cases,
        "expect": {name: "refused" for name in cases},
    }


HEADER = ("ML-DSA-65 edge vectors: FIPS 204 (August 2024), pure ML-DSA, empty context. Every byte is hex. "
          "They catch a verifier that accepts what FIPS 204 refuses, which a mutated signature cannot (changing z "
          "or h breaks the challenge, so it fails anyway): each signature here has a correct challenge.")


def main(out_dir):
    from .cplane.tier1 import _txt
    os.makedirs(out_dir, exist_ok=True)
    out = {"z-bound": z_bound(), "hint-noncanonical": hint()}
    for name, rec in out.items():
        rec = dict(about=HEADER, **rec)
        with open(os.path.join(out_dir, name + ".json"), "w") as f:
            json.dump(rec, f, indent=1)
            f.write("\n")
        with open(os.path.join(out_dir, name + ".txt"), "w") as f:
            f.write("\n".join(_txt(rec)) + "\n")
    return out
