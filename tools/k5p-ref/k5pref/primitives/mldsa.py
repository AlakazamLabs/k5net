"""ML-DSA-65 from FIPS 204 (August 2024).

Pure ML-DSA only (no pre-hash). Algorithm numbers are FIPS 204's.
- keygen(xi): ML-DSA.KeyGen_internal (Alg. 6) from a 32-byte seed.
- sign(sk, M, ctx, rnd): ML-DSA.Sign (Alg. 2) with rnd given: hedged takes
  32 fresh bytes, deterministic takes 32 zero bytes (control §1).
- verify(pk, M, sig, ctx): ML-DSA.Verify (Alg. 3).
SHAKE128 and SHAKE256 come from hashlib.
"""

import hashlib

q = 8380417
d = 13
tau, lam = 49, 192
gamma1, gamma2 = 1 << 19, (q - 1) // 32
k, l, eta = 6, 5, 4
beta = tau * eta
omega = 55
CT_LEN = lam // 4                  # 48
PK_LEN, SK_LEN, SIG_LEN = 1952, 4032, 3309
ZETA = 1753


def _brv8(m):
    return int(format(m, "08b")[::-1], 2)


ZETAS = [pow(ZETA, _brv8(m), q) for m in range(256)]
F_INV = 8347681                    # 256^-1 mod q


def H(s, n):
    return hashlib.shake_256(s).digest(n)


class _Stream:
    """An XOF read in order (hashlib's shake gives only fixed lengths)."""

    def __init__(self, fn, seed, chunk):
        self.fn, self.seed, self.n, self.pos = fn, seed, chunk, 0
        self.buf = fn(seed).digest(chunk)

    def read(self, m):
        while self.pos + m > len(self.buf):
            self.n *= 2
            self.buf = self.fn(self.seed).digest(self.n)
        out = self.buf[self.pos:self.pos + m]
        self.pos += m
        return out


# --- bit packing (Alg. 16 to 21) -------------------------------------------

def _pack(vals, bits):
    acc, nacc, out = 0, 0, bytearray()
    for v in vals:
        acc |= v << nacc
        nacc += bits
        while nacc >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            nacc -= 8
    assert nacc == 0
    return bytes(out)


def _unpack(data, bits, count=256):
    x = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(x >> (bits * i)) & mask for i in range(count)]


def simple_bit_pack(w, bmax):
    return _pack(w, bmax.bit_length())


def simple_bit_unpack(v, bmax):
    return _unpack(v, bmax.bit_length())


def bit_pack(w, a_, b_):
    return _pack([b_ - x for x in w], (a_ + b_).bit_length())


def bit_unpack(v, a_, b_):
    return [b_ - z for z in _unpack(v, (a_ + b_).bit_length())]


def hint_bit_pack(h):
    y = [0] * (omega + k)
    idx = 0
    for i in range(k):
        for j in range(256):
            if h[i][j]:
                y[idx] = j
                idx += 1
        y[omega + i] = idx
    return bytes(y)


def hint_bit_unpack(y):
    h = [[0] * 256 for _ in range(k)]
    idx = 0
    for i in range(k):
        if y[omega + i] < idx or y[omega + i] > omega:
            return None
        first = idx
        while idx < y[omega + i]:
            if idx > first and y[idx - 1] >= y[idx]:
                return None
            h[i][y[idx]] = 1
            idx += 1
    for i in range(idx, omega):
        if y[i] != 0:
            return None
    return h


# --- encodings (Alg. 22 to 28) ---------------------------------------------

T1_MAX = (1 << ((q - 1).bit_length() - d)) - 1          # 1023: 10 bits
W1_MAX = (q - 1) // (2 * gamma2) - 1                     # 15: 4 bits


def pk_encode(rho, t1):
    return rho + b"".join(simple_bit_pack(t, T1_MAX) for t in t1)


def pk_decode(pk):
    rho = pk[:32]
    t1 = [simple_bit_unpack(pk[32 + 320 * i:32 + 320 * (i + 1)], T1_MAX) for i in range(k)]
    return rho, t1


def sk_encode(rho, K, tr, s1, s2, t0):
    out = rho + K + tr
    out += b"".join(bit_pack(x, eta, eta) for x in s1)
    out += b"".join(bit_pack(x, eta, eta) for x in s2)
    out += b"".join(bit_pack(x, (1 << (d - 1)) - 1, 1 << (d - 1)) for x in t0)
    return out


def sk_decode(sk):
    rho, K, tr = sk[:32], sk[32:64], sk[64:128]
    o = 128
    s1 = [bit_unpack(sk[o + 128 * i:o + 128 * (i + 1)], eta, eta) for i in range(l)]
    o += 128 * l
    s2 = [bit_unpack(sk[o + 128 * i:o + 128 * (i + 1)], eta, eta) for i in range(k)]
    o += 128 * k
    t0 = [bit_unpack(sk[o + 416 * i:o + 416 * (i + 1)], (1 << (d - 1)) - 1, 1 << (d - 1)) for i in range(k)]
    assert o + 416 * k == SK_LEN
    return rho, K, tr, s1, s2, t0


def sig_encode(c_tilde, z, h):
    return (c_tilde + b"".join(bit_pack([_mod_pm(x, q) for x in zi], gamma1 - 1, gamma1) for zi in z)
            + hint_bit_pack(h))


def sig_decode(sig):
    c_tilde = sig[:CT_LEN]
    o = CT_LEN
    z = [bit_unpack(sig[o + 640 * i:o + 640 * (i + 1)], gamma1 - 1, gamma1) for i in range(l)]
    o += 640 * l
    h = hint_bit_unpack(sig[o:])
    return c_tilde, z, h


def w1_encode(w1):
    return b"".join(simple_bit_pack(x, W1_MAX) for x in w1)


# --- sampling (Alg. 29 to 34) ----------------------------------------------

def sample_in_ball(rho):
    c = [0] * 256
    st = _Stream(hashlib.shake_256, rho, 8 + 136)
    s = st.read(8)
    hbits = int.from_bytes(s, "little")
    for i in range(256 - tau, 256):
        j = st.read(1)[0]
        while j > i:
            j = st.read(1)[0]
        c[i] = c[j]
        c[j] = -1 if (hbits >> (i + tau - 256)) & 1 else 1
    return c


def rej_ntt_poly(seed34):
    a = []
    st = _Stream(hashlib.shake_128, seed34, 168 * 5)
    while len(a) < 256:
        b0, b1, b2 = st.read(3)
        z = ((b2 & 0x7F) << 16) | (b1 << 8) | b0
        if z < q:
            a.append(z)
    return a


def _coeff_from_half_byte(b):
    # eta = 4
    return 4 - b if b < 9 else None


def rej_bounded_poly(seed66):
    a = []
    st = _Stream(hashlib.shake_256, seed66, 136 * 2)
    while len(a) < 256:
        z = st.read(1)[0]
        z0 = _coeff_from_half_byte(z & 15)
        z1 = _coeff_from_half_byte(z >> 4)
        if z0 is not None:
            a.append(z0)
        if z1 is not None and len(a) < 256:
            a.append(z1)
    return a


def expand_a(rho):
    return [[rej_ntt_poly(rho + bytes([s, r])) for s in range(l)] for r in range(k)]


def expand_s(rho_p):
    s1 = [rej_bounded_poly(rho_p + r.to_bytes(2, "little")) for r in range(l)]
    s2 = [rej_bounded_poly(rho_p + (r + l).to_bytes(2, "little")) for r in range(k)]
    return s1, s2


def expand_mask(rho_pp, mu):
    c = 1 + (gamma1 - 1).bit_length()       # 20
    return [bit_unpack(H(rho_pp + (mu + r).to_bytes(2, "little"), 32 * c), gamma1 - 1, gamma1)
            for r in range(l)]


# --- rounding (Alg. 35 to 40) ----------------------------------------------

def _mod_pm(r, alpha):
    """r mod± alpha: the representative in (-alpha/2, alpha/2]."""
    r0 = r % alpha
    if r0 > alpha // 2:
        r0 -= alpha
    return r0


def power2round(r):
    rp = r % q
    r0 = _mod_pm(rp, 1 << d)
    return (rp - r0) >> d, r0


def decompose(r):
    rp = r % q
    r0 = _mod_pm(rp, 2 * gamma2)
    if rp - r0 == q - 1:
        return 0, r0 - 1
    return (rp - r0) // (2 * gamma2), r0


def high_bits(r):
    return decompose(r)[0]


def low_bits(r):
    return decompose(r)[1]


def make_hint(z, r):
    return 1 if high_bits(r) != high_bits(r + z) else 0


def use_hint(h, r):
    m = (q - 1) // (2 * gamma2)
    r1, r0 = decompose(r)
    if h == 1 and r0 > 0:
        return (r1 + 1) % m
    if h == 1 and r0 <= 0:
        return (r1 - 1) % m
    return r1


# --- NTT (Alg. 41, 42) and arithmetic --------------------------------------

def ntt(w):
    w = [x % q for x in w]
    m, ln = 0, 128
    while ln >= 1:
        start = 0
        while start < 256:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + ln):
                t = z * w[j + ln] % q
                w[j + ln] = (w[j] - t) % q
                w[j] = (w[j] + t) % q
            start += 2 * ln
        ln //= 2
    return w


def ntt_inv(w):
    w = list(w)
    m, ln = 256, 1
    while ln < 256:
        start = 0
        while start < 256:
            m -= 1
            z = q - ZETAS[m]
            for j in range(start, start + ln):
                t = w[j]
                w[j] = (t + w[j + ln]) % q
                w[j + ln] = z * (t - w[j + ln]) % q
            start += 2 * ln
        ln *= 2
    return [F_INV * x % q for x in w]


def _pmul(a_, b_):
    return [x * y % q for x, y in zip(a_, b_)]


def _padd(a_, b_):
    return [(x + y) % q for x, y in zip(a_, b_)]


def _psub(a_, b_):
    return [(x - y) % q for x, y in zip(a_, b_)]


def _mat_vec(A, v_hat):
    out = []
    for row in A:
        acc = [0] * 256
        for a_, v in zip(row, v_hat):
            acc = [(x + y * z) % q for x, y, z in zip(acc, a_, v)]
        out.append(acc)
    return out


def _inf_norm(v):
    return max(abs(_mod_pm(x, q)) for poly in v for x in poly)


# --- the internal algorithms (Alg. 6, 7, 8) --------------------------------

def keygen(xi):
    """ML-DSA.KeyGen_internal(xi): (pk, sk)."""
    if len(xi) != 32:
        raise ValueError("the seed is 32 bytes")
    hh = H(xi + bytes([k, l]), 128)
    rho, rho_p, K = hh[:32], hh[32:96], hh[96:]
    A = expand_a(rho)
    s1, s2 = expand_s(rho_p)
    s1_hat = [ntt(x) for x in s1]
    t = [_padd(ntt_inv(x), y) for x, y in zip(_mat_vec(A, s1_hat), s2)]
    t1, t0 = [], []
    for poly in t:
        pr = [power2round(x) for x in poly]
        t1.append([x[0] for x in pr])
        t0.append([x[1] for x in pr])
    pk = pk_encode(rho, t1)
    tr = H(pk, 64)
    sk = sk_encode(rho, K, tr, s1, s2, t0)
    return pk, sk


def sign_internal(sk, Mp, rnd, mu=None):
    rho, K, tr, s1, s2, t0 = sk_decode(sk)
    s1_hat = [ntt(x) for x in s1]
    s2_hat = [ntt(x) for x in s2]
    t0_hat = [ntt(x) for x in t0]
    A = expand_a(rho)
    if mu is None:
        mu = H(tr + Mp, 64)
    rho_pp = H(K + rnd + mu, 64)
    kappa = 0
    while True:
        y = expand_mask(rho_pp, kappa)
        w = [ntt_inv(x) for x in _mat_vec(A, [ntt(x) for x in y])]
        w1 = [[high_bits(x) for x in poly] for poly in w]
        c_tilde = H(mu + w1_encode(w1), CT_LEN)
        c_hat = ntt(sample_in_ball(c_tilde))
        cs1 = [ntt_inv(_pmul(c_hat, x)) for x in s1_hat]
        cs2 = [ntt_inv(_pmul(c_hat, x)) for x in s2_hat]
        z = [_padd(a_, b_) for a_, b_ in zip(y, cs1)]
        w_cs2 = [_psub(a_, b_) for a_, b_ in zip(w, cs2)]
        r0 = [[low_bits(x) for x in poly] for poly in w_cs2]
        kappa += l
        if _inf_norm(z) >= gamma1 - beta or max(abs(x) for poly in r0 for x in poly) >= gamma2 - beta:
            continue
        ct0 = [ntt_inv(_pmul(c_hat, x)) for x in t0_hat]
        h = [[make_hint((q - a_) % q, (b_ + a_) % q) for a_, b_ in zip(p0, p1)]
             for p0, p1 in zip(ct0, w_cs2)]
        if _inf_norm(ct0) >= gamma2 or sum(map(sum, h)) > omega:
            continue
        return sig_encode(c_tilde, z, h)


def verify_internal(pk, Mp, sig, mu=None):
    if len(pk) != PK_LEN or len(sig) != SIG_LEN:
        return False
    rho, t1 = pk_decode(pk)
    c_tilde, z, h = sig_decode(sig)
    if h is None:
        return False
    if _inf_norm(z) >= gamma1 - beta:
        return False
    A = expand_a(rho)
    if mu is None:
        mu = H(H(pk, 64) + Mp, 64)
    c_hat = ntt(sample_in_ball(c_tilde))
    az = _mat_vec(A, [ntt(x) for x in z])
    t1_hat = [ntt([x << d for x in poly]) for poly in t1]
    w_approx = [ntt_inv(_psub(a_, _pmul(c_hat, b_))) for a_, b_ in zip(az, t1_hat)]
    w1 = [[use_hint(hh, x) for hh, x in zip(hp, wp)] for hp, wp in zip(h, w_approx)]
    return H(mu + w1_encode(w1), CT_LEN) == c_tilde


# --- the external algorithms (Alg. 2, 3): pure ML-DSA ----------------------

def _m_prime(M, ctx):
    if len(ctx) > 255:
        raise ValueError("context longer than 255 bytes")
    return bytes([0, len(ctx)]) + ctx + M


def sign(sk, M, ctx=b"", rnd=None):
    """ML-DSA.Sign with rnd given (32 bytes). rnd = 32 zero bytes is the
    deterministic variant; the caller supplies fresh bytes for hedged."""
    if rnd is None or len(rnd) != 32:
        raise ValueError("rnd is 32 bytes, given by the caller")
    return sign_internal(sk, _m_prime(M, ctx), rnd)


def verify(pk, M, sig, ctx=b""):
    if len(ctx) > 255:
        return False
    return verify_internal(pk, _m_prime(M, ctx), sig)
