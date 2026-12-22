"""ML-KEM-768, written from FIPS 203 (August 2024).

SHA3-256, SHA3-512, SHAKE128 and SHAKE256 come from hashlib. Everything
else (NTT, sampling, encoding, K-PKE, the KEM) is written here from the
standard's algorithms, whose numbers are cited below.

Test oracle only: not constant time.
"""

import hashlib

N = 256
Q = 3329
ZETA = 17
K = 3
ETA1 = 2
ETA2 = 2
DU = 10
DV = 4

EK_LEN = 384 * K + 32          # 1184
DK_LEN = 768 * K + 96          # 2400
CT_LEN = 32 * (DU * K + DV)    # 1088


def _bitrev7(i):
    return int(format(i, "07b")[::-1], 2)


ZETAS = [pow(ZETA, _bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(ZETA, 2 * _bitrev7(i) + 1, Q) for i in range(128)]


# --- hash functions (FIPS 203 §4.1) ---

def H(s):
    return hashlib.sha3_256(s).digest()


def J(s):
    return hashlib.shake_256(s).digest(32)


def G(c):
    d = hashlib.sha3_512(c).digest()
    return d[:32], d[32:]


def PRF(eta, s, b):
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


# --- encoding (§4.2.1) ---

def byte_encode(d, f):
    """Algorithm 5."""
    bits = []
    for a in f:
        for j in range(d):
            bits.append((a >> j) & 1)
    out = bytearray(len(bits) // 8)
    for i, bit in enumerate(bits):
        out[i // 8] |= bit << (i % 8)
    return bytes(out)


def byte_decode(d, b):
    """Algorithm 6."""
    m = (1 << d) if d < 12 else Q
    f = []
    acc = int.from_bytes(b, "little")
    for i in range(N):
        f.append(((acc >> (i * d)) & ((1 << d) - 1)) % m)
    return f


def compress(d, x):
    """§4.2.1, equation 4.7: round((2^d / q) · x) mod 2^d."""
    return (((x << d) * 2 + Q) // (2 * Q)) % (1 << d)


def decompress(d, y):
    """Equation 4.8: round((q / 2^d) · y)."""
    return (Q * y * 2 + (1 << d)) // (1 << (d + 1))


# --- sampling (§4.2.2) ---

def sample_ntt(seed34):
    """Algorithm 7."""
    xof = hashlib.shake_128(seed34)
    stream = xof.digest(3 * 400)
    pos = 0
    a = []
    while len(a) < N:
        if pos + 3 > len(stream):
            stream = xof.digest(len(stream) * 2)
        c0, c1, c2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        d1 = c0 + 256 * (c1 % 16)
        d2 = (c1 // 16) + 16 * c2
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < N:
            a.append(d2)
    return a


def sample_poly_cbd(eta, b):
    """Algorithm 8."""
    bits = []
    for byte in b:
        for j in range(8):
            bits.append((byte >> j) & 1)
    f = []
    for i in range(N):
        x = sum(bits[2 * i * eta + j] for j in range(eta))
        y = sum(bits[2 * i * eta + eta + j] for j in range(eta))
        f.append((x - y) % Q)
    return f


# --- NTT (§4.3) ---

def ntt(f):
    """Algorithm 9."""
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            z = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = z * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def ntt_inv(f):
    """Algorithm 10."""
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            z = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = z * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]


def multiply_ntts(f, g):
    """Algorithms 11 and 12."""
    h = [0] * N
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def _sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def _gen_matrix(rho):
    # A_hat[i][j] = SampleNTT(rho ‖ j ‖ i)
    return [[sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]


# --- K-PKE (§5) ---

def kpke_keygen(d):
    """Algorithm 13."""
    rho, sigma = G(d + bytes([K]))
    nn = 0
    a_hat = _gen_matrix(rho)
    s = []
    for _ in range(K):
        s.append(sample_poly_cbd(ETA1, PRF(ETA1, sigma, nn))); nn += 1
    e = []
    for _ in range(K):
        e.append(sample_poly_cbd(ETA1, PRF(ETA1, sigma, nn))); nn += 1
    s_hat = [ntt(x) for x in s]
    e_hat = [ntt(x) for x in e]
    t_hat = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = _add(acc, multiply_ntts(a_hat[i][j], s_hat[j]))
        t_hat.append(_add(acc, e_hat[i]))
    ek = b"".join(byte_encode(12, t) for t in t_hat) + rho
    dk = b"".join(byte_encode(12, s) for s in s_hat)
    return ek, dk


def kpke_encrypt(ek, m, r):
    """Algorithm 14."""
    nn = 0
    t_hat = [byte_decode(12, ek[384 * i:384 * (i + 1)]) for i in range(K)]
    rho = ek[384 * K:384 * K + 32]
    a_hat = _gen_matrix(rho)
    y = []
    for _ in range(K):
        y.append(sample_poly_cbd(ETA1, PRF(ETA1, r, nn))); nn += 1
    e1 = []
    for _ in range(K):
        e1.append(sample_poly_cbd(ETA2, PRF(ETA2, r, nn))); nn += 1
    e2 = sample_poly_cbd(ETA2, PRF(ETA2, r, nn))
    y_hat = [ntt(x) for x in y]
    u = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = _add(acc, multiply_ntts(a_hat[j][i], y_hat[j]))  # transpose
        u.append(_add(ntt_inv(acc), e1[i]))
    mu = [decompress(1, b) for b in byte_decode(1, m)]
    acc = [0] * N
    for i in range(K):
        acc = _add(acc, multiply_ntts(t_hat[i], y_hat[i]))
    v = _add(_add(ntt_inv(acc), e2), mu)
    c1 = b"".join(byte_encode(DU, [compress(DU, x) for x in ui]) for ui in u)
    c2 = byte_encode(DV, [compress(DV, x) for x in v])
    return c1 + c2


def kpke_decrypt(dk, c):
    """Algorithm 15."""
    c1, c2 = c[:32 * DU * K], c[32 * DU * K:]
    u = [[decompress(DU, x) for x in byte_decode(DU, c1[32 * DU * i:32 * DU * (i + 1)])] for i in range(K)]
    v = [decompress(DV, x) for x in byte_decode(DV, c2)]
    s_hat = [byte_decode(12, dk[384 * i:384 * (i + 1)]) for i in range(K)]
    acc = [0] * N
    for i in range(K):
        acc = _add(acc, multiply_ntts(s_hat[i], ntt(u[i])))
    w = _sub(v, ntt_inv(acc))
    return byte_encode(1, [compress(1, x) for x in w])


# --- ML-KEM (§6, §7) ---

def keygen_internal(d, z):
    """Algorithm 16: returns (ek, dk)."""
    if len(d) != 32 or len(z) != 32:
        raise ValueError("ML-KEM keygen: d and z are 32 bytes each")
    ek, dk_pke = kpke_keygen(d)
    dk = dk_pke + ek + H(ek) + z
    return ek, dk


def ek_check(ek) -> bool:
    """§7.2 input checks on an encapsulation key: the length (type check)
    and the modulus check ByteEncode12(ByteDecode12(ek)) = ek."""
    if len(ek) != EK_LEN:
        return False
    for i in range(K):
        blk = ek[384 * i:384 * (i + 1)]
        if byte_encode(12, byte_decode(12, blk)) != blk:
            return False
    return True


def encaps_internal(ek, m):
    """Algorithm 17: returns (K, c). The caller runs ek_check first."""
    if len(m) != 32:
        raise ValueError("ML-KEM encaps: m is 32 bytes")
    kk, r = G(m + H(ek))
    c = kpke_encrypt(ek, m, r)
    return kk, c


def encaps(ek, m):
    """Algorithm 20 with caller-supplied randomness m (for test vectors):
    the input check, then Algorithm 17. Raises on a bad ek."""
    if not ek_check(ek):
        raise ValueError("ML-KEM encaps: ek fails the FIPS 203 input check")
    return encaps_internal(ek, m)


def decaps_internal(dk, c):
    """Algorithm 18."""
    dk_pke = dk[:384 * K]
    ek_pke = dk[384 * K:768 * K + 32]
    h = dk[768 * K + 32:768 * K + 64]
    z = dk[768 * K + 64:768 * K + 96]
    m2 = kpke_decrypt(dk_pke, c)
    k2, r2 = G(m2 + h)
    kbar = J(z + c)
    c2 = kpke_encrypt(ek_pke, m2, r2)
    return k2 if c == c2 else kbar


def decaps(dk, c):
    """Algorithm 21: the input checks (§7.3), then Algorithm 18."""
    if len(c) != CT_LEN or len(dk) != DK_LEN:
        raise ValueError("ML-KEM decaps: bad length")
    if H(dk[384 * K:768 * K + 32]) != dk[768 * K + 32:768 * K + 64]:
        raise ValueError("ML-KEM decaps: dk hash check fails")
    return decaps_internal(dk, c)
