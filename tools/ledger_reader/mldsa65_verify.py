# Verification of an ML-DSA-65 signature, written from FIPS 204 (algorithms 3, 8, 21 to 23, 27 to 32 and 40 to 42), with an empty
# context. No dependencies. It verifies only: it holds no signing code. About 20 to 40 signatures a second.
# One check here is not tested: that no number in z is too large (GAMMA1 - BETA). A signature that fails only there can be made only by
# somebody who holds the secret key and signs in another way than the standard; the tests have none, and pass without this check.
import hashlib

Q, D, TAU, GAMMA1, GAMMA2, K, L, BETA, OMEGA = 8380417, 13, 49, 1 << 19, (8380417 - 1) // 32, 6, 5, 196, 55
C_LEN, Z_LEN = 48, 640
PK_LEN, SIG_LEN = 32 + 320 * K, C_LEN + Z_LEN * L + OMEGA + K
ZETAS = [pow(1753, int(f"{i:08b}"[::-1], 2), Q) for i in range(256)]


def _ntt(w):
    w, m, length = list(w), 0, 128
    while length:
        for start in range(0, 256, 2 * length):
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = w[j] - t
                w[j] += t
        length //= 2
    return [x % Q for x in w]


def _ntt_inverse(w):
    w, m, length = list(w), 256, 1
    while length < 256:
        for start in range(0, 256, 2 * length):
            m -= 1
            z = Q - ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = z * (t - w[j + length]) % Q
        length *= 2
    return [x * 8347681 % Q for x in w]


def _bits(data, width):
    n = int.from_bytes(data, "little")
    mask = (1 << width) - 1
    return [(n >> (width * i)) & mask for i in range(256)]


def _uniform(seed):
    need = 1680
    while True:
        s = hashlib.shake_128(seed).digest(need)
        out = []
        for i in range(0, need, 3):
            x = s[i] | s[i + 1] << 8 | (s[i + 2] & 0x7F) << 16
            if x < Q:
                out.append(x)
                if len(out) == 256:
                    return out
        need *= 2


def _challenge(seed):
    need = 512
    s = hashlib.shake_256(seed).digest(need)
    signs, at, c = int.from_bytes(s[:8], "little"), 8, [0] * 256
    for i in range(256 - TAU, 256):
        while True:
            if at == need:
                need *= 2
                s = hashlib.shake_256(seed).digest(need)
            j = s[at]
            at += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = -1 if signs & 1 else 1
        signs >>= 1
    return c


def _hints(y):
    """The positions each of the K hint polynomials marks, or None where the encoding is not the one a signer writes."""
    out, at = [], 0
    for i in range(K):
        end = y[OMEGA + i]
        if end < at or end > OMEGA:
            return None
        marks = y[at:end]
        if any(a >= b for a, b in zip(marks, marks[1:])):
            return None
        out.append(set(marks))
        at = end
    return None if any(y[at:OMEGA]) else out


def _use_hint(r, hint):
    r0 = r % (2 * GAMMA2)
    if r0 > GAMMA2:
        r0 -= 2 * GAMMA2
    high = 0 if r - r0 == Q - 1 else (r - r0) // (2 * GAMMA2)
    if r - r0 == Q - 1:
        r0 -= 1
    if hint:
        high = (high + (1 if r0 > 0 else -1)) % 16
    return high


class PublicKey:
    def __init__(self, raw):
        if len(raw) != PK_LEN:
            raise ValueError("not an ML-DSA-65 public key")
        rho = raw[:32]
        self.t1 = [_ntt([x << D for x in _bits(raw[32 + 320 * i:352 + 320 * i], 10)]) for i in range(K)]
        self.a = [[_uniform(rho + bytes([s, r])) for s in range(L)] for r in range(K)]
        self.tr = hashlib.shake_256(raw).digest(64)

    def verifies(self, message, sig):
        if len(sig) != SIG_LEN:
            return False
        c_seed, rest = sig[:C_LEN], sig[C_LEN:]
        z = [[GAMMA1 - x for x in _bits(rest[Z_LEN * i:Z_LEN * (i + 1)], 20)] for i in range(L)]
        hints = _hints(rest[Z_LEN * L:])
        if hints is None or any(abs(x) >= GAMMA1 - BETA for p in z for x in p):
            return False
        mu = hashlib.shake_256(self.tr + b"\0\0" + message).digest(64)
        c, z = _ntt(_challenge(c_seed)), [_ntt(p) for p in z]
        out = hashlib.shake_256(mu)
        for row, t, hint in zip(self.a, self.t1, hints):
            w = [sum(a[n] * p[n] for a, p in zip(row, z)) - c[n] * t[n] for n in range(256)]
            high = [_use_hint(x, n in hint) for n, x in enumerate(_ntt_inverse([x % Q for x in w]))]
            out.update(bytes(high[n] | high[n + 1] << 4 for n in range(0, 256, 2)))
        return out.digest(C_LEN) == c_seed
