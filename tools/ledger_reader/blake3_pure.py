# Plain BLAKE3 (hash mode, 32-byte output) written from the published specification, no dependencies; used by
# a6-gen-vectors.py where the blake3 package is not installed, and checked there against every hash in approval_v1.json.
IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8
M32 = 0xFFFFFFFF


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def _g(s, a, b, c, d, x, y):
    s[a] = (s[a] + s[b] + x) & M32
    s[d] = _rotr(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32
    s[b] = _rotr(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + y) & M32
    s[d] = _rotr(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32
    s[b] = _rotr(s[b] ^ s[c], 7)


def _compress(cv, block_words, counter, block_len, flags):
    s = list(cv) + IV[:4] + [counter & M32, (counter >> 32) & M32, block_len, flags]
    m = list(block_words)
    for r in range(7):
        _g(s, 0, 4, 8, 12, m[0], m[1]); _g(s, 1, 5, 9, 13, m[2], m[3])
        _g(s, 2, 6, 10, 14, m[4], m[5]); _g(s, 3, 7, 11, 15, m[6], m[7])
        _g(s, 0, 5, 10, 15, m[8], m[9]); _g(s, 1, 6, 11, 12, m[10], m[11])
        _g(s, 2, 7, 8, 13, m[12], m[13]); _g(s, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[PERM[i]] for i in range(16)]
    return [s[i] ^ s[i + 8] for i in range(8)] + [s[i + 8] ^ cv[i] for i in range(8)]


def _words(block):
    block = block + b"\0" * (64 - len(block))
    return [int.from_bytes(block[4 * i:4 * i + 4], "little") for i in range(16)]


def _chunk_output(data, counter):
    """(cv, last block words, block len, flags) of one chunk, its last block not yet compressed."""
    cv = IV
    blocks = [data[i:i + 64] for i in range(0, len(data), 64)] or [b""]
    for i, b in enumerate(blocks[:-1]):
        cv = _compress(cv, _words(b), counter, 64, CHUNK_START if i == 0 else 0)[:8]
    last = blocks[-1]
    flags = CHUNK_END | (CHUNK_START if len(blocks) == 1 else 0)
    return cv, _words(last), counter, len(last), flags


def blake3(data: bytes) -> bytes:
    chunks = [data[i:i + 1024] for i in range(0, len(data), 1024)] or [b""]
    outs = [_chunk_output(c, n) for n, c in enumerate(chunks)]
    # merge left to right as the reference tree does: a left subtree is the largest power of two of chunks
    def tree(lo, hi):
        if hi - lo == 1:
            return outs[lo]
        n = hi - lo
        left = 1 << ((n - 1).bit_length() - 1)
        l, r = tree(lo, lo + left), tree(lo + left, hi)
        lcv = _compress(l[0], l[1], l[2], l[3], l[4])[:8]
        rcv = _compress(r[0], r[1], r[2], r[3], r[4])[:8]
        return IV, lcv + rcv, 0, 64, PARENT
    cv, w, ctr, ln, fl = tree(0, len(outs))
    out = _compress(cv, w, ctr, ln, fl | ROOT)
    return b"".join(x.to_bytes(4, "little") for x in out[:8])


def hexdigest(data: bytes) -> str:
    return blake3(data).hex()
