"""Pure-Python Twofish (Schneier et al.), 128/192/256-bit keys, single-block ECB.

Written from the public specification so that ``kdx`` has no native or
abandoned third-party dependency.  Not constant-time and not fast; KDX traffic
is small.  Verified against the official known-answer test vectors and against
the C ``twofish`` package (see tests/test_twofish.py).
"""
from __future__ import annotations

import struct

_M = 0xFFFFFFFF

_Q0 = (
    (0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC, 0xA, 0x4),
    (0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0, 0x9, 0xD),
    (0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4, 0x7, 0x1),
    (0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5, 0xC, 0xA),
)
_Q1 = (
    (0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA, 0xC, 0x5),
    (0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9, 0x0, 0x8),
    (0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB, 0x3, 0xF),
    (0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0, 0x8, 0xA),
)
_MDS = ((0x01, 0xEF, 0x5B, 0x5B), (0x5B, 0xEF, 0xEF, 0x01), (0xEF, 0x5B, 0x01, 0xEF), (0xEF, 0x01, 0xEF, 0x5B))
_RS = (
    (0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E),
    (0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5),
    (0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19),
    (0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03),
)


def _ror4(x: int, n: int) -> int:
    return ((x >> n) | (x << (4 - n))) & 0xF


def _q(x: int, t) -> int:
    a0, b0 = x >> 4, x & 15
    a1 = a0 ^ b0
    b1 = a0 ^ _ror4(b0, 1) ^ ((8 * a0) & 15)
    a2, b2 = t[0][a1], t[1][b1]
    a3 = a2 ^ b2
    b3 = a2 ^ _ror4(b2, 1) ^ ((8 * a2) & 15)
    return 16 * t[3][b3] + t[2][a3]


_q0 = [_q(x, _Q0) for x in range(256)]
_q1 = [_q(x, _Q1) for x in range(256)]


def _gfmul(a: int, b: int, poly: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return r


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _M


def _ror(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _M


def _h(x: int, l: list[int], k: int) -> int:
    y = [(x >> (8 * i)) & 0xFF for i in range(4)]
    lb = [[(w >> (8 * i)) & 0xFF for i in range(4)] for w in l]
    if k == 4:
        y = [_q1[y[0]] ^ lb[3][0], _q0[y[1]] ^ lb[3][1], _q0[y[2]] ^ lb[3][2], _q1[y[3]] ^ lb[3][3]]
    if k >= 3:
        y = [_q1[y[0]] ^ lb[2][0], _q1[y[1]] ^ lb[2][1], _q0[y[2]] ^ lb[2][2], _q0[y[3]] ^ lb[2][3]]
    y = [
        _q1[_q0[_q0[y[0]] ^ lb[1][0]] ^ lb[0][0]],
        _q0[_q0[_q1[y[1]] ^ lb[1][1]] ^ lb[0][1]],
        _q1[_q1[_q0[y[2]] ^ lb[1][2]] ^ lb[0][2]],
        _q0[_q1[_q1[y[3]] ^ lb[1][3]] ^ lb[0][3]],
    ]
    z = 0
    for j in range(4):
        v = 0
        for i in range(4):
            v ^= _gfmul(_MDS[j][i], y[i], 0x169)
        z |= v << (8 * j)
    return z


class Twofish:
    block_size = 16

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("Twofish key must be 16, 24 or 32 bytes")
        k = len(key) // 8
        w = struct.unpack("<%dI" % (2 * k), key)
        me, mo = list(w[0::2]), list(w[1::2])
        s = []
        for i in range(k):
            chunk = key[8 * i:8 * i + 8]
            word = 0
            for j in range(4):
                v = 0
                for m in range(8):
                    v ^= _gfmul(_RS[j][m], chunk[m], 0x14D)
                word |= v << (8 * j)
            s.append(word)
        s.reverse()
        rho = 0x01010101
        sk = []
        for i in range(20):
            a = _h(2 * i * rho & _M, me, k)
            b = _rol(_h((2 * i + 1) * rho & _M, mo, k), 8)
            sk.append((a + b) & _M)
            sk.append(_rol((a + 2 * b) & _M, 9))
        self._k = sk
        # key-dependent S-box tables: g(x) = T0[b0]^T1[b1]^T2[b2]^T3[b3]
        tabs = []
        for i in range(4):
            tab = []
            for b in range(256):
                y = [0, 0, 0, 0]
                y[i] = b
                # run only byte i through its q-chain, then multiply the MDS column
                yy = _sbox_byte(i, b, s, k)
                z = 0
                for j in range(4):
                    z |= _gfmul(_MDS[j][i], yy, 0x169) << (8 * j)
                tab.append(z)
            tabs.append(tab)
        self._t = tabs

    def _g(self, x: int) -> int:
        t = self._t
        return t[0][x & 0xFF] ^ t[1][(x >> 8) & 0xFF] ^ t[2][(x >> 16) & 0xFF] ^ t[3][x >> 24]

    def encrypt(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("block must be 16 bytes")
        k, g = self._k, self._g
        r0, r1, r2, r3 = (a ^ b for a, b in zip(struct.unpack("<4I", block), k[0:4]))
        for r in range(16):
            t0, t1 = g(r0), g(_rol(r1, 8))
            f0 = (t0 + t1 + k[2 * r + 8]) & _M
            f1 = (t0 + 2 * t1 + k[2 * r + 9]) & _M
            r2 = _ror(r2 ^ f0, 1)
            r3 = _rol(r3, 1) ^ f1
            r0, r1, r2, r3 = r2, r3, r0, r1
        return struct.pack("<4I", r2 ^ k[4], r3 ^ k[5], r0 ^ k[6], r1 ^ k[7])

    def decrypt(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("block must be 16 bytes")
        k, g = self._k, self._g
        c0, c1, c2, c3 = struct.unpack("<4I", block)
        r2, r3, r0, r1 = c0 ^ k[4], c1 ^ k[5], c2 ^ k[6], c3 ^ k[7]
        for r in range(15, -1, -1):
            r0, r1, r2, r3 = r2, r3, r0, r1  # undo swap
            t0, t1 = g(r0), g(_rol(r1, 8))
            f0 = (t0 + t1 + k[2 * r + 8]) & _M
            f1 = (t0 + 2 * t1 + k[2 * r + 9]) & _M
            r2 = _rol(r2, 1) ^ f0
            r3 = _ror(r3 ^ f1, 1)
        return struct.pack("<4I", r0 ^ k[0], r1 ^ k[1], r2 ^ k[2], r3 ^ k[3])


def _sbox_byte(i: int, b: int, s: list[int], k: int) -> int:
    """Key-dependent S-box ``i`` applied to input byte ``b`` (the pre-MDS value)."""
    lb = [[(w >> (8 * n)) & 0xFF for n in range(4)] for w in s]
    chains = (
        (_q1, _q0, _q0, _q1),  # k==4 stage (only used when k == 4)
        (_q1, _q1, _q0, _q0),  # k>=3 stage
    )
    y = b
    if k == 4:
        y = chains[0][i][y] ^ lb[3][i]
    if k >= 3:
        y = chains[1][i][y] ^ lb[2][i]
    if i == 0:
        return _q1[_q0[_q0[y] ^ lb[1][0]] ^ lb[0][0]]
    if i == 1:
        return _q0[_q0[_q1[y] ^ lb[1][1]] ^ lb[0][1]]
    if i == 2:
        return _q1[_q1[_q0[y] ^ lb[1][2]] ^ lb[0][2]]
    return _q0[_q1[_q1[y] ^ lb[1][3]] ^ lb[0][3]]
