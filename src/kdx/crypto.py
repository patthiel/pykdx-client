"""Cryptographic primitives of the KDX protocol.

Everything here was reverse engineered from KDXClient (Windows 1600 build and
Linux BETA5) and verified against real captures.  See ``docs/PROTOCOL.md``.
"""
from __future__ import annotations

import hashlib
import struct

from ._backends import new_backend as _new_backend

M32 = 0xFFFFFFFF
BLOCK = 16

#: Key used by the client when the account password is empty (FUN_080a9624).
EMPTY_PASSWORD_WORDS = (
    0xEEA339DA, 0x6EBEAECA, 0x0D4B6B5E, 0xBA298EBA,
    0xEFBF5532, 0xC4B5A218, 0x90186095, 0x0907D8AF,
)


def rotl32(x: int, r: int) -> int:
    r &= 31
    return ((x << r) | (x >> (32 - r))) & M32


def rotr32(x: int, r: int) -> int:
    return rotl32(x, 32 - (r & 31))


def fnv1_32(data: bytes, seed: int = 1) -> int:
    """32-bit FNV-1 (multiply, then xor) with prime 0x01000193 and *seed* 1.

    Note the unusual seed: Haxial does not use the standard FNV offset basis.
    """
    h = seed
    for c in data:
        h = ((h * 0x01000193) & M32) ^ c
    return h


def password_key_words(password: bytes | str) -> tuple[int, ...]:
    """Derive the eight 32-bit key words from an account password.

    ``w[0..4]`` = SHA-1(password) read as little-endian words, ``w5 = w0``,
    ``w6 = w1``, ``w7 = byteswap32(FNV-1(password))``.  An empty password uses a
    fixed built-in key.

    NOTE: only ASCII passwords have been verified.  Whether the client
    normalises case or applies a non-ASCII encoding is still unknown (see TODO).
    """
    if isinstance(password, str):
        password = password.encode("utf-8")
    if not password:
        return EMPTY_PASSWORD_WORDS
    w = list(struct.unpack("<5I", hashlib.sha1(password).digest()))
    crc = struct.unpack("<I", struct.pack(">I", fnv1_32(password)))[0]
    return tuple(w + [w[0], w[1], crc])


def password_key(password: bytes | str) -> bytes:
    """32-byte Twofish-256 key for *password* (words packed little-endian)."""
    return struct.pack("<8I", *password_key_words(password))


class BlockCipher:
    """Twofish-256 in ECB mode, the only mode KDX uses after the handshake.

    ``backend`` is chosen automatically (libgcrypt, then numpy, then pure Python); see :mod:`kdx._backends`.
    """

    def __init__(self, key: bytes, backend: str | None = None):
        if len(key) != 32:
            raise ValueError("KDX keys are exactly 32 bytes")
        self._impl = _new_backend(key, backend)
        self.backend = self._impl.name

    def encrypt(self, data: bytes) -> bytes:
        if len(data) % BLOCK:
            raise ValueError("data must be a multiple of 16 bytes")
        return self._impl.encrypt(bytes(data))

    def decrypt(self, data: bytes) -> bytes:
        if len(data) % BLOCK:
            raise ValueError("data must be a multiple of 16 bytes")
        return self._impl.decrypt(bytes(data))


def lcg_xor(data: bytes) -> bytes:
    """The handshake 'obfuscation'.  It is its own inverse.

    The first big-endian 32-bit word is a seed sent in the clear.  Each
    following word is XORed with ``v``, where ``v = v*2 + 0x4878`` is stepped
    once per word, starting from the seed.  This is obfuscation, not security.
    """
    n = len(data) // 4
    words = list(struct.unpack(">%dI" % n, data[: n * 4]))
    v = words[0]
    for i in range(1, n):
        v = (v * 2 + 0x4878) & M32
        words[i] ^= v
    return struct.pack(">%dI" % n, *words) + data[n * 4:]


def pad_word(seq: int) -> int:
    """Filler word used to pad a record body to a 16-byte multiple."""
    return (seq * 0x41C64E6D + 0x3039) & M32
