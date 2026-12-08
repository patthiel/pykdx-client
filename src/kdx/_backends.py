"""Twofish-ECB over many blocks, with the fastest implementation available.

KDX file transfers push every byte through Twofish, so block-at-a-time pure Python (about 1 MB/s) is the limit of a
download.  ECB blocks are independent, which allows three interchangeable backends:

``gcrypt``  the system's libgcrypt through ctypes (standard on Linux; ``brew install libgcrypt`` on macOS) - fastest
``numpy``   vectorised over all blocks, used if numpy happens to be installed
``python``  a batched pure-Python loop - always available, no dependencies

The first one that loads and agrees with the reference implementation is used.  Set ``KDX_TWOFISH`` to one of the
names to force a choice.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import os
import struct

from ._twofish import Twofish

BLOCK = 16
_M = 0xFFFFFFFF


class PythonBackend:
    """Same algorithm as :class:`Twofish`, unrolled into two-round steps with no per-block function calls."""

    name = "python"

    def __init__(self, key: bytes):
        tf = Twofish(key)
        self._k, self._t = tf._k, tf._t

    def decrypt(self, data: bytes) -> bytes:
        k = self._k
        t0, t1, t2, t3 = self._t
        words = struct.unpack("<%dI" % (len(data) // 4), data)
        out = [0] * len(words)
        rounds = [(k[2 * r + 8], k[2 * r + 9], k[2 * r + 6], k[2 * r + 7]) for r in range(15, 0, -2)]
        for i in range(0, len(words), 4):
            c, d = words[i] ^ k[4], words[i + 1] ^ k[5]
            a, b = words[i + 2] ^ k[6], words[i + 3] ^ k[7]
            for ka, kb, kc, kd in rounds:
                x = t0[c & 255] ^ t1[c >> 8 & 255] ^ t2[c >> 16 & 255] ^ t3[c >> 24]
                y = t0[d >> 24] ^ t1[d & 255] ^ t2[d >> 8 & 255] ^ t3[d >> 16 & 255]
                a = ((a << 1 | a >> 31) & _M) ^ ((x + y + ka) & _M)
                b ^= (x + y + y + kb) & _M
                b = (b >> 1 | b << 31) & _M
                x = t0[a & 255] ^ t1[a >> 8 & 255] ^ t2[a >> 16 & 255] ^ t3[a >> 24]
                y = t0[b >> 24] ^ t1[b & 255] ^ t2[b >> 8 & 255] ^ t3[b >> 16 & 255]
                c = ((c << 1 | c >> 31) & _M) ^ ((x + y + kc) & _M)
                d ^= (x + y + y + kd) & _M
                d = (d >> 1 | d << 31) & _M
            out[i], out[i + 1], out[i + 2], out[i + 3] = a ^ k[0], b ^ k[1], c ^ k[2], d ^ k[3]
        return struct.pack("<%dI" % len(out), *out)

    def encrypt(self, data: bytes) -> bytes:
        k = self._k
        t0, t1, t2, t3 = self._t
        words = struct.unpack("<%dI" % (len(data) // 4), data)
        out = [0] * len(words)
        rounds = [(k[2 * r + 8], k[2 * r + 9], k[2 * r + 10], k[2 * r + 11]) for r in range(0, 16, 2)]
        for i in range(0, len(words), 4):
            a, b = words[i] ^ k[0], words[i + 1] ^ k[1]
            c, d = words[i + 2] ^ k[2], words[i + 3] ^ k[3]
            for ka, kb, kc, kd in rounds:
                x = t0[a & 255] ^ t1[a >> 8 & 255] ^ t2[a >> 16 & 255] ^ t3[a >> 24]
                y = t0[b >> 24] ^ t1[b & 255] ^ t2[b >> 8 & 255] ^ t3[b >> 16 & 255]
                c ^= (x + y + ka) & _M
                c = (c >> 1 | c << 31) & _M
                d = ((d << 1 | d >> 31) & _M) ^ ((x + y + y + kb) & _M)
                x = t0[c & 255] ^ t1[c >> 8 & 255] ^ t2[c >> 16 & 255] ^ t3[c >> 24]
                y = t0[d >> 24] ^ t1[d & 255] ^ t2[d >> 8 & 255] ^ t3[d >> 16 & 255]
                a ^= (x + y + kc) & _M
                a = (a >> 1 | a << 31) & _M
                b = ((b << 1 | b >> 31) & _M) ^ ((x + y + y + kd) & _M)
            out[i], out[i + 1], out[i + 2], out[i + 3] = c ^ k[4], d ^ k[5], a ^ k[6], b ^ k[7]
        return struct.pack("<%dI" % len(out), *out)


class NumpyBackend:
    """All blocks of a buffer processed in parallel as uint32 arrays (arithmetic wraps modulo 2**32)."""

    name = "numpy"
    _SLICE = 4096                                   # blocks per pass, to stay within the CPU caches

    def __init__(self, key: bytes):
        import numpy as np
        self._np = np
        tf = Twofish(key)
        self._k = np.array(tf._k, dtype=np.uint32)
        self._t = [np.array(t, dtype=np.uint32) for t in tf._t]

    def _g(self, x, rotated: bool):
        t0, t1, t2, t3 = self._t
        b0, b1, b2, b3 = x & 255, x >> 8 & 255, x >> 16 & 255, x >> 24
        if rotated:                                 # g(rol(x, 8))
            return t0.take(b3) ^ t1.take(b0) ^ t2.take(b1) ^ t3.take(b2)
        return t0.take(b0) ^ t1.take(b1) ^ t2.take(b2) ^ t3.take(b3)

    def _run(self, data: bytes, decrypting: bool) -> bytes:
        np, k = self._np, self._k
        words = np.frombuffer(data, dtype="<u4").reshape(-1, 4)
        out = np.empty_like(words)
        for start in range(0, len(words), self._SLICE):
            w = words[start:start + self._SLICE]
            if decrypting:
                c, d, a, b = w[:, 0] ^ k[4], w[:, 1] ^ k[5], w[:, 2] ^ k[6], w[:, 3] ^ k[7]
                for r in range(15, -1, -1):
                    x, y = self._g(c, False), self._g(d, True)
                    a = ((a << 1) | (a >> 31)) ^ (x + y + k[2 * r + 8])
                    b = b ^ (x + y + y + k[2 * r + 9])
                    b = (b >> 1) | (b << 31)
                    a, b, c, d = c, d, a, b
                result = (a ^ k[0], b ^ k[1], c ^ k[2], d ^ k[3])
            else:
                a, b, c, d = w[:, 0] ^ k[0], w[:, 1] ^ k[1], w[:, 2] ^ k[2], w[:, 3] ^ k[3]
                for r in range(16):
                    x, y = self._g(a, False), self._g(b, True)
                    c = c ^ (x + y + k[2 * r + 8])
                    c = (c >> 1) | (c << 31)
                    d = ((d << 1) | (d >> 31)) ^ (x + y + y + k[2 * r + 9])
                    a, b, c, d = c, d, a, b
                result = (c ^ k[4], d ^ k[5], a ^ k[6], b ^ k[7])
            for column, values in enumerate(result):
                out[start:start + self._SLICE, column] = values
        return out.tobytes()

    def decrypt(self, data: bytes) -> bytes:
        return self._run(data, True)

    def encrypt(self, data: bytes) -> bytes:
        return self._run(data, False)


_GCRY_CIPHER_TWOFISH, _GCRY_CIPHER_MODE_ECB = 10, 1
_gcrypt_lib = None


def _load_gcrypt():
    global _gcrypt_lib
    if _gcrypt_lib is not None:
        return _gcrypt_lib
    candidates = [ctypes.util.find_library("gcrypt"), "libgcrypt.so.20",
                  "/opt/homebrew/opt/libgcrypt/lib/libgcrypt.20.dylib",
                  "/usr/local/opt/libgcrypt/lib/libgcrypt.20.dylib"]
    for path in candidates:
        if not path:
            continue
        try:
            lib = ctypes.CDLL(path)
            break
        except OSError:
            continue
    else:
        raise OSError("libgcrypt not found")
    lib.gcry_check_version.argtypes, lib.gcry_check_version.restype = [ctypes.c_char_p], ctypes.c_char_p
    lib.gcry_cipher_open.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_int, ctypes.c_int, ctypes.c_uint]
    lib.gcry_cipher_setkey.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
    lib.gcry_cipher_close.argtypes, lib.gcry_cipher_close.restype = [ctypes.c_void_p], None
    for fn in (lib.gcry_cipher_encrypt, lib.gcry_cipher_decrypt):
        fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
        fn.restype = ctypes.c_uint
    lib.gcry_cipher_open.restype = lib.gcry_cipher_setkey.restype = ctypes.c_uint
    lib.gcry_check_version(None)                    # required initialisation
    _gcrypt_lib = lib
    return lib


class GcryptBackend:
    name = "gcrypt"

    def __init__(self, key: bytes):
        self._lib = _load_gcrypt()
        self._handle = ctypes.c_void_p()
        if self._lib.gcry_cipher_open(ctypes.byref(self._handle), _GCRY_CIPHER_TWOFISH, _GCRY_CIPHER_MODE_ECB, 0):
            raise OSError("libgcrypt cannot open Twofish")
        if self._lib.gcry_cipher_setkey(self._handle, key, len(key)):
            raise OSError("libgcrypt rejected the key")

    def _run(self, fn, data: bytes) -> bytes:
        if not data:
            return b""
        out = ctypes.create_string_buffer(len(data))
        if fn(self._handle, out, len(data), data, len(data)):
            raise OSError("libgcrypt cipher operation failed")
        return out.raw

    def decrypt(self, data: bytes) -> bytes:
        return self._run(self._lib.gcry_cipher_decrypt, data)

    def encrypt(self, data: bytes) -> bytes:
        return self._run(self._lib.gcry_cipher_encrypt, data)

    def __del__(self):
        if getattr(self, "_handle", None):
            self._lib.gcry_cipher_close(self._handle)


BACKENDS = {"gcrypt": GcryptBackend, "numpy": NumpyBackend, "python": PythonBackend}


def _self_test(backend, key: bytes) -> bool:
    sample = bytes(range(64))
    reference = Twofish(key)
    expected = b"".join(reference.encrypt(sample[i:i + BLOCK]) for i in range(0, len(sample), BLOCK))
    return backend.encrypt(sample) == expected and backend.decrypt(expected) == sample


def new_backend(key: bytes, name: str | None = None):
    """A cipher object for *key* with ``encrypt``/``decrypt`` over whole multiples of 16 bytes."""
    name = name or os.environ.get("KDX_TWOFISH") or None
    if name:
        return BACKENDS[name](key)
    for factory in (GcryptBackend, NumpyBackend):
        try:
            backend = factory(key)
            if _self_test(backend, key):
                return backend
        except Exception:                           # not installed or not usable: try the next one
            continue
    return PythonBackend(key)
