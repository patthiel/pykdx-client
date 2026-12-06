"""The two-message handshake that precedes every KDX connection.

Both peers send a *hello* (obfuscated, carries the account name and a nonce),
then an *auth* message proving knowledge of the password-derived key and of a
shared static text blob (the "story" embedded in the official client).

This implementation is symmetric (client and server roles) so it can be tested
in a loopback without a real server.
"""
from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass

from .crypto import BlockCipher, lcg_xor

MAGIC1 = b"%TXP"
MAGIC2 = b"%KDX"
ROLE_CLIENT = 0x10
ROLE_SERVER = 0x20
PROTOCOL_VERSION = 1
HELLO_FIXED = 36          # bytes before the account name
AUTH_LEN = 44
AUTH_OK = 0x10            # status byte of a successful auth message
PROOF_LEN = 20            # bytes of the shared blob quoted in the auth message
MAX_NAME = 31


class HandshakeError(Exception):
    pass


class BlobOffsetError(HandshakeError):
    """The peer asked for a quote beyond the end of our copy of the shared text.

    Seen against a real 1620 server (offset 1638 with a 1578-byte blob) in roughly one handshake in six; the cause
    is not understood yet (see TODO.md).  A fresh connection picks a new random offset, so retrying works."""

    def __init__(self, offset: int, size: int):
        super().__init__(f"peer asked for blob offset {offset} but our blob has only {size} bytes")
        self.offset, self.size = offset, size


class AuthRejected(HandshakeError):
    """The peer's auth message carried a non-OK status code (1..4)."""

    def __init__(self, status: int):
        super().__init__(f"peer rejected authentication (status {status:#x})")
        self.status = status


def hello_length(name_len: int) -> int:
    return (name_len + 0x27) & ~3


@dataclass
class Hello:
    seed: int
    role: int
    name: bytes
    blob_offset: int
    nonce: bytes            # 12 bytes: three u32 as they appear on the wire
    version: int = PROTOCOL_VERSION

    def pack(self) -> bytes:
        if len(self.nonce) != 12 or len(self.name) > MAX_NAME:
            raise ValueError("bad nonce or name length")
        raw = bytearray(hello_length(len(self.name)))
        raw[0:4] = struct.pack(">I", self.seed)
        raw[4:8] = MAGIC1
        raw[8:12] = MAGIC2
        raw[12] = self.version
        raw[13] = self.role
        raw[14] = 0
        raw[15] = len(self.name)
        raw[22:24] = struct.pack(">H", self.blob_offset)
        raw[24:36] = self.nonce
        raw[36:36 + len(self.name)] = self.name
        return lcg_xor(bytes(raw))

    @staticmethod
    def peek_length(first16: bytes) -> int:
        """Total length of a hello given its first 16 wire bytes."""
        return hello_length(lcg_xor(first16)[15])

    @classmethod
    def parse(cls, wire: bytes) -> "Hello":
        raw = lcg_xor(wire)
        if raw[4:12] != MAGIC1 + MAGIC2:
            raise HandshakeError("bad magic: not a KDX peer (or wrong protocol version)")
        n = raw[15]
        if n > MAX_NAME or len(raw) != hello_length(n):
            raise HandshakeError("malformed hello")
        return cls(
            seed=struct.unpack(">I", raw[0:4])[0], role=raw[13], name=raw[36:36 + n],
            blob_offset=struct.unpack(">H", raw[22:24])[0], nonce=raw[24:36], version=raw[12],
        )


def _proof(key_words: tuple[int, ...], peer_nonce: bytes, cipher: BlockCipher) -> bytes:
    k = [struct.pack("<I", w) for w in key_words]
    n = peer_nonce
    material = b"".join([k[0], n[0:4], k[1], k[2], n[4:8], k[3], k[4], n[8:12], k[5], k[6], k[7]])
    d = hashlib.sha1(material).digest()
    return cipher.encrypt(d[:16]) + d[16:]


def make_auth(key_words: tuple[int, ...], cipher: BlockCipher, peer_nonce: bytes,
              blob: bytes, peer_blob_offset: int, status: int = AUTH_OK) -> bytes:
    """Build our 44-byte auth message (``peer_*`` come from the peer's hello)."""
    quote = blob[peer_blob_offset:peer_blob_offset + PROOF_LEN]
    if len(quote) != PROOF_LEN:
        raise BlobOffsetError(peer_blob_offset, len(blob))
    raw = _proof(key_words, peer_nonce, cipher) + quote + bytes([status, 0, 0, 0])
    return lcg_xor(raw)


def check_auth(wire: bytes, key_words: tuple[int, ...], cipher: BlockCipher, own_nonce: bytes,
               blob: bytes, own_blob_offset: int) -> None:
    """Verify the peer's auth message; raise :class:`HandshakeError` on failure."""
    if len(wire) != AUTH_LEN:
        raise HandshakeError("auth message has wrong length")
    raw = lcg_xor(wire)
    status = raw[40]
    if status != AUTH_OK:
        raise AuthRejected(status)
    if raw[:20] != _proof(key_words, own_nonce, cipher):
        raise HandshakeError("password proof mismatch (wrong password or key derivation)")
    if raw[20:40] != blob[own_blob_offset:own_blob_offset + PROOF_LEN]:
        raise HandshakeError("shared text blob mismatch (wrong KDX version / blob)")


def random_nonce() -> bytes:
    """Nonce shaped like the official client's (word 0 ends in 0x03a4)."""
    n0 = (int.from_bytes(os.urandom(2), "big") << 16) | 0x03A4
    return struct.pack(">I", n0) + os.urandom(8)


class Handshake:
    """One side of the handshake.  Works as client or server.

    Client::

        hs = Handshake(ROLE_CLIENT, account, key_words, blob)
        send(hs.hello_bytes())
        hs.read_hello(recv_hello())          # server hello
        send(hs.auth_bytes())
        hs.check_auth(recv(AUTH_LEN))        # raises on failure
        cipher = hs.cipher                   # use for the record layer
    """

    def __init__(self, role: int, account: bytes | str, key_words: tuple[int, ...], blob: bytes, *,
                 seed: int | None = None, nonce: bytes | None = None, blob_offset: int | None = None):
        if isinstance(account, str):
            account = account.encode("utf-8")
        self.role = role
        self.key_words = key_words
        self.cipher = BlockCipher(struct.pack("<8I", *key_words))
        self.blob = blob
        span = len(blob) - 0x13
        if span <= 0:
            raise ValueError("blob too short")
        self.own = Hello(
            seed=int.from_bytes(os.urandom(4), "big") if seed is None else seed,
            role=role, name=account,
            blob_offset=(int.from_bytes(os.urandom(4), "big") % span) if blob_offset is None else blob_offset,
            nonce=random_nonce() if nonce is None else nonce,
        )
        self.peer: Hello | None = None

    def hello_bytes(self) -> bytes:
        return self.own.pack()

    def read_hello(self, wire: bytes) -> Hello:
        self.peer = Hello.parse(wire)
        if self.peer.nonce == self.own.nonce:
            raise HandshakeError("peer nonce equals ours (reflection attack?)")
        return self.peer

    def auth_bytes(self, status: int = AUTH_OK) -> bytes:
        if self.peer is None:
            raise HandshakeError("read the peer's hello first")
        return make_auth(self.key_words, self.cipher, self.peer.nonce, self.blob, self.peer.blob_offset, status)

    def check_auth(self, wire: bytes) -> None:
        check_auth(wire, self.key_words, self.cipher, self.own.nonce, self.blob, self.own.blob_offset)
