"""Record layer: scrambled headers, Twofish-ECB framing, sequence numbers.

Wire format after the handshake (both directions)::

    record := E(header16) E(body block)*          # E = Twofish-256 ECB
    header := scramble(type, flags, seq, length)  # four big-endian u32
    body   := payload, zero..LCG padded to a multiple of 16 bytes

The header scrambler is ``FUN_00401730`` in KDXClient 1600.  The Linux BETA5
build uses a plain (unscrambled) header; this module implements 1600.
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import Iterator

from .crypto import BLOCK, M32, BlockCipher, pad_word, rotl32, rotr32

REPLY_FLAG = 0x10000  #: ``flags`` value of a reply (echoes the request's seq)
MAX_RECORD = 0x40000  #: the client rejects bigger records (transport+0x10)

_K_TYPE, _K_FLAGS, _K_SEQ, _K_LEN = 0x6E7DFD34, 0xE152DA04, 0xA95A759B, 0x06992E25


@dataclass(frozen=True)
class Header:
    type: int
    flags: int
    seq: int
    length: int

    @property
    def is_reply(self) -> bool:
        return bool(self.flags & REPLY_FLAG)


def scramble_header(h: Header) -> bytes:
    return struct.pack(
        ">4I",
        rotl32(h.type, 13) ^ _K_TYPE,
        rotr32(h.flags, 6) ^ _K_FLAGS,
        rotl32(h.seq, 7) ^ _K_SEQ,
        rotr32(h.length, 3) ^ _K_LEN,
    )


def unscramble_header(raw: bytes) -> Header:
    w0, w1, w2, w3 = struct.unpack(">4I", raw)
    return Header(
        type=rotr32(w0 ^ _K_TYPE, 13),
        flags=rotl32(w1 ^ _K_FLAGS, 6),
        seq=rotr32(w2 ^ _K_SEQ, 7),
        length=rotl32(w3 ^ _K_LEN, 3),
    )


@dataclass(frozen=True)
class Record:
    header: Header
    body: bytes

    @property
    def type(self) -> int:
        return self.header.type

    @property
    def seq(self) -> int:
        return self.header.seq


class RecordError(Exception):
    pass


@dataclass(frozen=True)
class Chunk:
    """A piece of a *streamed* record body (see ``RecordReader(stream_types=...)``).

    File downloads send the whole remaining file as ONE record (0x19e) that can be megabytes long, so bodies of
    streamed types are delivered incrementally instead of being buffered.  ``last`` is True on the final chunk of
    the record (an empty record gives a single empty chunk with ``last=True``)."""
    header: Header
    data: bytes
    last: bool

    @property
    def type(self) -> int:
        return self.header.type

    @property
    def seq(self) -> int:
        return self.header.seq


class RecordWriter:
    """Builds encrypted records for one direction of a connection."""

    def __init__(self, cipher: BlockCipher, start_seq: int | None = None):
        self._cipher = cipher
        # The real client starts from a random value and increments (0 is skipped).
        self._seq = int.from_bytes(os.urandom(4), "big") if start_seq is None else start_seq

    def next_seq(self) -> int:
        self._seq = (self._seq + 1) & M32 or 1
        return self._seq

    def pack(self, type_: int, body: bytes = b"", *, reply_to: int | None = None) -> tuple[int, bytes]:
        """Return ``(seq, wire_bytes)``.  Pass *reply_to* to build a reply."""
        if reply_to is None:
            seq, flags = self.next_seq(), 0
        else:
            seq, flags = reply_to, REPLY_FLAG
        if len(body) > MAX_RECORD:
            raise RecordError("body too large")
        padded = body
        if len(body) % BLOCK:
            fill = struct.pack("<I", pad_word(seq)) * 4
            tail = len(body) % BLOCK
            padded = body + fill[tail:]
        hdr = scramble_header(Header(type_, flags, seq, len(body)))
        return seq, self._cipher.encrypt(hdr + padded)


class RecordReader:
    """Incremental decoder: ``feed()`` bytes, iterate complete records.

    Record types in *stream_types* are not buffered: they are yielded as :class:`Chunk` objects as soon as whole
    16-byte blocks arrive, and may be larger than ``MAX_RECORD``.
    """

    def __init__(self, cipher: BlockCipher, stream_types=()):
        self._cipher = cipher
        self._buf = bytearray()
        self._stream_types = frozenset(stream_types)
        self._cur: Header | None = None      # header of the streamed record in progress
        self._left = 0                        # padded body bytes still to come
        self._sent = 0                        # real body bytes already delivered

    def feed(self, data: bytes):
        self._buf += data
        while True:
            if self._cur is not None:
                n = min(len(self._buf), self._left) // BLOCK * BLOCK
                if n == 0:
                    return
                plain = self._cipher.decrypt(bytes(self._buf[:n]))
                del self._buf[:n]
                self._left -= n
                keep = min(len(plain), self._cur.length - self._sent)
                self._sent += keep
                last = self._left == 0
                hdr = self._cur
                if last:
                    self._cur = None
                yield Chunk(hdr, plain[:keep], last)
                continue
            if len(self._buf) < BLOCK:
                return
            hdr = unscramble_header(self._cipher.decrypt(bytes(self._buf[:BLOCK])))
            streamed = hdr.type in self._stream_types
            if hdr.length > MAX_RECORD and not streamed:
                raise RecordError(f"implausible record length {hdr.length}: wrong key or desynchronised stream")
            padded = (hdr.length + BLOCK - 1) & ~(BLOCK - 1)
            if streamed:
                del self._buf[:BLOCK]
                if padded == 0:
                    yield Chunk(hdr, b"", True)
                    continue
                self._cur, self._left, self._sent = hdr, padded, 0
                continue
            if len(self._buf) < BLOCK + padded:
                return
            body = self._cipher.decrypt(bytes(self._buf[BLOCK:BLOCK + padded]))[: hdr.length]
            del self._buf[:BLOCK + padded]
            yield Record(hdr, body)
