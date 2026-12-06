"""The indexed-colour bitmap format of the server logo (record 0x6a).

Decoded from ``FUN_00437930`` of KDXClient 1600 and checked against a real record
(the body length matches the computed size exactly)::

    0   u8   version (1)
    1   u8   width
    2   u8   height
    3   u8   bits per pixel (8 or 4)
    4   u8   unknown (0)
    5   u8   palette size - 1
    6   RGB triples (3 bytes each; channel order assumed R,G,B - see TODO)
    ..  pad so pixel data starts at (palette_size_minus_1 + 10 + 2*palette_size) & ~3
    ..  rows, top to bottom: 8 bpp = width rounded up to 4 bytes; 4 bpp = (width rounded up to 8) / 2 bytes,
        high nibble first (nibble order assumed)
"""
from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass


@dataclass
class Bitmap:
    width: int
    height: int
    bpp: int
    palette: list          # [(r, g, b), ...]
    rows: list             # list of bytes, one palette index per pixel, unpadded

    @classmethod
    def parse(cls, body: bytes) -> "Bitmap":
        if len(body) < 6 or body[0] != 1:
            raise ValueError("not a KDX bitmap")
        _, w, h, bpp, _, n1 = body[:6]
        n = n1 + 1
        if not w or not h or bpp not in (4, 8):
            raise ValueError("unsupported bitmap")
        stride = (w + 3) & ~3 if bpp == 8 else ((w + 7) & ~7) >> 1
        start = (n1 + 10 + 2 * n) & ~3
        if len(body) < start + stride * h:
            raise ValueError("truncated bitmap")
        pal = [tuple(body[6 + 3 * i:9 + 3 * i]) for i in range(n)]
        rows = []
        for y in range(h):
            raw = body[start + y * stride:start + (y + 1) * stride]
            if bpp == 4:
                raw = bytes(v for b in raw for v in (b >> 4, b & 15))
            rows.append(raw[:w])
        return cls(w, h, bpp, pal, rows)

    def to_png(self) -> bytes:
        """Encode as a PNG (RGB) using only the standard library."""
        def chunk(tag: bytes, data: bytes) -> bytes:
            return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))
        pal = self.palette + [(0, 0, 0)] * 256
        raw = b"".join(b"\0" + b"".join(bytes(pal[i]) for i in row) for row in self.rows)
        return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", self.width, self.height, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def parse_icon(blob: bytes) -> Bitmap:
    """Decode a user icon (the ``icon`` field of :class:`kdx.messages.UserEntry`), from ``FUN_00402c50``::

        0   u8   format 1..4: 1-2 = 4 bits per pixel (512 bytes of pixels), 3-4 = 8 bits per pixel (1024 bytes)
        1   u8   palette size - 1
        2   RGB triples
        ..  32x32 pixels, rows top to bottom, no padding (4 bpp: 16 bytes per row, high nibble first - assumed)

    What distinguishes format 1 from 2 (and 3 from 4) is unknown; the capture uses 3.
    """
    if len(blob) < 2 or not 1 <= blob[0] <= 4:
        raise ValueError("not a KDX icon")
    bpp = 4 if blob[0] < 3 else 8
    n = blob[1] + 1
    start = 2 + 3 * n
    size = 512 if bpp == 4 else 1024
    if len(blob) < start + size:
        raise ValueError("truncated icon")
    pal = [tuple(blob[2 + 3 * i:5 + 3 * i]) for i in range(n)]
    rows = []
    for y in range(32):
        if bpp == 8:
            rows.append(bytes(blob[start + 32 * y:start + 32 * y + 32]))
        else:
            raw = blob[start + 16 * y:start + 16 * y + 16]
            rows.append(bytes(v for b in raw for v in (b >> 4, b & 15)))
    return Bitmap(32, 32, bpp, pal, rows)
