"""The shared 'story' blob used by the handshake.

Both peers quote 20 bytes of a static ~1.5 KB text at an offset chosen by the
other side.  The text is embedded, copyrighted, in the official KDX Client
binary (and compiled into KDX Server), so this library does **not** ship it.
Extract it once from a client you legitimately own::

    python -m kdx.blob /path/to/KDXClient.exe  > story.bin

The extractor looks for the marker the blob starts with and reads up to the
next NUL byte.  It has been checked against the Windows 1600 exe and the Linux
BETA5 binary (both yield a 1578-byte blob).
"""
from __future__ import annotations

import sys

#: First bytes of the blob (identifies it inside a client binary).
MARKER = b"This program including the following story is Copyright"
MIN_LEN = 1100  # offsets up to at least 1532 were observed on the wire


class BlobNotFound(Exception):
    pass


def extract_from_binary(data: bytes) -> bytes:
    """Find the blob in the raw bytes of an official client or server binary."""
    start = data.find(MARKER)
    if start < 0:
        raise BlobNotFound("marker not found: is this a KDX client binary?")
    end = data.find(b"\x00", start)
    blob = data[start:end if end >= 0 else None]
    if len(blob) < MIN_LEN:
        raise BlobNotFound(f"found a candidate but it is only {len(blob)} bytes")
    return blob


def extract_from_file(path: str) -> bytes:
    with open(path, "rb") as fh:
        return extract_from_binary(fh.read())


if __name__ == "__main__":  # pragma: no cover
    if len(sys.argv) != 2:
        sys.exit("usage: python -m kdx.blob KDXClient.exe > story.bin")
    sys.stdout.buffer.write(extract_from_file(sys.argv[1]))
