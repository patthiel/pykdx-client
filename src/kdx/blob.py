"""The shared 'story' blob used by the handshake.

Both peers quote 20 bytes of a static ~1.5 KB text at an offset chosen by the
other side.  The text is embedded, copyrighted, in the official KDX Client
binary (and compiled into KDX Server), so this library does **not** ship it.
Extract it once from a client you legitimately own::

    python -m kdx.blob /path/to/KDXClient.exe  > story.bin

The extractor looks for the marker the table starts with and reads 1739 bytes
(the text, a NUL and 160 more bytes).  The result is identical in the Windows
1600 exe, the Linux BETA5 client and the 1620 server.
"""
from __future__ import annotations

import sys

#: First bytes of the blob (identifies it inside a client binary).
MARKER = b"This program including the following story is Copyright"
TABLE_LEN = 1739  #: the whole table: 1578 bytes of text, a NUL, then 160 more bytes (all builds are identical)
TABLE_SHA256 = "4fca7636e77e85fdde95862a6be66e12e5e031ad61add65c5e975d3daff4b9e7"  #: published by the kdx Rust project
MIN_LEN = 1100  # a text-only copy is accepted but offsets past its end cannot be answered (see BlobOffsetError)


class BlobNotFound(Exception):
    pass


def bundled() -> bytes | None:
    """The shared text from a private ``kdx/_story.py`` module, or ``None`` if there is none.

    The published repository does not contain that module (see ``AGENTS.md``): it exists only in private forks whose
    owner has the rights holder's permission.  Without it, extract the text from a client you own."""
    try:
        from . import _story            # type: ignore[attr-defined]
    except ImportError:
        return None
    text = getattr(_story, "STORY", None)
    return text.encode("latin-1") if isinstance(text, str) else text


def resolve(blob: bytes | None = None) -> bytes:
    """Return *blob* if given, else the bundled text, else raise :class:`BlobNotFound` with instructions."""
    if blob is not None:
        return blob
    found = bundled()
    if found is None:
        raise BlobNotFound(
            "no shared text available: pass blob=kdx.blob.extract_from_file('KDXClient.exe') "
            "(extract it once from an official KDX client or server you own)")
    return found


def extract_from_binary(data: bytes) -> bytes:
    """Find the blob in the raw bytes of an official client or server binary."""
    start = data.find(MARKER)
    if start < 0:
        raise BlobNotFound("marker not found: is this a KDX client binary?")
    blob = data[start:start + TABLE_LEN]
    if len(blob) < TABLE_LEN:                       # truncated file: fall back to the text before the first NUL
        end = data.find(b"\x00", start)
        blob = data[start:end if end >= 0 else None]
    if len(blob) < MIN_LEN:
        raise BlobNotFound(f"found a candidate but it is only {len(blob)} bytes")
    return blob


def is_complete(blob: bytes) -> bool:
    """True if *blob* is the full 1739-byte table (checked by SHA-256)."""
    import hashlib
    return len(blob) == TABLE_LEN and hashlib.sha256(blob).hexdigest() == TABLE_SHA256


def extract_from_file(path: str) -> bytes:
    with open(path, "rb") as fh:
        return extract_from_binary(fh.read())


if __name__ == "__main__":  # pragma: no cover
    if len(sys.argv) != 2:
        sys.exit("usage: python -m kdx.blob KDXClient.exe > story.bin")
    sys.stdout.buffer.write(extract_from_file(sys.argv[1]))
