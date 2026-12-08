"""kdx -- a Python implementation of the Haxial KDX client protocol.

Reverse engineered for interoperability; not affiliated with Haxial Software.
See docs/PROTOCOL.md for the wire format and TODO.md for what is unverified.
"""
from . import blob, crypto, handshake, image, messages, names, privileges, records
from .client import DEFAULT_PORT, KDXClient, KDXError, RequestError
from .handshake import AuthRejected, BlobOffsetError, Handshake, HandshakeError
from .messages import ChatEvent, ChatJoinReply, LoginReply, PrivateEvent, RawMessage
from .records import Record, RecordError, RecordReader, RecordWriter

__version__ = "0.1.0"
__all__ = [
    "KDXClient", "KDXError", "RequestError", "DEFAULT_PORT", "Handshake", "HandshakeError", "AuthRejected", "BlobOffsetError",
    "RecordReader", "RecordWriter", "Record", "RecordError",
    "ChatEvent", "ChatJoinReply", "LoginReply", "PrivateEvent", "RawMessage",
    "blob", "crypto", "handshake", "image", "messages", "names", "privileges", "records",
]
