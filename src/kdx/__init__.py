"""kdx -- a Python implementation of the Haxial KDX client protocol.

Reverse engineered for interoperability; not affiliated with Haxial Software.
See docs/PROTOCOL.md for the wire format and TODO.md for what is unverified.
"""
from . import blob, crypto, handshake, messages, records
from .client import DEFAULT_PORT, KDXClient, KDXError
from .handshake import AuthRejected, Handshake, HandshakeError
from .messages import ChatEvent, ChatJoinReply, LoginReply, PrivateEvent, RawMessage
from .records import Record, RecordError, RecordReader, RecordWriter

__version__ = "0.1.0"
__all__ = [
    "KDXClient", "KDXError", "DEFAULT_PORT", "Handshake", "HandshakeError", "AuthRejected",
    "RecordReader", "RecordWriter", "Record", "RecordError",
    "ChatEvent", "ChatJoinReply", "LoginReply", "PrivateEvent", "RawMessage",
    "blob", "crypto", "handshake", "messages", "records",
]
