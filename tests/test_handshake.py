import os
import struct

import pytest

from kdx.crypto import password_key_words
from kdx.handshake import (AUTH_LEN, ROLE_CLIENT, ROLE_SERVER, AuthRejected, Handshake, HandshakeError, Hello)


def synthetic_blob(n=1578):
    return bytes((i * 31 + 7) & 0xFF for i in range(n))  # NOT the real blob; test data only


def run_handshake(client_pw, server_pw, blob_c=None, blob_s=None):
    blob_c = blob_c or synthetic_blob()
    blob_s = blob_s or blob_c
    c = Handshake(ROLE_CLIENT, "alice", password_key_words(client_pw), blob_c)
    s = Handshake(ROLE_SERVER, "", password_key_words(server_pw), blob_s)
    ch, sh = c.hello_bytes(), s.hello_bytes()
    assert len(Hello.parse(ch).name) == 5
    assert Hello.peek_length(ch[:16]) == len(ch)
    c.read_hello(sh)
    s.read_hello(ch)
    return c, s, c.auth_bytes(), s.auth_bytes()


def test_loopback_ok():
    c, s, ca, sa = run_handshake("hunter2", "hunter2")
    assert len(ca) == len(sa) == AUTH_LEN
    c.check_auth(sa)
    s.check_auth(ca)
    assert c.peer.role == ROLE_SERVER and s.peer.name == b"alice"


def test_wrong_password_detected():
    c, s, ca, sa = run_handshake("hunter2", "wrong")
    with pytest.raises(HandshakeError):
        c.check_auth(sa)
    with pytest.raises(HandshakeError):
        s.check_auth(ca)


def test_wrong_blob_detected():
    other = bytes(reversed(synthetic_blob()))
    c, s, ca, sa = run_handshake("pw", "pw", synthetic_blob(), other)
    with pytest.raises(HandshakeError):
        c.check_auth(sa)


def test_status_error_surfaces_as_auth_rejected():
    c, s, ca, sa = run_handshake("pw", "pw")
    bad = s.auth_bytes(status=2)
    with pytest.raises(AuthRejected) as ei:
        c.check_auth(bad)
    assert ei.value.status == 2


def test_captured_hellos_parse(vectors):
    c = Hello.parse(bytes.fromhex(vectors["c_hello"]))
    s = Hello.parse(bytes.fromhex(vectors["s_hello"]))
    assert c.name == vectors["account"].encode() and c.role == ROLE_CLIENT
    assert s.name == b"" and s.role == ROLE_SERVER
    assert c.pack() == bytes.fromhex(vectors["c_hello"])      # byte-exact re-encode
    assert s.pack() == bytes.fromhex(vectors["s_hello"])


def test_captured_auth_verifies_with_real_blob(vectors, real_blob):
    """The strongest check: the real password proof + real blob quotes from a real session verify."""
    kw = password_key_words(vectors["password"])
    ch, sh = Hello.parse(bytes.fromhex(vectors["c_hello"])), Hello.parse(bytes.fromhex(vectors["s_hello"]))
    c = Handshake(ROLE_CLIENT, ch.name, kw, real_blob, seed=ch.seed, nonce=ch.nonce, blob_offset=ch.blob_offset)
    c.read_hello(bytes.fromhex(vectors["s_hello"]))
    c.check_auth(bytes.fromhex(vectors["s_auth"]))                   # server's proof verifies
    assert c.auth_bytes().hex() != ""                                # and we can build ours
    # our auth must equal what the official client sent, up to the free-choice seed word
    assert c.auth_bytes() == bytes.fromhex(vectors["c_auth"])


def test_blob_offset_error_is_specific():
    import pytest
    from kdx.handshake import BlobOffsetError, HandshakeError, make_auth
    from kdx.crypto import BlockCipher, password_key, password_key_words
    blob = synthetic_blob()
    with pytest.raises(BlobOffsetError) as e:
        make_auth(password_key_words("x"), BlockCipher(password_key("x")), bytes(12), blob, len(blob) - 5)
    assert isinstance(e.value, HandshakeError) and e.value.offset == len(blob) - 5


def test_blob_resolve(monkeypatch):
    import sys
    import types

    import pytest
    from kdx import blob as b

    assert b.resolve(b"given") == b"given"
    monkeypatch.setitem(sys.modules, "kdx._story", None)        # simulate "no private module": import fails
    with pytest.raises(b.BlobNotFound):
        b.resolve(None)
    fake = types.ModuleType("kdx._story")
    fake.STORY = "hello\xe9"
    monkeypatch.setitem(sys.modules, "kdx._story", fake)
    monkeypatch.setattr("kdx._story", fake, raising=False)
    assert b.bundled() == "hello\xe9".encode("latin-1") and b.resolve() == b.bundled()
