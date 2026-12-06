import os
import struct

import pytest

from kdx import messages as m

# Header taken from the real capture (icon omitted; lengths adjusted).
def sample():
    return m.UserEntry(state=6, icon_id=0x296A, color_b=bytes.fromhex("7923d0"), flags=4,
                       icon=bytes(range(200)), nick=b"Tj", status=b"hello there")


def test_roundtrip_and_layout():
    e = sample()
    raw = e.pack()
    assert raw[:0x1C].hex() == "0000000006000000" "0000296a" "00c8" "000000" "7923d0" "000000" "04" "00" "02" "0b" "00"
    assert m.UserEntry.parse(raw) == e


def test_user_list_alignment():
    a, b = sample(), m.UserEntry(user_id=7, nick=b"Bob")
    body = a.pack().ljust((len(a.pack()) + 3) & ~3, b"\0") + b.pack().ljust((len(b.pack()) + 3) & ~3, b"\0")
    users = m.parse_user_list(body)
    assert [u.nick for u in users] == [b"Tj", b"Bob"] and users[1].user_id == 7


def test_login_reply_fields():
    e = sample()
    e.user_id, e.color_c = 0x1073, bytes.fromhex("03ff00")
    r = m.LoginReply.parse(e.pack().ljust(len(e.pack()) + 3 & ~3, b"\0"))
    assert (r.user_id, r.access) == (0x1073, 0x03FF)


def test_user_left_and_server_info():
    assert m.UserLeft.parse(struct.pack(">IB", 5, 9)) == m.UserLeft(5, 9)
    body = bytearray(0x4C)
    struct.pack_into(">H", body, 0x28, 1600)
    struct.pack_into(">H", body, 0x46, 2)
    body[0x48:0x4B] = bytes([3, 2, 1])
    info = m.ServerInfo.parse(bytes(body) + b"abcdez")
    assert (info.version, info.proto, info.name, info.text2, info.text3) == (1600, 2, b"abc", b"de", b"z")


@pytest.mark.skipif(not os.environ.get("KDX_CAPTURE3"), reason="needs the real capture")
def test_real_capture_login():
    from kdx import capture
    bodies = {}
    for _, _, _, rec in capture.decode(os.environ["KDX_CAPTURE3"], os.environ.get("KDX_PASSWORD", "claude123")):
        bodies[rec.type] = rec.body
    req = m.UserEntry.parse(bodies[0x64])
    assert req.pack() == bodies[0x64]            # byte-exact repack of the real login body
    rep = m.LoginReply.parse(bodies[0x65])
    assert rep.users[0].nick == req.nick and rep.user_id == 0x1073
    info = m.ServerInfo.parse(bodies[0x69])
    assert info.version >= 0x640 and info.proto == 2 and info.name
