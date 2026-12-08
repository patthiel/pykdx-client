import os
import struct

import pytest

from kdx import messages as m

# Header taken from the real capture (icon omitted; lengths adjusted).
def sample():
    return m.UserEntry(state=6, client_port=0x296A, background_color=bytes.fromhex("7923d0"), flags=4,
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
    e.user_id, e.account_color = 0x1073, bytes.fromhex("03ff00")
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


@pytest.mark.skipif(not (os.environ.get("KDX_CAPTURE3") and os.environ.get("KDX_PASSWORD")), reason="needs the real capture")
def test_real_capture_login():
    from kdx import capture
    bodies = {}
    for _, _, _, rec in capture.decode(os.environ["KDX_CAPTURE3"], os.environ["KDX_PASSWORD"]):
        bodies[rec.type] = rec.body
    req = m.UserEntry.parse(bodies[0x64])
    assert req.pack() == bodies[0x64]            # byte-exact repack of the real login body
    rep = m.LoginReply.parse(bodies[0x65])
    assert rep.users[0].nick == req.nick and rep.user_id == 0x1073
    info = m.ServerInfo.parse(bodies[0x69])
    assert info.version >= 0x640 and info.proto == 2 and info.name


@pytest.mark.skipif(not (os.environ.get("KDX_CAPTURE3") and os.environ.get("KDX_PASSWORD")), reason="needs the real capture")
def test_real_capture_server_data():
    from kdx import capture
    from kdx.image import Bitmap
    seen = {}
    for _, _, _, rec in capture.decode(os.environ["KDX_CAPTURE3"], os.environ["KDX_PASSWORD"]):
        seen.setdefault(rec.type, m.parse_event(rec.type, rec.body, is_reply=rec.header.is_reply))
    logo = seen[0x6A].bitmap
    assert (logo.width, logo.height, logo.bpp, len(logo.palette)) == (152, 40, 8, 256)
    assert logo.to_png().startswith(b"\x89PNG")
    assert seen[0x6B].text.startswith("____")
    j = seen[0xCB]
    assert (j.chat_id, j.name, len(j.user_ids), j.flags) == (1, "Tavern", 1, 0)
    ev = seen[0xD0]
    assert (ev.chat_id, ev.sender_id, ev.action) == (1, 0x1073, False)


def test_chat_pack_and_user_events():
    assert m.ChatSend(1, "hi", action=True).pack()[:12].hex() == "00000001" "00000000" "00010000"
    assert m.ChatUserLeft.parse(struct.pack(">IIB", 1, 2, 9)) == m.ChatUserLeft(1, 2, 9)
    assert m.ChatUserJoined.parse(struct.pack(">III", 1, 2, 1)).flags == 1
    assert m.ServerBanner.parse(b"\0\0\0\0hello").text == "hello"


def test_icon_formats():
    from kdx.image import parse_icon
    pal = bytes([255, 0, 0, 0, 255, 0])
    b8 = parse_icon(bytes([3, 1]) + pal + bytes([1] * 1024))
    assert (b8.width, b8.height, b8.bpp, b8.palette[1]) == (32, 32, 8, (0, 255, 0))
    b4 = parse_icon(bytes([1, 1]) + pal + bytes([0x01] * 512))
    assert b4.bpp == 4 and b4.rows[0][:2] == bytes([0, 1])
    with pytest.raises(ValueError):
        parse_icon(bytes([3, 1]) + pal + bytes(10))
    with pytest.raises(ValueError):
        parse_icon(b"\x09\x00")


@pytest.mark.skipif(not (os.environ.get("KDX_CAPTURE3") and os.environ.get("KDX_PASSWORD")), reason="needs the real capture")
def test_real_capture_icon():
    from kdx import capture
    for _, _, d, rec in capture.decode(os.environ["KDX_CAPTURE3"], os.environ["KDX_PASSWORD"]):
        if rec.type == 0x64:
            bmp = m.UserEntry.parse(rec.body).icon_bitmap()
            assert (bmp.width, bmp.height, bmp.bpp, len(bmp.palette)) == (32, 32, 8, 256)
            return
    raise AssertionError("no login record")


def test_chat_list_roundtrip_and_live_sample():
    live = bytes.fromhex(
        "00000002000000010000000000000000000000000002060d54617665726e466f7220616c6c207573657273000000000200000000"
        "000000000000000200000a2a566f6963652043686174566f6963652043686174207769746820616e796f6e652077686f206a6f69"
        "6e7320746869732063686174")
    lst = m.ChatList.parse(live)
    assert [(c.chat_id, c.name, c.user_count, c.is_voice) for c in lst.chats] == [
        (1, b"Tavern", 2, False), (2, b"Voice Chat", 0, True)]
    assert lst.pack() == live
    assert isinstance(m.parse_event(m.T_CHAT_LIST, live), m.ChatList)


def test_chat_misc():
    assert m.ChatDeleted.parse(struct.pack(">II", 3, 4)) == m.ChatDeleted(3, 4)
    body = struct.pack(">IIIHHH", 5, 0, 9, 0, 2, 1) + bytes(6) + bytes([2, 3, 1, 0]) + b"hiabcT"
    inv = m.ChatInvite.parse(body)
    assert (inv.chat_id, inv.inviter_id, inv.invitee_count, inv.flags) == (5, 9, 2, 1)
    assert (inv.message, inv.name, inv.topic) == (b"hi", b"abc", b"T")
    assert m.ChatLeave(7).pack() == b"\0\0\0\7"
