import datetime
import struct

import pytest

from kdx import messages as m


def test_pack_path():
    assert m.pack_path([]) == b""
    assert m.pack_path(["Ab", b"c"]) == bytes.fromhex("0002" "0000" "02" "4162" "0000" "01" "63")
    with pytest.raises(ValueError):
        m.pack_path([""])


def test_file_list_roundtrip_and_alignment():
    entries = [
        m.FileEntry(b"Docs", 4096, 5, 6, 0x02, 0xFFFF, 0x35, 3),
        m.FileEntry(b"notes.txt", 1178, 7, 8, 0x01, 0, 0, 16, b"", b"hi"),
    ]
    body = m.FileList(entries).pack()
    lst = m.parse_event(m.T_FILE_LIST, body)
    assert [e.name for e in lst.entries] == [b"Docs", b"notes.txt"]
    assert lst.entries[0].is_folder and not lst.entries[1].is_folder
    assert (lst.entries[1].size, lst.entries[1].kind, lst.entries[1].comment) == (1178, 16, b"hi")
    assert lst.pack() == body and all(len(e.pack()) % 4 == 0 for e in entries)
    with pytest.raises(ValueError):
        m.FileList.parse(body[:-8])


def test_news_roundtrip():
    groups = m.NewsGroupList([m.NewsGroup(1, 9, 6, b"General", b""), m.NewsGroup(2, 8, 3, b"Mail", b"for the admin")])
    assert m.NewsGroupList.parse(groups.pack()).groups[1].description == b"for the admin"
    post = m.NewsPost(1, 7, 123, b"Al", b"hello", b"line one\nline two")
    assert m.NewsPost.parse(post.pack()) == post
    body = struct.pack(">IIII", 1, 5, 0, 2) + post.pack() + m.NewsPost(1, 8, 124, b"Bo", b"re: hello", b"ok").pack()
    lst = m.parse_event(m.T_NEWS_POSTS, body)
    assert [(p.post_id, p.author, p.subject) for p in lst.posts] == [(7, b"Al", b"hello"), (8, b"Bo", b"re: hello")]
    assert m.parse_event(m.T_NEWS_POST_EVENT, post.pack()) == post


def test_error_reply_and_time():
    e = m.parse_event(m.T_ERROR, struct.pack(">II", 0x1000A, 0x190) + bytes(16), is_reply=True)
    assert (e.code, e.request_type) == (0x1000A, 0x190)
    # a 2008 news post and a 2026 chat from the author's server, checked live (see docs/PROTOCOL.md)
    assert m.to_datetime(0x031A5412F2E8).year == 2008
    assert m.to_datetime(0x03A3676A310E) > datetime.datetime(2026, 1, 1)


def test_message_names():
    from kdx.names import MESSAGE_NAMES, PROVISIONAL, name_of
    assert name_of(m.T_NEWS_LIST) == "Newsgroup List" and name_of(m.T_CHAT_LIST) == "Chat List"
    assert name_of(m.T_CHAT_TOPIC_CHANGED) == "Chat Topic Changed" and name_of(m.T_FILE_LIST) == "File List"
    assert name_of(0x9999) == "unknown" and len(MESSAGE_NAMES) >= 160
    # the reference implementation's numbering, in decimal
    assert name_of(140) == "Open Connection Monitor" and name_of(180) == "Server History Join"
    assert name_of(423) == "Set Volume Info" and name_of(450) == "Generate Catalog" and name_of(550) == "Change Own Password"
    assert name_of(1) == "Status" and 1 in PROVISIONAL


def test_privileges():
    from kdx import privileges as pv
    p = pv.pack([0, 10, 71])
    assert pv.has(p, 10) and not pv.has(p, 11) and p[0] == 0x80 and p[1] == 0x20
    assert pv.names(p) == ["Override", "Download", "Post News"]
    assert pv.names(pv.pack([2])) == ["bit 2"]


def test_server_confirmed_requests():
    # layouts read from the 1620 server's parsers
    assert m.SetChatTopic(1, b"hi").pack().hex() == "00000001" "00000000" "0000" "02" "00" "6869"
    inv = m.InviteUsers(7, (1, 2), b"yo").pack()
    assert inv[:16].hex() == "00000007" "00000000" "0002" "0000" "0000" "00" "02" and inv[0xF] == 2
    assert inv[0x10:0x18] == struct.pack(">II", 1, 2) and inv.endswith(b"yo")
    post = m.PostNews(4, b"subj", b"body text").pack()
    assert post[:0x10].hex() == "00000004" "00000000" "00000000" "0009" "04" "00"
    assert post[0x10:] == b"subjbody text"
    assert m.PostRef(4, 9).pack() == struct.pack(">II", 4, 9)
    with pytest.raises(ValueError):
        m.PostNews(1, b"x" * 129, b"").pack()


def test_topic_changed_and_post_notices():
    body = struct.pack(">QIIQ", 5, 1, 0x1073, 0) + bytes([3, 2, 0, 0]) + b"newAl"
    t = m.parse_event(m.T_CHAT_TOPIC_CHANGED, body)
    assert (t.chat_id, t.user_id, t.topic, t.set_by) == (1, 0x1073, b"new", b"Al")
    n = m.parse_event(m.T_NEWS_POST_ADDED, struct.pack(">III", 1, 8, 8))
    assert (n.group_id, n.post_id, n.post_count) == (1, 8, 8)
    assert m.parse_event(m.T_NEWS_POST_REMOVED, struct.pack(">III", 1, 8, 7)).type == m.T_NEWS_POST_REMOVED
    assert m.ERROR_NAMES[0x10014].startswith("permission")


def test_user_actions_and_transfer_request():
    assert m.SetState(3).pack() == b"\x03\0\0\0"
    assert m.parse_event(m.T_USER_STATE_CHANGED, struct.pack(">IB3x", 5, 3)) == m.UserStateChanged(5, 3)
    assert m.parse_event(m.T_YOUR_ADDRESS, b"\x0a10.0.0.1:1").address == b"10.0.0.1:1"
    req = m.DownloadRequest(("A", "b.txt")).pack()
    assert req[:0x18].hex() == "0000000000000000" "ffffffffffffffff" "00000000" "0000" "00" "00"
    assert req[0x18:] == m.pack_path(["A", "b.txt"])


def test_server_info_transfer_fields():
    body = bytearray(0x4C)
    body[:0x20] = bytes(range(32))
    struct.pack_into(">II", body, 0x20, 12345, 0x1098)
    info = m.ServerInfo.parse(bytes(body))
    assert (info.file_port, info.session, info.server_key[:3]) == (12345, bytes.fromhex("00001098"), b"\0\1\2")


def test_names_corrected():
    from kdx.names import name_of
    assert name_of(0x71) == "Get Extra Server Info" and name_of(0x73) == "Get My Address"
    assert name_of(0xAE) == "Shutdown Server" and name_of(0x98) == "Get User Info"
    assert name_of(0x70) == "Request Greeting"      # 112: no name in the server table, named by the reference project


def test_status_zero_is_success():
    ok = m.parse_event(m.T_ERROR, struct.pack(">II", 0, 0xC9) + bytes(16), is_reply=True)
    bad = m.parse_event(m.T_ERROR, struct.pack(">II", 0x10014, 0xC9) + bytes(16), is_reply=True)
    assert ok.ok and not bad.ok and m.Status is m.ErrorReply


def test_blob_table_length_and_checksum():
    from kdx import blob as b
    assert b.TABLE_LEN == 1739 and len(b.TABLE_SHA256) == 64
    marker = b.MARKER + bytes(range(1, 255)) * 8
    assert b.extract_from_binary(b"junk" + marker + b"\0" * 400)[: len(b.MARKER)] == b.MARKER
    assert len(b.extract_from_binary(b"junk" + marker + b"\0" * 400)) == min(b.TABLE_LEN, len(marker) + 400)
    assert b.is_complete(b"x" * 1739) is False


def test_file_operation_encodings():
    assert m.pack_delimited_path([]) == b"\0\0" and m.pack_delimited_path(["a"]) == m.pack_path(["a"])
    cf = m.CreateFolder(("Up",), "new", "DB", "me").pack()
    path = m.pack_path(["Up"])
    assert cf[:19] == bytes(19) and cf[0x13] == 2 and struct.unpack_from(">H", cf, 0x14)[0] == len(path)
    assert (cf[0x16], cf[0x17]) == (3, 2) and cf[0x18:] == b"new" b"DB" b"me" + path
    mv = m.MoveItems((), ("src",), ("f",)).pack()
    assert mv == b"\0\0" + m.pack_path(["src"]) + m.pack_path(["f"])
    assert m.MoveToTrash(("d",), ("a", "b")).pack() == m.pack_path(["d"]) + m.pack_path(["a", "b"])
    rn = m.RenameItem(("d", "old"), "new").pack()
    p = m.pack_path(["d", "old"])
    assert struct.unpack_from(">I", rn, 0x28)[0] == 1 and struct.unpack_from(">H", rn, 0x2E)[0] == len(p)
    assert rn[0x31] == 3 and rn[0x34:] == p + b"new"
    q = m.FileSearch("abc").pack()
    assert len(q) == 0x58 + 3 and q[0x54] == 3 and q[0x58:] == b"abc"
    for bad in (lambda: m.FileSearch("ab").pack(), lambda: m.MoveToTrash((), ()).pack(), lambda: m.CreateFolder((), "").pack()):
        with pytest.raises(ValueError):
            bad()


def test_file_info_and_search_replies():
    head = bytearray(0x40)
    struct.pack_into(">QQQ", head, 8, 1234, 5, 6)
    head[0x3D], head[0x3E] = 3, 6
    info = m.parse_event(m.T_FILE_INFO, bytes(head) + b"dirfolderXY")
    assert (info.name, info.kind, info.size, info.modified, info.rest) == (b"dir", b"folder", 1234, 6, b"XY")
    path = m.pack_path(["a", "b.txt"])
    entry = bytearray(0x38)
    struct.pack_into(">QQQI", entry, 0, 9, 1, 2, len(path))
    struct.pack_into(">I", entry, 0x20, 1)
    body = bytes(entry) + path
    body += bytes(-len(body) % 4)
    res = m.parse_event(m.T_FILE_SEARCH_RESULTS, struct.pack(">I", 2) + body + body)
    assert [h.path for h in res.hits] == [(b"a", b"b.txt")] * 2 and res.hits[0].size == 9 and not res.hits[0].is_folder


def test_empty_payload_means_no_entries():
    assert m.parse_event(m.T_FILE_LIST, b"").entries == []
    assert m.parse_event(m.T_FILE_SEARCH_RESULTS, b"").hits == []
