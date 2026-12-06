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
    from kdx.names import MESSAGE_NAMES, name_of
    assert name_of(m.T_NEWS_LIST) == "Newsgroup List" and name_of(m.T_CHAT_LIST) == "Chat List"
    assert name_of(m.T_CHAT_TOPIC_CHANGED) == "Chat Topic Changed" and name_of(m.T_FILE_LIST) == "File List"
    assert name_of(0x9999) == "unknown" and len(MESSAGE_NAMES) > 140
