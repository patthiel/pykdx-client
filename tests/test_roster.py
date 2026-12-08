import importlib.util
import pathlib
import struct

from kdx import KDXClient, messages as m

spec = importlib.util.spec_from_file_location("chat_cli", pathlib.Path(__file__).parent.parent / "examples" / "chat_cli.py")
chat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chat)


def make_client():
    return KDXClient("unused.invalid", account="", password="", blob=bytes(1739))


def entry(uid, nick, **kw):
    return m.UserEntry(user_id=uid, nick=nick.encode(), **kw)


def feed(client, ev):
    client._track(ev)
    return ev


def test_roster_follows_the_server():
    c = make_client()
    feed(c, m.LoginReply([entry(1, "Al", icon=b"ICON"), entry(2, "me")]))
    assert sorted(c.users) == [1, 2] and c.nickname(1) == "Al" and c.nickname(9) == "#9"
    joined = feed(c, m.UserUpdate(m.T_USER_JOINED, entry(3, "Cy")))
    assert joined.previous is None and c.nickname(3) == "Cy"
    renamed = feed(c, m.UserUpdate(m.T_USER_UPDATE, entry(1, "Alice")))
    assert renamed.previous.nickname == "Al" and c.users[1].icon == b"ICON"    # icon kept
    feed(c, m.UserStateChanged(3, 1))
    assert c.users[3].state == 1
    left = feed(c, m.UserLeft(3, 7))
    assert left.user.nickname == "Cy" and 3 not in c.users
    assert feed(c, m.UserLeft(99, 7)).user is None


def test_room_membership():
    c = make_client()
    feed(c, m.LoginReply([entry(1, "Al"), entry(2, "Bo")]))
    c.chat_members[1] = {1}
    feed(c, m.ChatUserJoined(1, 2, 0))
    assert [u.nickname for u in c.room(1)] == ["Al", "Bo"]
    feed(c, m.ChatUserLeft(1, 1, 7))
    assert [u.nickname for u in c.room(1)] == ["Bo"]
    feed(c, m.UserLeft(2, 7))                                   # leaving the server leaves every chat
    assert c.room(1) == []
    feed(c, m.ChatJoinReply(b"", "x", chat_id=5, user_ids=(1,)))
    assert c.chat_members[5] == {1}


def test_chat_example_output_is_named_and_safe():
    c = make_client()
    c.user_id = 2
    feed(c, m.LoginReply([entry(1, "Al\x1b[2J", status=b"hi", state=1), entry(2, "me")]))
    c.chat_members[1] = {1, 2}
    listing = chat.user_list(c, c.room(1), "in this chat")
    assert "in this chat: 2" in listing and "(away) - hi" in listing and "me (you)" in listing and "\x1b" not in listing
    line = chat.render(c, m.ChatEvent(1, 1, "boo\x1b]0;x\x07"))
    assert line.startswith("<Al") and "\x1b" not in line and "\x07" not in line
    gone = feed(c, m.UserLeft(1, 7))
    assert chat.render(c, gone).endswith("has disconnected") and chat.render(c, m.UserLeft(1, 9)) is None
