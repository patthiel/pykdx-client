"""Typed message bodies.  Everything is big-endian.

Only the messages seen in captures are modelled; the rest surface as
:class:`RawMessage`.  Field names marked ``unknown`` are placeholders: see TODO.md.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

# --- record type numbers ---------------------------------------------------
T_LOGIN = 0x64              # C->S  user profile / login
T_LOGIN_REPLY = 0x65        # S->C  user list (a list of UserEntry); first login: just us
T_USER_UPDATE = 0x66        # S->C  one UserEntry changed
T_USER_JOINED = 0x67        # S->C  one UserEntry joined
T_USER_LEFT = 0x68          # S->C  [u32 user id][u8 reason]
T_SERVER_INFO = 0x69        # S->C  server info (131 bytes) sent right after login
T_SERVER_0x69 = T_SERVER_INFO
T_SERVER_LOGO = 0x6A        # S->C  indexed-colour bitmap
T_SERVER_BANNER = 0x6B      # S->C  welcome text
T_SERVER_0x6A = 0x6A        # S->C  an image (JPEG) -- server logo?
T_SERVER_0x6B = 0x6B        # S->C  text banner (ASCII art / welcome text)
T_CHAT_JOIN = 0xCA          # C->S  [chat_id][0]
T_CHAT_JOIN_REPLY = 0xCB    # S->C  chat info (contains chat name)
T_CHAT_SEND = 0xCF          # C->S
T_CHAT_LEAVE = 0xCC         # C->S  [u32 chat_id]
T_CHAT_LIST_REQUEST = 0xD6  # C->S  empty body
T_CHAT_LIST = 0xD7          # S->C  reply to 0xd6
T_CHAT_NOTICE = 0xD2        # S->C
T_CHAT_INVITE = 0xD4        # S->C
T_CHAT_DELETED = 0xDD       # S->C
T_CHAT_USER_JOINED = 0xCD   # S->C
T_CHAT_USER_LEFT = 0xCE     # S->C
T_CHAT_EVENT = 0xD0         # S->C
T_PRIVATE_SEND = 0x12C      # C->S
T_PRIVATE_EVENT = 0x12D     # S->C


def _decode_text(b: bytes) -> str:
    # Encoding is unverified beyond ASCII (see TODO: text encoding).
    return b.decode("utf-8", errors="replace")


@dataclass
class RawMessage:
    type: int
    body: bytes
    is_reply: bool = False
    seq: int = 0


USER_HEADER = 0x1C   # fixed part of a user entry
ACTION_FLAG = 0x10000


def _text(b: bytes) -> str:
    return b.decode("latin-1")


@dataclass
class UserEntry:
    """One user record.  The *same* layout is used by the client's login/profile
    message (0x64) and by the server's user-list/join/update messages
    (0x65 list, 0x66 update, 0x67 join).  Decoded from ``FUN_00403fb0`` (writer) and
    ``FUN_00445440`` (reader) of KDXClient 1600::

        0x00 u32  user_id            (client sends 0; the server fills it in)
        0x04 u8   state              (sent 0x06 by the test client; 2 = shown for a departed user; meaning of the rest unknown)
        0x05..09  reserved           (zero)
        0x0a u16  icon_id            (0x296a in the capture; client field +0xa48 - purpose unverified)
        0x0c u16  icon_len           (length of ``icon``)
        0x0e rgb  color_a            (3 bytes; 000000 in the capture)
        0x11 rgb  color_b            (3 bytes; 7923d0 = the account's chosen colour)
        0x14 rgb  color_c            (client sends 000000; the server returns 03ff00 -
                                      shown as a colour by the reader, but it may be an access class)
        0x17 u8   flags              (bit 2 = 0x04 set in the capture, bit 1 = 0x02 toggles something)
        0x18 u8   extra_len          (length of ``extra``; 0 in the capture)
        0x19 u8   nick_len           (<= 63)
        0x1a u8   status_len         (<= 127)
        0x1b u8   reserved
        0x1c      icon (icon_len bytes: an encoded user icon, 1794 bytes in the capture),
                  extra (extra_len bytes, unknown), nick, status text

    Entries inside a 0x65 list are padded to a multiple of 4 bytes.
    """
    user_id: int = 0
    state: int = 0
    icon_id: int = 0
    color_a: bytes = b"\0\0\0"
    color_b: bytes = b"\0\0\0"
    color_c: bytes = b"\0\0\0"
    flags: int = 0
    nick: bytes = b""
    status: bytes = b""
    icon: bytes = b""
    extra: bytes = b""

    def pack(self) -> bytes:
        if len(self.nick) > 63 or len(self.status) > 127 or len(self.extra) > 255 or len(self.icon) > 0xFFFF:
            raise ValueError("field too long")
        for c in (self.color_a, self.color_b, self.color_c):
            if len(c) != 3:
                raise ValueError("colours are 3 bytes")
        head = bytearray(USER_HEADER)
        struct.pack_into(">IB", head, 0, self.user_id, self.state)
        struct.pack_into(">HH", head, 0x0A, self.icon_id, len(self.icon))
        head[0x0E:0x11], head[0x11:0x14], head[0x14:0x17] = self.color_a, self.color_b, self.color_c
        head[0x17], head[0x18], head[0x19], head[0x1A] = self.flags, len(self.extra), len(self.nick), len(self.status)
        return bytes(head) + self.icon + self.extra + self.nick + self.status

    @classmethod
    def parse_at(cls, data: bytes, off: int = 0) -> tuple["UserEntry", int]:
        """Parse one entry at *off*; returns ``(entry, unpadded_length)``."""
        if len(data) - off < USER_HEADER:
            raise ValueError("truncated user entry")
        h = data[off:off + USER_HEADER]
        icon_len = struct.unpack_from(">H", h, 0x0C)[0]
        extra_len, nick_len, status_len = h[0x18], h[0x19], h[0x1A]
        total = USER_HEADER + icon_len + extra_len + nick_len + status_len
        if len(data) - off < total:
            raise ValueError("truncated user entry")
        p = off + USER_HEADER
        icon, extra = data[p:p + icon_len], data[p + icon_len:p + icon_len + extra_len]
        p += icon_len + extra_len
        user_id, state = struct.unpack_from(">IB", h, 0)
        return cls(
            user_id=user_id, state=state, icon_id=struct.unpack_from(">H", h, 0x0A)[0],
            color_a=bytes(h[0x0E:0x11]), color_b=bytes(h[0x11:0x14]), color_c=bytes(h[0x14:0x17]),
            flags=h[0x17], nick=data[p:p + min(nick_len, 63)],
            status=data[p + nick_len:p + nick_len + min(status_len, 127)], icon=icon, extra=extra,
        ), total

    @classmethod
    def parse(cls, body: bytes) -> "UserEntry":
        return cls.parse_at(body, 0)[0]

    def icon_bitmap(self):
        """The icon decoded as a :class:`kdx.image.Bitmap` (32x32), or ``None`` if there is no icon."""
        from .image import parse_icon
        return parse_icon(self.icon) if self.icon else None

    @property
    def nickname(self) -> str:
        return _text(self.nick)

    @property
    def status_text(self) -> str:
        return _text(self.status)


def parse_user_list(body: bytes) -> list[UserEntry]:
    """Split a 0x65 body into entries (each padded to 4 bytes); stops at the first bad entry."""
    out, off = [], 0
    while off + USER_HEADER <= len(body):
        try:
            entry, n = UserEntry.parse_at(body, off)
        except ValueError:
            break
        out.append(entry)
        off += (n + 3) & ~3
    return out


@dataclass
class LoginRequest:
    """C->S type 0x64: our own user entry.  Pass a :class:`UserEntry` (or a raw captured body)."""
    profile: "UserEntry | bytes"

    def pack(self) -> bytes:
        return self.profile if isinstance(self.profile, (bytes, bytearray)) else self.profile.pack()


@dataclass
class LoginReply:
    """S->C type 0x65: the user list.  On a fresh server it holds just us, with ``user_id`` filled in."""
    users: list
    body: bytes = b""

    @property
    def user_id(self) -> int:
        return self.users[0].user_id

    @property
    def access(self) -> int:
        """u16 at body[20:22] (0x03ff for the test account); see :class:`UserEntry` colour_c."""
        return struct.unpack(">H", self.users[0].color_c[:2])[0]

    @property
    def profile(self) -> bytes:
        return self.body

    @classmethod
    def parse(cls, body: bytes) -> "LoginReply":
        users = parse_user_list(body)
        if not users:
            raise ValueError("empty user list")
        return cls(users, body)


@dataclass
class UserUpdate:
    """S->C 0x66 (update) or 0x67 (joined): a single :class:`UserEntry`."""
    type: int
    user: UserEntry

    @classmethod
    def parse(cls, type_: int, body: bytes) -> "UserUpdate":
        return cls(type_, UserEntry.parse(body))


@dataclass
class UserLeft:
    """S->C 0x68: ``[u32 user_id][u8 reason][..]``.  The client treats reason 9 as a quiet departure
    (no "left" line in chat); anything else prints one."""
    user_id: int
    reason: int

    @classmethod
    def parse(cls, body: bytes) -> "UserLeft":
        if len(body) < 5:
            raise ValueError("short")
        return cls(*struct.unpack(">IB", body[:5]))


@dataclass
class ServerInfo:
    """S->C 0x69, decoded from ``FUN_00435bd0``::

        0x00 32 bytes  server id (stored by the client, meaning unknown)
        0x20 u32 / 0x24 u32   two values the client stores (+0x2e8, +0xc); unknown
        0x28 u16  server version (0x0640 = 1600 matches the client; 1620 seen; lower/higher makes the client warn)
        0x2a u8   unknown
        0x46 u16  compared with 2 (protocol revision?)
        0x48 u8 name_len (<=63) | 0x49 u8 text2_len (<=255) | 0x4a u8 text3_len (<=127)
        0x4c      name, text2 (tagline), text3 (the server's own host:port)
    """
    server_id: bytes
    version: int
    proto: int
    name: bytes
    text2: bytes
    text3: bytes

    @classmethod
    def parse(cls, body: bytes) -> "ServerInfo":
        if len(body) < 0x4C:
            raise ValueError("short")
        l1, l2, l3 = body[0x48], body[0x49], body[0x4A]
        if len(body) < 0x4C + l1 + l2 + l3:
            raise ValueError("short")
        p = 0x4C
        return cls(body[:0x20], struct.unpack_from(">H", body, 0x28)[0], struct.unpack_from(">H", body, 0x46)[0],
                   body[p:p + l1], body[p + l1:p + l1 + l2], body[p + l1 + l2:p + l1 + l2 + l3])


@dataclass
class ChatJoin:
    chat_id: int = 1
    unknown: int = 0

    def pack(self) -> bytes:
        return struct.pack(">II", self.chat_id, self.unknown)


@dataclass
class ChatJoinReply:
    """S->C 0xcb (reply to 0xca), decoded from ``FUN_0042e460``.  All big-endian::

        0x00 u64 created   time value shown by the client (unit/epoch unverified; here 0x3a3676a310e)
        0x08 u32 chat_id
        0x0c u32 ?, 0x10 u32 ?           (zero)
        0x14 u16 flags     (bit 0x02: client answers with a 0xde record; bit 0x04 is set locally)
        0x16 u16 n_users   (ids of the users already in the room follow the header)
        0x18 u32 ?, 0x1c u16 ?           (zero)
        0x1e u8 len_a (<=127)  0x1f u8 len_b (<=63)   two strings the client files in a lookup table (purpose unknown)
        0x20 u8 name_len  0x21 u8 len_21  0x22 u8 len_22  0x23 u8 ?
        0x24 n_users * u32 user ids
        then: name, str_21, str_22, a, b
    ``len_21``/``len_22`` form the "<nick> <time>" part of the topic line shown on join.
    """
    raw: bytes
    name: str
    chat_id: int = 0
    created: int = 0
    flags: int = 0
    user_ids: tuple = ()
    str_21: bytes = b""
    str_22: bytes = b""
    a: bytes = b""
    b: bytes = b""

    @classmethod
    def parse(cls, body: bytes) -> "ChatJoinReply":
        if len(body) < 0x24:
            raise ValueError("short")
        created, chat_id = struct.unpack_from(">QI", body, 0)
        flags, n = struct.unpack_from(">HH", body, 0x14)
        la, lb, ln, l21, l22 = body[0x1E], body[0x1F], body[0x20], body[0x21], body[0x22]
        p = 0x24 + 4 * n
        if len(body) < p + ln + l21 + l22 + la + lb:
            raise ValueError("short")
        ids = struct.unpack_from(">%dI" % n, body, 0x24)
        name = body[p:p + ln]
        p += ln
        s21, s22, p = body[p:p + l21], body[p + l21:p + l21 + l22], p + l21 + l22
        return cls(body, _decode_text(name), chat_id, created, flags, ids, s21, s22, body[p:p + la], body[p + la:p + la + lb])


@dataclass
class ChatUserJoined:
    """S->C 0xcd: ``[u32 chat_id][u32 user_id][u32 flags]``; flags bit 0 set = no "joined" line is printed."""
    chat_id: int
    user_id: int
    flags: int

    @classmethod
    def parse(cls, body: bytes) -> "ChatUserJoined":
        return cls(*struct.unpack(">III", body[:12]))


@dataclass
class ChatUserLeft:
    """S->C 0xce: ``[u32 chat_id][u32 user_id][u8 reason]``; reason 9 = quiet (no "left" line)."""
    chat_id: int
    user_id: int
    reason: int

    @classmethod
    def parse(cls, body: bytes) -> "ChatUserLeft":
        if len(body) < 9:
            raise ValueError("short")
        return cls(*struct.unpack(">IIB", body[:9]))


@dataclass
class ServerBanner:
    """S->C 0x6b: 4 zero bytes then text (the server's welcome / message-of-the-day; may be ASCII art)."""
    text: str

    @classmethod
    def parse(cls, body: bytes) -> "ServerBanner":
        if len(body) < 5:
            raise ValueError("short")
        return cls(_decode_text(body[4:]))


@dataclass
class ServerLogo:
    """S->C 0x6a: the server logo as an indexed-colour bitmap, see :mod:`kdx.image`."""
    bitmap: "object"

    @classmethod
    def parse(cls, body: bytes) -> "ServerLogo":
        from .image import Bitmap
        return cls(Bitmap.parse(body))


CHAT_PRIVATE = 0x01   # ChatInfo.flags: private/temporary chat (cannot be edited, only deleted)
CHAT_VOICE = 0x02     # ChatInfo.flags: seen on "Voice Chat"; the client answers a join with a 0xde record


@dataclass
class ChatInfo:
    """One entry of a chat list (0xd7), decoded from ``FUN_0042fa30`` and checked against a live server.  Big-endian::

        0x00 u32 chat_id          (what you pass to 0xca to join)
        0x04 u32 sub_id           (second half of the join request; 0 for public chats)
        0x08 u32 ?                (zero)
        0x0c u16 ?                (zero)
        0x0e u16 flags            (CHAT_PRIVATE, CHAT_VOICE)
        0x10 u16 user_count
        0x12 u8 name_len (<=63)   0x13 u8 desc_len (<=127)
        0x14 name, description;  entry padded to 4 bytes
    """
    chat_id: int
    sub_id: int
    flags: int
    user_count: int
    name: bytes
    description: bytes

    @property
    def is_private(self) -> bool:
        return bool(self.flags & CHAT_PRIVATE)

    @property
    def is_voice(self) -> bool:
        return bool(self.flags & CHAT_VOICE)

    def pack(self) -> bytes:
        raw = struct.pack(">IIIHHHBB", self.chat_id, self.sub_id, 0, 0, self.flags, self.user_count,
                          len(self.name), len(self.description)) + self.name + self.description
        return raw + bytes(-len(raw) % 4)


@dataclass
class ChatList:
    """S->C 0xd7 (reply to an empty 0xd6): ``[u32 count][ChatInfo]*``."""
    chats: list

    @classmethod
    def parse(cls, body: bytes) -> "ChatList":
        if len(body) < 4:
            raise ValueError("short")
        n = min(struct.unpack_from(">I", body)[0], 0x400)
        p, out = 4, []
        for _ in range(n):
            if len(body) - p < 0x14:
                raise ValueError("truncated chat list")
            cid, sub = struct.unpack_from(">II", body, p)
            flags, count = struct.unpack_from(">HH", body, p + 0x0E)[0], struct.unpack_from(">H", body, p + 0x10)[0]
            nl, dl = body[p + 0x12], body[p + 0x13]
            size = (nl + dl + 0x17) & ~3
            if len(body) - p < size:
                raise ValueError("truncated chat list")
            out.append(ChatInfo(cid, sub, flags, count, body[p + 0x14:p + 0x14 + nl], body[p + 0x14 + nl:p + 0x14 + nl + dl]))
            p += size
        return cls(out)

    def pack(self) -> bytes:
        return struct.pack(">I", len(self.chats)) + b"".join(c.pack() for c in self.chats)


@dataclass
class ChatDeleted:
    """S->C 0xdd: ``[u32 chat_id][u32 user_id]`` - the chat was deleted by that user."""
    chat_id: int
    user_id: int

    @classmethod
    def parse(cls, body: bytes) -> "ChatDeleted":
        return cls(*struct.unpack(">II", body[:8]))


@dataclass
class ChatInvite:
    """S->C 0xd4, decoded from ``FUN_0042f620``: an invitation to a chat.  Big-endian::

        0x00 u64 time   0x08 u32 inviter user_id   0x0e u16 / 0x10 u16 (two numbers the client shows)
        0x18 u8 message_len   0x19 u8 name_len   0x1a u8 topic_len
        0x1c message, name, topic
    UNVERIFIED against live traffic (needs a second user).
    """
    time: int
    inviter_id: int
    message: bytes
    name: bytes
    topic: bytes

    @classmethod
    def parse(cls, body: bytes) -> "ChatInvite":
        if len(body) < 0x1C:
            raise ValueError("short")
        t, inviter = struct.unpack_from(">QI", body, 0)
        a, b, c = body[0x18], body[0x19], body[0x1A]
        if len(body) < 0x1C + a + b + c:
            raise ValueError("short")
        p = 0x1C
        return cls(t, inviter, body[p:p + a], body[p + a:p + a + b], body[p + a + b:p + a + b + c])


@dataclass
class ChatNotice:
    """S->C 0xd2, decoded from ``FUN_0042f2c0``: a notice about a chat from a user (probably a topic change).
    ``[u64 time][u32 chat_id][u32 user_id][..to 0x18][u8 len_a @0x18][u8 len_b @0x19][..][a, b @0x1c]``.
    The exact meaning of the two texts is UNVERIFIED."""
    time: int
    chat_id: int
    user_id: int
    a: bytes
    b: bytes

    @classmethod
    def parse(cls, body: bytes) -> "ChatNotice":
        if len(body) < 0x1C:
            raise ValueError("short")
        t, cid, uid = struct.unpack_from(">QII", body, 0)
        la, lb = body[0x18], body[0x19]
        if len(body) < 0x1C + la + lb:
            raise ValueError("short")
        return cls(t, cid, uid, body[0x1C:0x1C + la], body[0x1C + la:0x1C + la + lb])


@dataclass
class ChatLeave:
    """C->S 0xcc: ``[u32 chat_id]`` - leave (close) a chat."""
    chat_id: int

    def pack(self) -> bytes:
        return struct.pack(">I", self.chat_id)


@dataclass
class ChatSend:
    """C->S 0xcf: ``[u32 chat_id][u32 0][u32 flags][text]``; ``action=True`` sets flag 0x10000 (emote)."""
    chat_id: int
    text: str
    unknown1: int = 0
    unknown2: int = 0
    action: bool = False

    def pack(self) -> bytes:
        flags = self.unknown2 | (ACTION_FLAG if self.action else 0)
        return struct.pack(">III", self.chat_id, self.unknown1, flags) + self.text.encode("utf-8")


@dataclass
class ChatEvent:
    """S->C 0xd0: ``[u32 chat_id][u32 sender_id][u32 flags][text]``.  Flag 0x10000 = action/emote
    (the client prints ``*** nick text`` instead of ``<nick> text``)."""
    chat_id: int
    sender_id: int
    text: str
    unknown: int = 0

    @property
    def action(self) -> bool:
        return bool(self.unknown & ACTION_FLAG)

    @classmethod
    def parse(cls, body: bytes) -> "ChatEvent":
        chat_id, sender, unk = struct.unpack(">III", body[:12])
        return cls(chat_id, sender, _decode_text(body[12:]), unk)


@dataclass
class PrivateSend:
    user_id: int
    text: str

    def pack(self) -> bytes:
        return struct.pack(">IIII", self.user_id, 0, 0, 0) + self.text.encode("utf-8")


@dataclass
class PrivateEvent:
    """S->C private message.  ``user_id`` is the *peer*; unverified whether it is
    the sender or the recipient (the capture is a message to oneself)."""
    user_id: int
    text: str

    @classmethod
    def parse(cls, body: bytes) -> "PrivateEvent":
        uid = struct.unpack(">I", body[:4])[0]
        return cls(uid, _decode_text(body[16:]))


def parse_event(type_: int, body: bytes, *, is_reply: bool = False, seq: int = 0):
    """Turn a received record into a typed object (or :class:`RawMessage`)."""
    try:
        if type_ == T_LOGIN_REPLY:
            return LoginReply.parse(body)
        if type_ in (T_USER_UPDATE, T_USER_JOINED):
            return UserUpdate.parse(type_, body)
        if type_ == T_USER_LEFT:
            return UserLeft.parse(body)
        if type_ == T_SERVER_INFO:
            return ServerInfo.parse(body)
        if type_ == T_SERVER_LOGO:
            return ServerLogo.parse(body)
        if type_ == T_SERVER_BANNER:
            return ServerBanner.parse(body)
        if type_ == T_CHAT_LIST:
            return ChatList.parse(body)
        if type_ == T_CHAT_DELETED:
            return ChatDeleted.parse(body)
        if type_ == T_CHAT_INVITE:
            return ChatInvite.parse(body)
        if type_ == T_CHAT_NOTICE:
            return ChatNotice.parse(body)
        if type_ == T_CHAT_USER_JOINED:
            return ChatUserJoined.parse(body)
        if type_ == T_CHAT_USER_LEFT:
            return ChatUserLeft.parse(body)
        if type_ == T_CHAT_JOIN_REPLY:
            return ChatJoinReply.parse(body)
        if type_ == T_CHAT_EVENT:
            return ChatEvent.parse(body)
        if type_ == T_PRIVATE_EVENT:
            return PrivateEvent.parse(body)
    except (struct.error, ValueError):
        pass
    return RawMessage(type_, body, is_reply, seq)
