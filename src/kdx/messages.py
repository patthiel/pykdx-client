"""Typed message bodies.  Everything is big-endian.

Only the messages seen in captures are modelled; the rest surface as
:class:`RawMessage`.  Field names marked ``unknown`` are placeholders: see TODO.md.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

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
T_ERROR = 0x01             # S->C  request failed
T_FILE_LIST_REQUEST = 0x190 # C->S  path (empty = root)
T_FILE_LIST = 0x191         # S->C
T_NEWS_LIST_REQUEST = 0x25D # C->S  empty
T_NEWS_LIST = 0x25E         # S->C
T_NEWS_POSTS_REQUEST = 0x25F  # C->S [u32 group_id]
T_NEWS_POSTS = 0x260        # S->C
T_NEWS_POST_EVENT = 0x262   # S->C  one NewsPost pushed
T_CHAT_SET_TOPIC = 0xD1     # C->S
T_CHAT_INVITE_SEND = 0xD3   # C->S
T_NEWS_GET_POST = 0x261     # C->S [u32 group][u32 post]
T_NEWS_POST = 0x263         # C->S post a message
T_NEWS_DELETE = 0x264       # C->S [u32 group][u32 post]
T_NEWS_POST_ADDED = 0x265   # S->C
T_NEWS_POST_REMOVED = 0x266 # S->C
T_PING = 0x6C              # C->S empty; reply 0x6d (Pong)
T_SET_STATE = 0x6E          # C->S
T_USER_STATE_CHANGED = 0x6F # S->C
T_GET_MY_ADDRESS = 0x73     # C->S empty; reply 0x74
T_YOUR_ADDRESS = 0x74       # S->C
T_DOWNLOAD_REPLY = 0x19D    # S->C DownloadHeader
T_DOWNLOAD_DATA = 0x19E     # S->C the data (one record, streamed), then an empty one
T_DOWNLOAD = 0x19C          # C->S (transfer connection)
T_CREATE_FOLDER = 402
T_CREATE_ALIAS = 403
T_MOVE_TO_TRASH = 405
T_MOVE_ITEMS = 407
T_GET_FILE_INFO = 409
T_FILE_INFO = 410
T_SET_FILE_INFO = 411
T_VOLUME_INFO = 422
T_FILE_SEARCH = 452
T_FILE_SEARCH_RESULTS = 453
T_CHAT_LEAVE = 0xCC         # C->S  [u32 chat_id]
T_CHAT_LIST_REQUEST = 0xD6  # C->S  empty body
T_CHAT_LIST = 0xD7          # S->C  reply to 0xd6
T_CHAT_TOPIC_CHANGED = 0xD2  # S->C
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
    return b.decode("utf-8", errors="replace")      # UTF-8 since version 1.2


@dataclass
class UserEntry:
    """One user record.  The *same* layout is used by the client's login/profile
    message (0x64) and by the server's user-list/join/update messages
    (0x65 list, 0x66 update, 0x67 join).  Decoded from ``FUN_00403fb0`` (writer) and
    ``FUN_00445440`` (reader) of KDXClient 1600::

        0x00 u32  user_id            (client sends 0; the server fills it in)
        0x04 u8   state              (the status icon, changed with 0x6e: 0 = back, 1 = away; the test client sent 6)
        0x05..09  reserved           (zero)
        0x0a u16  client_port        (the port the client listens on for client-to-client connections, default 10600; 0 = none)
        0x0c u16  icon_len           (length of ``icon``)
        0x0e rgb  text_color         (3 bytes R,G,B: colour of the nick and info text)
        0x11 rgb  background_color   (3 bytes: row background)
        0x14 rgb  account_color      (client sends 000000; the server fills in the colour of the account's class)
        0x17 u8   flags              (bit 2 set by the client = fade the background into the text colour; bit 1 set by the
                                      server on its own marker)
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
    client_port: int = 0
    text_color: bytes = b"\0\0\0"
    background_color: bytes = b"\0\0\0"
    account_color: bytes = b"\0\0\0"
    flags: int = 0
    nick: bytes = b""
    status: bytes = b""
    icon: bytes = b""
    extra: bytes = b""

    def pack(self) -> bytes:
        if len(self.nick) > 63 or len(self.status) > 127 or len(self.extra) > 255 or len(self.icon) > 0xFFFF:
            raise ValueError("field too long")
        for c in (self.text_color, self.background_color, self.account_color):
            if len(c) != 3:
                raise ValueError("colours are 3 bytes")
        head = bytearray(USER_HEADER)
        struct.pack_into(">IB", head, 0, self.user_id, self.state)
        struct.pack_into(">HH", head, 0x0A, self.client_port, len(self.icon))
        head[0x0E:0x11], head[0x11:0x14], head[0x14:0x17] = self.text_color, self.background_color, self.account_color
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
            user_id=user_id, state=state, client_port=struct.unpack_from(">H", h, 0x0A)[0],
            text_color=bytes(h[0x0E:0x11]), background_color=bytes(h[0x11:0x14]), account_color=bytes(h[0x14:0x17]),
            flags=h[0x17], nick=data[p:p + min(nick_len, 63)],
            status=data[p + nick_len:p + nick_len + min(status_len, 127)], icon=icon, extra=extra,
        ), total

    @classmethod
    def parse(cls, body: bytes) -> "UserEntry":
        return cls.parse_at(body, 0)[0]

    # names used before the reference implementation settled them
    icon_id = property(lambda self: self.client_port)
    color_a = property(lambda self: self.text_color)
    color_b = property(lambda self: self.background_color)
    color_c = property(lambda self: self.account_color)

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
        """u16 at body[20:22] (0x03ff for the test account); the account colour 03ff00 (:class:`UserEntry`)."""
        return struct.unpack(">H", self.users[0].account_color[:2])[0]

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
    previous: "UserEntry | None" = field(default=None, compare=False)   # the roster entry before this change

    @classmethod
    def parse(cls, type_: int, body: bytes) -> "UserUpdate":
        return cls(type_, UserEntry.parse(body))


@dataclass
class UserLeft:
    """S->C 0x68: ``[u32 user_id][u8 reason][..]``.  The client treats reason 9 as a quiet departure
    (no "left" line in chat); anything else prints one."""
    user_id: int
    reason: int
    user: "UserEntry | None" = field(default=None, compare=False)       # who left, from the client's roster

    @classmethod
    def parse(cls, body: bytes) -> "UserLeft":
        if len(body) < 5:
            raise ValueError("short")
        return cls(*struct.unpack(">IB", body[:5]))


@dataclass
class ServerInfo:
    """S->C 0x69 "Server Info", decoded from ``FUN_00435bd0`` and the transfer-connection setup in the client::

        0x00 32 bytes  server key: the Twofish key of *transfer connections* (see :class:`kdx.client.TransferClient`)
        0x20 u32       file-transfer port (0 = use the main port)
        0x24 u32       OUR OWN user id (also what the transfer connection's hello carries)
        0x28 u16       server version (0x0640 = 1600 matches the client; 1620 seen; lower/higher makes the client warn)
        0x2a u8        unknown
        0x46 u16       compared with 2 (protocol revision?)
        0x48 u8 name_len (<=63) | 0x49 u8 text2_len (<=255) | 0x4a u8 text3_len (<=127)
        0x4c           name, text2 (tagline), text3 (the server's own host:port)
    """
    server_id: bytes
    version: int
    proto: int
    name: bytes
    text2: bytes
    text3: bytes
    file_port: int = 0
    session: bytes = b"\0\0\0\0"

    @property
    def server_key(self) -> bytes:
        return self.server_id

    @property
    def user_id(self) -> int:
        """Our own user id on this server (bytes 0x24-0x27)."""
        return struct.unpack(">I", self.session)[0]

    @classmethod
    def parse(cls, body: bytes) -> "ServerInfo":
        if len(body) < 0x4C:
            raise ValueError("short")
        l1, l2, l3 = body[0x48], body[0x49], body[0x4A]
        if len(body) < 0x4C + l1 + l2 + l3:
            raise ValueError("short")
        p = 0x4C
        return cls(body[:0x20], struct.unpack_from(">H", body, 0x28)[0], struct.unpack_from(">H", body, 0x46)[0],
                   body[p:p + l1], body[p + l1:p + l1 + l2], body[p + l1 + l2:p + l1 + l2 + l3],
                   struct.unpack_from(">I", body, 0x20)[0], body[0x24:0x28])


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
        0x04 u32 key              (second half of the join request; 0 for public chats, needed for private ones)
        0x08 u32 ?                (zero)
        0x0c u16 ?                (zero)
        0x0e u16 flags            (CHAT_PRIVATE, CHAT_VOICE)
        0x10 u16 user_count
        0x12 u8 name_len (<=63)   0x13 u8 desc_len (<=127)
        0x14 name, description;  entry padded to 4 bytes
    """
    chat_id: int
    key: int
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
        raw = struct.pack(">IIIHHHBB", self.chat_id, self.key, 0, 0, self.flags, self.user_count,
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
    """S->C 0xd4 "Chat Invitation", layout confirmed from the server's builder (``FUN_080591ac``).  Big-endian::

        0x00 u32 chat_id   0x04 u32 key (for joining it)   0x08 u32 inviter user_id
        0x0e u16 invitee_count   0x10 u16 chat flags
        0x18 u8 message_len   0x19 u8 name_len   0x1a u8 topic_len
        0x1c message, chat name, chat topic
    """
    chat_id: int
    key: int
    inviter_id: int
    invitee_count: int
    flags: int
    message: bytes
    name: bytes
    topic: bytes

    @classmethod
    def parse(cls, body: bytes) -> "ChatInvite":
        if len(body) < 0x1C:
            raise ValueError("short")
        cid, sub, inviter = struct.unpack_from(">III", body, 0)
        count, flags = struct.unpack_from(">HH", body, 0x0E)
        a, b, c = body[0x18], body[0x19], body[0x1A]
        if len(body) < 0x1C + a + b + c:
            raise ValueError("short")
        p = 0x1C
        return cls(cid, sub, inviter, count, flags, body[p:p + a], body[p + a:p + a + b], body[p + a + b:p + a + b + c])


@dataclass
class InviteUsers:
    """C->S 0xd3 "Chat Invite" (layout from the server's parser).
    ``[u32 chat_id][u32 0][u16 count][u16 0][u16 0][u8 0][u8 message_len][count * u32 user_id][message]``;
    the server keeps at most 20 ids and a message of up to 255 bytes."""
    chat_id: int
    user_ids: tuple
    message: bytes = b""

    def pack(self) -> bytes:
        if len(self.message) > 255 or len(self.user_ids) > 0xFFFF:
            raise ValueError("too long")
        head = struct.pack(">IIHHHBB", self.chat_id, 0, len(self.user_ids), 0, 0, 0, len(self.message))
        return head + struct.pack(">%dI" % len(self.user_ids), *self.user_ids) + self.message


@dataclass
class SetChatTopic:
    """C->S 0xd1 "Set Chat Topic": ``[u32 chat_id][u32 0][u16 0][u8 len][u8 0][topic]`` (the server keeps <=127 bytes)."""
    chat_id: int
    topic: bytes

    def pack(self) -> bytes:
        if len(self.topic) > 127:
            raise ValueError("topic too long")
        return struct.pack(">IIHBB", self.chat_id, 0, 0, len(self.topic), 0) + self.topic


@dataclass
class ChatTopicChanged:
    """S->C 0xd2 "Chat Topic Changed", layout confirmed from the server's builder (``FUN_08058eac``)::

        0x00 u64 time   0x08 u32 chat_id   0x0c u32 user_id (who changed it)   0x10 u64 0
        0x18 u8 topic_len   0x19 u8 set_by_len   0x1a u16 0   0x1c topic, set_by (the user's nick)
    """
    time: int
    chat_id: int
    user_id: int
    topic: bytes
    set_by: bytes

    @classmethod
    def parse(cls, body: bytes) -> "ChatTopicChanged":
        if len(body) < 0x1C:
            raise ValueError("short")
        t, cid, uid = struct.unpack_from(">QII", body, 0)
        la, lb = body[0x18], body[0x19]
        if len(body) < 0x1C + la + lb:
            raise ValueError("short")
        return cls(t, cid, uid, body[0x1C:0x1C + la], body[0x1C + la:0x1C + la + lb])

    # old attribute names
    @property
    def a(self) -> bytes:
        return self.topic

    @property
    def b(self) -> bytes:
        return self.set_by

ChatNotice = ChatTopicChanged   # old name
T_CHAT_NOTICE = T_CHAT_TOPIC_CHANGED


@dataclass
class ChatLeave:
    """C->S 0xcc: ``[u32 chat_id]`` - leave (close) a chat."""
    chat_id: int

    def pack(self) -> bytes:
        return struct.pack(">I", self.chat_id)


_EPOCH_1900 = None


def to_datetime(ms: int):
    """Convert a KDX 64-bit time value (milliseconds since 1900-01-01 UTC) to a ``datetime``.

    The epoch was inferred, not read from the code: it puts a 2008 news post in 2008 and recent activity in
    2025-2026, while 1904 and 1970 give impossible dates.  0 means "no time".
    """
    import datetime
    return datetime.datetime(1900, 1, 1) + datetime.timedelta(milliseconds=ms)


@dataclass
class ErrorReply:
    """S->C type 1 "Status": the answer to a request that has no reply message of its own.
    ``[u32 code][u32 request_type][16 bytes ?]``.

    ``code`` 0 means success (the reference implementation documents many requests that answer with a success Status,
    e.g. creating a folder or deleting a chat); anything else is an error such as 0x1000a (malformed request),
    0x10014 (permission denied) or 0x1000c (not found).  ``request_type`` echoes what was asked."""
    code: int
    request_type: int
    rest: bytes = b""

    @property
    def ok(self) -> bool:
        return self.code == 0

    @classmethod
    def parse(cls, body: bytes) -> "ErrorReply":
        if len(body) < 8:
            raise ValueError("short")
        return cls(*struct.unpack(">II", body[:8]), body[8:])


#: Error codes, named from how the server uses them (counts in the 1620 server: 0x10002 x171, 0x10014 x90,
#: 0x10019 x57, 0x1000a x43, 0x1000c x25).  Names are inferred from context, not documented.
ERROR_NAMES = {
    0x10002: "bad or too-short request",
    0x1000A: "malformed field in request",
    0x1000C: "not found (chat, newsgroup, post)",
    0x10014: "permission denied (access class)",
    0x30066: "file or folder not found",
    0x30068: "folder or file not found",
    0x30073: "an item with that name already exists",
    0x30076: "that name is reserved",
    0x640001: "the server has no search catalog",
    0x640003: "a large download is already running",
}

Status = ErrorReply   # the official name of record type 1

FILE_FOLDER = 0x02    # FileEntry.flags (low byte)
FILE_ALIAS = 0x40


def pack_path(components) -> bytes:
    """Encode a folder path for a file request (0x190): ``[u16 count]`` then, per component,
    ``[u16 0][u8 len][name]``.  An empty path is an empty body (the root folder)."""
    comps = [c.encode("utf-8") if isinstance(c, str) else bytes(c) for c in components]
    if not comps:
        return b""
    if any(len(c) > 255 or not c for c in comps):
        raise ValueError("bad path component")
    return struct.pack(">H", len(comps)) + b"".join(struct.pack(">HB", 0, len(c)) + c for c in comps)


def pack_delimited_path(components) -> bytes:
    """Like :func:`pack_path`, but the root is ``00 00``, so the field can be followed by others.  Also the encoding
    of a *name list* (move, trash): ``[u16 count]`` then ``[u16 0][u8 len][name]`` per item."""
    return pack_path(components) or b"\0\0"


def _name_bytes(name) -> bytes:
    raw = name.encode("utf-8") if isinstance(name, str) else bytes(name)
    if len(raw) > 255:
        raise ValueError("name too long")
    return raw


@dataclass
class CreateFolder:
    """C->S 402: ``[19 zero bytes][u8 access_len][u16 path_len][u8 name_len][u8 owner_len]`` then name, access tag,
    owner and the parent path.  A tag such as ``DB`` or ``UL`` makes a drop box or upload folder and needs the
    "Modify Folder Access" privilege.  Answered by a success Status.  Needs "Upload"."""
    parent: tuple
    name: str
    access: str = ""
    owner: str = ""

    def pack(self) -> bytes:
        name, access, owner, path = _name_bytes(self.name), _name_bytes(self.access), _name_bytes(self.owner), pack_path(self.parent)
        if not name:
            raise ValueError("a folder needs a name")
        head = struct.pack(">19xBHBB", len(access), len(path), len(name), len(owner))
        return head + name + access + owner + path


@dataclass
class MoveItems:
    """C->S 407 (move) and 403 (create aliases): destination folder, source folder, then the names inside the source.
    Answered by a success Status.  Needs "Move" (407) or "Create Aliases" (403)."""
    destination: tuple
    source: tuple
    names: tuple

    def pack(self) -> bytes:
        if not self.names:
            raise ValueError("nothing to move")
        return pack_delimited_path(self.destination) + pack_delimited_path(self.source) + pack_delimited_path(self.names)


@dataclass
class MoveToTrash:
    """C->S 405: a folder and the names inside it to put in the server's trash (this is "delete").  Needs "Delete"."""
    folder: tuple
    names: tuple

    def pack(self) -> bytes:
        if not self.names:
            raise ValueError("nothing to trash")
        return pack_delimited_path(self.folder) + pack_delimited_path(self.names)


FILE_INFO_RENAME = 1


@dataclass
class RenameItem:
    """C->S 411 "Set File/Folder Info" used to rename: ``[40 zero bytes][u32 flags=1][u16 0][u16 path_len][u8 0]
    [u8 name_len][u16 0]`` path, new name.  The server **never replies**: list the folder to see the result.  Needs
    "Rename"; without "Modify Folder Access" a folder must keep its ``[tag]`` suffix."""
    path: tuple
    new_name: str

    def pack(self) -> bytes:
        path, name = pack_path(self.path), _name_bytes(self.new_name)
        if not path or not name:
            raise ValueError("need an item path and a new name")
        return struct.pack(">40xIHHBBH", FILE_INFO_RENAME, 0, len(path), 0, len(name), 0) + path + name


@dataclass
class FileInfo:
    """S->C 410 (reply to 409, whose body is the item's path).  0x08 size, 0x10 created, 0x18 modified,
    0x3d name_len, 0x3e kind_len, name and kind from 0x40, then unexplained bytes.  Layout from the Rust project;
    409 needs "Rename" or "Set File/Folder Attributes"."""
    name: bytes
    kind: bytes
    size: int
    created: int
    modified: int
    rest: bytes = b""

    @classmethod
    def parse(cls, body: bytes) -> "FileInfo":
        if len(body) < 0x40:
            raise ValueError("short")
        size, created, modified = struct.unpack_from(">QQQ", body, 0x08)
        n, k = body[0x3D], body[0x3E]
        if len(body) < 0x40 + n + k:
            raise ValueError("short")
        return cls(body[0x40:0x40 + n], body[0x40 + n:0x40 + n + k], size, created, modified, body[0x40 + n + k:])


@dataclass
class VolumeInfo:
    """S->C 422: the answer to 409 when the path is a single volume name and the user may see all volumes."""
    name: bytes
    format: bytes
    comments: bytes
    total: int          # all ones if unknown
    free: int
    created: int
    modified: int
    item_count: int

    @classmethod
    def parse(cls, body: bytes) -> "VolumeInfo":
        if len(body) < 0x54:
            raise ValueError("short")
        total, free, modified, created, count = struct.unpack_from(">QQQQI", body, 0)
        n, f, c = body[0x4E], body[0x50], body[0x51]
        if len(body) < 0x54 + n + f + c:
            raise ValueError("short")
        p = 0x54
        return cls(body[p:p + n], body[p + n:p + n + f], body[p + n + f:p + n + f + c], total, free, created, modified, count)


@dataclass
class FileSearch:
    """C->S 452: ``[84 zero bytes][u8 query_len][3 zero bytes][query]``; at least 3 bytes.  The server needs a
    catalog (generated by an administrator); without one it answers Status 0x640001."""
    query: str

    def pack(self) -> bytes:
        q = _name_bytes(self.query)
        if len(q) < 3:
            raise ValueError("search needs at least 3 bytes")
        return struct.pack(">84xB3x", len(q)) + q


@dataclass
class SearchHit:
    path: tuple          # full path, root first
    size: int
    created: int
    modified: int
    flags: int

    @property
    def is_folder(self) -> bool:
        return bool(self.flags & FILE_FOLDER)


def parse_path(data: bytes) -> tuple:
    """Decode an encoded path (as built by :func:`pack_path`) into its names."""
    if not data:
        return ()
    count, p, out = struct.unpack_from(">H", data)[0], 2, []
    for _ in range(count):
        if len(data) < p + 3:
            raise ValueError("truncated path")
        n = data[p + 2]
        if len(data) < p + 3 + n:
            raise ValueError("truncated path")
        out.append(data[p + 3:p + 3 + n])
        p += 3 + n
    return tuple(out)


@dataclass
class SearchResults:
    """S->C 453: ``[u32 count]`` then entries with a 0x38-byte header (u64 size, created, modified, u32 path_len @0x18,
    u32 attributes @0x20, name_len @0x36), name, path; padded to 4.  Layout from the Rust project."""
    hits: list

    @classmethod
    def parse(cls, body: bytes) -> "SearchResults":
        if not body:
            return cls([])                       # nothing found: the server sends an empty payload
        if len(body) < 4:
            raise ValueError("short")
        count, p, out = struct.unpack_from(">I", body)[0], 4, []
        if count > 1000:
            raise ValueError("implausible result count")
        for _ in range(count):
            if len(body) - p < 0x38:
                raise ValueError("truncated results")
            size, created, modified, path_len = struct.unpack_from(">QQQI", body, p)
            flags = struct.unpack_from(">I", body, p + 0x20)[0]
            name_len = body[p + 0x36]
            start = p + 0x38 + name_len
            if len(body) < start + path_len:
                raise ValueError("truncated results")
            out.append(SearchHit(parse_path(body[start:start + path_len]), size, created, modified, flags))
            p += (0x38 + name_len + path_len + 3) & ~3
        return cls(out)


@dataclass
class FileEntry:
    """One entry of a folder listing (0x191), decoded from ``FUN_00420fc0`` and checked live.  Big-endian::

        0x00 u64 size            (4096 for folders here)
        0x08 u64 created         (KDX time, see :func:`to_datetime`)
        0x10 u64 modified        (later than created for edited folders)
        0x18 u64 ?               (zero)
        0x20 u32 flags           (low byte: 0x02 folder, 0x01 plain file, 0x40 alias; 0x01000000 seen on upload folders)
        0x24 u32 ?, 0x28 u32 ?   (zero)
        0x2c u16 ?               0x2e u16 item_count (0xffff = unknown)   0x30 u16 access_item   0x32 u16 ?
        0x34 u8 kind             (type code: 3 folder, 4 drop box, 16 text, 61 zip seen; the client maps it to a type name)
        0x35 u8 name_len  0x36 u8 type_len  0x37 u8 comment_len
        0x38 name, type_text, comment ;  entry padded to 4 bytes
    Names of the two trailing strings are guesses (always empty in the capture).
    """
    name: bytes
    size: int
    created: int
    modified: int
    flags: int
    item_count: int
    icon_id: int
    kind: int
    type_text: bytes = b""
    comment: bytes = b""

    @property
    def is_folder(self) -> bool:
        return bool(self.flags & FILE_FOLDER)

    @property
    def is_alias(self) -> bool:
        return bool(self.flags & FILE_ALIAS)

    def pack(self) -> bytes:
        raw = struct.pack(">QQQQIIIHHHHBBBB", self.size, self.created, self.modified, 0, self.flags, 0, 0, 0,
                          self.item_count, self.icon_id, 0, self.kind, len(self.name), len(self.type_text),
                          len(self.comment)) + self.name + self.type_text + self.comment
        return raw + bytes(-len(raw) % 4)


@dataclass
class FileList:
    """S->C 0x191 (reply to 0x190): ``[u32 count][FileEntry]*``."""
    entries: list

    @classmethod
    def parse(cls, body: bytes) -> "FileList":
        if not body:
            return cls([])                       # an empty payload is an empty (or unreadable) folder
        if len(body) < 4:
            raise ValueError("short")
        n = struct.unpack_from(">I", body)[0]
        if n > 0xFFFF:
            raise ValueError("implausible entry count")
        p, out = 4, []
        for _ in range(n):
            if len(body) - p < 0x38:
                raise ValueError("truncated file list")
            nl, tl, cl = body[p + 0x35], body[p + 0x36], body[p + 0x37]
            size = (nl + tl + cl + 0x3B) & ~3
            if len(body) - p < size:
                raise ValueError("truncated file list")
            sz, created, mod = struct.unpack_from(">QQQ", body, p)
            flags = struct.unpack_from(">I", body, p + 0x20)[0]
            count, icon = struct.unpack_from(">HH", body, p + 0x2E)
            q = p + 0x38
            out.append(FileEntry(body[q:q + nl], sz, created, mod, flags, count, icon, body[p + 0x34],
                                 body[q + nl:q + nl + tl], body[q + nl + tl:q + nl + tl + cl]))
            p += size
        return cls(out)

    def pack(self) -> bytes:
        return struct.pack(">I", len(self.entries)) + b"".join(e.pack() for e in self.entries)


@dataclass
class NewsGroup:
    """One newsgroup in a 0x25e list, decoded from ``FUN_00435090`` and checked live::

        0x00 u64 time (last activity?)  0x08 u32 group_id  0x0c u32 ?  0x10 u16 message_count (matches the posts
        returned for the group)  0x12 u16 ?  0x14 u16 ?
        0x16 u8 name_len (<=63)  0x17 u8 desc_len (<=127)  0x18 name, description; padded to 4 bytes
    """
    group_id: int
    time: int
    message_count: int
    name: bytes
    description: bytes

    def pack(self) -> bytes:
        raw = struct.pack(">QIIHHHBB", self.time, self.group_id, 0, self.message_count, 0, 0, len(self.name),
                          len(self.description)) + self.name + self.description
        return raw + bytes(-len(raw) % 4)


@dataclass
class NewsGroupList:
    """S->C 0x25e (reply to an empty 0x25d): ``[u32 count][NewsGroup]*``."""
    groups: list

    @classmethod
    def parse(cls, body: bytes) -> "NewsGroupList":
        if len(body) < 4:
            raise ValueError("short")
        n = min(struct.unpack_from(">I", body)[0], 0x400)
        p, out = 4, []
        for _ in range(n):
            if len(body) - p < 0x18:
                raise ValueError("truncated newsgroup list")
            nl, dl = body[p + 0x16], body[p + 0x17]
            size = (nl + dl + 0x1B) & ~3
            if len(body) - p < size:
                raise ValueError("truncated newsgroup list")
            t, gid = struct.unpack_from(">QI", body, p)
            count = struct.unpack_from(">H", body, p + 0x10)[0]
            out.append(NewsGroup(gid, t, count, body[p + 0x18:p + 0x18 + nl], body[p + 0x18 + nl:p + 0x18 + nl + dl]))
            p += size
        return cls(out)

    def pack(self) -> bytes:
        return struct.pack(">I", len(self.groups)) + b"".join(g.pack() for g in self.groups)


@dataclass
class NewsPost:
    """One news post (inside 0x260, or alone in a 0x262 push), decoded from ``FUN_00435370`` and checked live::

        0x00 u64 time  0x08 u32 group_id  0x0c u32 post_id  0x10 u32 ?  0x14 u32 ?   (the last two were 0)
        0x18 u16 text_len  0x1a u16 ?  0x1c u8 author_len  0x1d u8 len2  0x1e u8 subject_len  0x1f u8 ?
        0x20 author, str2, subject, text (text_len bytes); padded to 4 bytes
    ``str2`` is the poster's account name as the server stores it (empty in every post seen).
    The server builds this from a client's 0x263 (:class:`PostNews`).
    """
    group_id: int
    post_id: int
    time: int
    author: bytes
    subject: bytes
    text: bytes
    str2: bytes = b""

    @classmethod
    def parse_at(cls, body: bytes, p: int = 0):
        if len(body) - p < 0x20:
            raise ValueError("truncated post")
        t, gid, pid = struct.unpack_from(">QII", body, p)
        tl = struct.unpack_from(">H", body, p + 0x18)[0]
        l1, l2, l3 = body[p + 0x1C], body[p + 0x1D], body[p + 0x1E]
        size = (l1 + l2 + l3 + tl + 0x23) & ~3
        if len(body) - p < l1 + l2 + l3 + tl + 0x20:
            raise ValueError("truncated post")
        q = p + 0x20
        return cls(gid, pid, t, body[q:q + l1], body[q + l1 + l2:q + l1 + l2 + l3],
                   body[q + l1 + l2 + l3:q + l1 + l2 + l3 + tl], body[q + l1:q + l1 + l2]), size

    @classmethod
    def parse(cls, body: bytes) -> "NewsPost":
        return cls.parse_at(body, 0)[0]

    def pack(self) -> bytes:
        raw = struct.pack(">QIIIIHHBBBB", self.time, self.group_id, self.post_id, 0, 0, len(self.text), 0,
                          len(self.author), len(self.str2), len(self.subject), 0) + self.author + self.str2 + self.subject + self.text
        return raw + bytes(-len(raw) % 4)


@dataclass
class NewsPostList:
    """S->C 0x260 (reply to ``[u32 group_id]`` 0x25f): ``[u32 group_id][u32 flags][u32 ?][u32 count][NewsPost]*``.
    ``permissions`` are the caller's rights on the group: 1 post, 2 delete any, 4 read (5 = post + read for a guest)."""
    group_id: int
    permissions: int
    posts: list

    flags = property(lambda self: self.permissions)   # old name

    @classmethod
    def parse(cls, body: bytes) -> "NewsPostList":
        if len(body) < 16:
            raise ValueError("short")
        gid, permissions, _, count = struct.unpack_from(">IIII", body)
        if count > 0xFFFF:
            raise ValueError("implausible post count")
        p, out = 16, []
        for _ in range(count):
            post, size = NewsPost.parse_at(body, p)
            out.append(post)
            p += size
        return cls(gid, permissions, out)


@dataclass
class PostNews:
    """C->S 0x263 "Post News Message" (layout from the server's parser ``FUN_0805d758``)::

        0x00 u32 group_id  0x04 u32 0  0x08 u32 0  0x0c u16 text_len (<=16384)  0x0e u8 subject_len (<=128)  0x0f u8 0
        0x10 subject, text
    The server fills in author, time and post id.  Needs the "post" access bit."""
    group_id: int
    subject: bytes
    text: bytes

    def pack(self) -> bytes:
        if len(self.subject) > 128 or len(self.text) > 0x4000:
            raise ValueError("subject or text too long")
        return struct.pack(">IIIHBB", self.group_id, 0, 0, len(self.text), len(self.subject), 0) + self.subject + self.text


@dataclass
class PostRef:
    """``[u32 group_id][u32 post_id]``: body of 0x261 "Get News Message" (reply 0x262 = one :class:`NewsPost`)
    and of 0x264 "Delete News Message"."""
    group_id: int
    post_id: int

    def pack(self) -> bytes:
        return struct.pack(">II", self.group_id, self.post_id)


@dataclass
class NewsPostCount:
    """S->C 0x265 "News Message Posted" / 0x266 "News Message Deleted": ``[u32 group_id][u32 post_id][u32 post_count]``.
    Only ids are pushed: fetch the post with 0x261."""
    type: int
    group_id: int
    post_id: int
    post_count: int

    @classmethod
    def parse(cls, type_: int, body: bytes) -> "NewsPostCount":
        if len(body) < 12:
            raise ValueError("short")
        return cls(type_, *struct.unpack_from(">III", body))


@dataclass
class SetState:
    """C->S 0x6e: change our status icon.  The server needs >= 4 bytes and uses the first as the new state
    (``UserEntry.state``); it then pushes :class:`UserStateChanged` (0x6f) to everyone."""
    state: int

    def pack(self) -> bytes:
        return bytes([self.state & 0xFF, 0, 0, 0])


@dataclass
class UserStateChanged:
    """S->C 0x6f: ``[u32 user_id][u8 state][3 ignored bytes]``."""
    user_id: int
    state: int

    @classmethod
    def parse(cls, body: bytes) -> "UserStateChanged":
        if len(body) < 5:
            raise ValueError("short")
        return cls(*struct.unpack(">IB", body[:5]))


@dataclass
class YourAddress:
    """S->C 0x74 reply to an empty 0x73 "Get My Address": a length-prefixed string with our address as the server sees it."""
    address: bytes

    @classmethod
    def parse(cls, body: bytes) -> "YourAddress":
        if not body or len(body) < 1 + body[0]:
            raise ValueError("short")
        return cls(body[1:1 + body[0]])


@dataclass
class DownloadRequest:
    """C->S 0x19c on a *transfer connection* (see :meth:`kdx.client.KDXClient.open_transfer`), layout from the
    official client and the server's parser::

        0x00 u64 start offset of the data fork   0x08 u64 start offset of the second (resource) fork,
        0xFFFFFFFFFFFFFFFF = skip it   0x10 u32 0  0x14 u16 0  0x16 u8 0   0x17 u8 options: bit 0 = *plain* (unencrypted) data, which
        needs the privilege "Disable Encryption" (bit 65); a guest is refused with 0x10014   0x18 path (see pack_path)
    The server answers 0x19d (sizes, times, names) and then streams the data as a 0x19e record.  Verified live with flag 0:
    0x19d, one 0x19e per chunk, then an empty 0x19e.
    """
    path: tuple
    offset: int = 0
    rsrc_offset: int = 0xFFFFFFFFFFFFFFFF
    plain: bool = False

    def pack(self) -> bytes:
        return struct.pack(">QQIHBB", self.offset, self.rsrc_offset, 0, 0, 0, 1 if self.plain else 0) + pack_path(self.path)


@dataclass
class DownloadHeader:
    """S->C 0x19d "Download File (R)": what the server is about to send.  Layout decoded from the server
    (``FUN_08050984``) and checked against two live headers (105 and 106 bytes).  Big-endian::

        0x00 u64 size          full size of the data fork (NOT the amount still to come)
        0x08 u64 rsrc_size     size of the resource fork (0 on this server)
        0x10 u64 0
        0x18 u64 created       KDX time          0x20 u64 modified
        0x28 u64 0             0x30 u32 1 (meaning unknown)   0x34..0x47 zeros
        0x48 u8 name_len   0x49 u8 type_len   0x4a u8 comment_len   0x4b u8 ?
        0x4c name, type (a MIME-style string such as ``text/plain`` or ``archive/zip``), comment
    The data follows as one 0x19e record whose length is ``size`` minus the (4096-aligned) start offset.
    """
    size: int
    rsrc_size: int
    created: int
    modified: int
    name: bytes
    mime: bytes
    comment: bytes = b""
    start: "int | None" = field(default=None, compare=False)   # filled in by the client from the data record

    @classmethod
    def parse(cls, body: bytes) -> "DownloadHeader":
        if len(body) < 0x4C:
            raise ValueError("short")
        size, rsrc = struct.unpack_from(">QQ", body, 0)
        created, modified = struct.unpack_from(">QQ", body, 0x18)
        n, t, c = body[0x48], body[0x49], body[0x4A]
        if len(body) < 0x4C + n + t + c:
            raise ValueError("short")
        p = 0x4C
        return cls(size, rsrc, created, modified, body[p:p + n], body[p + n:p + n + t], body[p + n + t:p + n + t + c])

    def pack(self) -> bytes:
        head = bytearray(0x4C)
        struct.pack_into(">QQ", head, 0, self.size, self.rsrc_size)
        struct.pack_into(">QQ", head, 0x18, self.created, self.modified)
        struct.pack_into(">I", head, 0x30, 1)
        head[0x48], head[0x49], head[0x4A] = len(self.name), len(self.mime), len(self.comment)
        return bytes(head) + self.name + self.mime + self.comment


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
        if type_ == T_FILE_INFO:
            return FileInfo.parse(body)
        if type_ == T_VOLUME_INFO:
            return VolumeInfo.parse(body)
        if type_ == T_FILE_SEARCH_RESULTS:
            return SearchResults.parse(body)
        if type_ == T_DOWNLOAD_REPLY:
            return DownloadHeader.parse(body)
        if type_ == T_USER_STATE_CHANGED:
            return UserStateChanged.parse(body)
        if type_ == T_YOUR_ADDRESS:
            return YourAddress.parse(body)
        if type_ == T_ERROR:
            return ErrorReply.parse(body)
        if type_ == T_FILE_LIST:
            return FileList.parse(body)
        if type_ == T_NEWS_LIST:
            return NewsGroupList.parse(body)
        if type_ == T_NEWS_POSTS:
            return NewsPostList.parse(body)
        if type_ in (T_NEWS_POST_ADDED, T_NEWS_POST_REMOVED):
            return NewsPostCount.parse(type_, body)
        if type_ == T_NEWS_POST_EVENT:
            return NewsPost.parse(body)
        if type_ == T_CHAT_LIST:
            return ChatList.parse(body)
        if type_ == T_CHAT_DELETED:
            return ChatDeleted.parse(body)
        if type_ == T_CHAT_INVITE:
            return ChatInvite.parse(body)
        if type_ == T_CHAT_NOTICE:
            return ChatTopicChanged.parse(body)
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
