"""High-level asyncio client.

Typical use::

    import asyncio, kdx

    async def main():
        blob = kdx.blob.extract_from_file("KDXClient.exe")      # once; see kdx.blob
        async with kdx.KDXClient("example.org", account="me", password="secret",
                                 blob=blob, nick="me") as c:
            await c.login()
            await c.join_chat(1)
            await c.send_chat(1, "hello from python")
            async for ev in c.events():
                print(ev)

    asyncio.run(main())

The protocol is request/reply plus unsolicited server pushes, so the client
exposes both: awaitable methods for requests and an async iterator of events.
"""
from __future__ import annotations

import asyncio
import contextlib
import struct
from typing import AsyncIterator, Callable

from . import blob as _blob
from . import messages as m
from .crypto import password_key_words
from .handshake import BlobOffsetError, AUTH_LEN, ROLE_CLIENT, Handshake, Hello
from .records import Chunk, RecordReader, RecordWriter

DEFAULT_PORT = 10700


class KDXError(Exception):
    pass


class RequestError(KDXError):
    """The server answered a request with an error record (type 1)."""

    def __init__(self, error: "m.ErrorReply"):
        super().__init__(f"request {error.request_type:#x} failed (code {error.code:#x})")
        self.error = error


class KDXClient:
    def __init__(self, host: str, port: int = DEFAULT_PORT, *, account: "str | bytes", password: str,
                 blob: bytes | None = None, profile: "m.UserEntry | bytes | None" = None, nick: str | None = None, timeout: float = 15.0,
                 key_words: tuple | None = None, stream_types=()):
        self.host, self.port, self.account = host, port, account
        self._key_words = key_words if key_words is not None else password_key_words(password)
        self._stream_types = tuple(stream_types)
        self._blob = _blob.resolve(blob)
        self._profile = profile
        self._nick = nick
        self._timeout = timeout
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._rec_reader: RecordReader | None = None
        self._rec_writer: RecordWriter | None = None
        self._pending: dict[int, asyncio.Future] = {}
        self._queue: asyncio.Queue = asyncio.Queue()
        self._backlog: list = []
        self._task: asyncio.Task | None = None
        self.user_id: int | None = None
        self.login_reply: m.LoginReply | None = None
        self.server_info: m.ServerInfo | None = None
        #: everyone on the server, by user id; kept current from the server's pushes
        self.users: "dict[int, m.UserEntry]" = {}
        #: ids of the users in each chat we have joined
        self.chat_members: "dict[int, set[int]]" = {}
        self._transfer: "KDXClient | None" = None
        self._transfer_lock = asyncio.Lock()

    # -- lifecycle ------------------------------------------------------
    async def __aenter__(self) -> "KDXClient":
        await self.connect()
        return self

    async def __aexit__(self, *exc) -> None:
        await self.close()

    async def connect(self, attempts: int = 4) -> None:
        """Connect and handshake.  A :class:`BlobOffsetError` (an intermittent server quirk) is retried on a fresh
        connection after a short pause; every other failure is raised immediately."""
        for attempt in range(attempts):
            try:
                await self._connect_once()
                return
            except BlobOffsetError:
                await self._abort()
                if attempt == attempts - 1:
                    raise
                await asyncio.sleep(1.0 + attempt)

    async def _abort(self) -> None:
        if self._writer:
            self._writer.close()
            with contextlib.suppress(Exception):
                await self._writer.wait_closed()
        self._reader = self._writer = None

    async def _connect_once(self) -> None:
        self._reader, self._writer = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port), self._timeout)
        hs = Handshake(ROLE_CLIENT, self.account, self._key_words, self._blob)
        self._writer.write(hs.hello_bytes())
        await self._writer.drain()
        first = await asyncio.wait_for(self._reader.readexactly(16), self._timeout)
        rest = await asyncio.wait_for(self._reader.readexactly(Hello.peek_length(first) - 16), self._timeout)
        hs.read_hello(first + rest)
        self._writer.write(hs.auth_bytes())
        await self._writer.drain()
        hs.check_auth(await asyncio.wait_for(self._reader.readexactly(AUTH_LEN), self._timeout))
        self._rec_reader = RecordReader(hs.cipher, self._stream_types)
        self._rec_writer = RecordWriter(hs.cipher)
        self._task = asyncio.create_task(self._read_loop())

    async def close(self) -> None:
        if self._transfer is not None:
            t, self._transfer = self._transfer, None
            await t.close()
        if self._task:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._task
        if self._writer:
            self._writer.close()
            with contextlib.suppress(Exception):
                await self._writer.wait_closed()

    # -- plumbing -------------------------------------------------------
    async def _read_loop(self) -> None:
        try:
            while True:
                data = await self._reader.read(262144)
                if not data:
                    break
                for rec in self._rec_reader.feed(data):
                    if isinstance(rec, Chunk):
                        self._queue.put_nowait(rec)
                        continue
                    ev = m.parse_event(rec.type, rec.body, is_reply=rec.header.is_reply, seq=rec.seq)
                    if isinstance(ev, m.ServerInfo):
                        self.server_info = ev
                        self.user_id = ev.user_id
                    self._track(ev)
                    fut = self._pending.pop(rec.seq, None) if rec.header.is_reply else None
                    if fut and not fut.done():
                        fut.set_result(ev)
                    else:
                        self._queue.put_nowait(ev)
        except Exception as exc:  # surface protocol/socket errors to waiters
            self._queue.put_nowait(exc)
        finally:
            self._queue.put_nowait(None)  # EOF sentinel

    def _track(self, ev) -> None:
        """Apply a server message to :attr:`users` and :attr:`chat_members` (before the event is delivered)."""
        if isinstance(ev, m.LoginReply):
            self.users = {u.user_id: u for u in ev.users}
        elif isinstance(ev, m.UserUpdate):
            old = self.users.get(ev.user.user_id)
            if old is not None and not ev.user.icon:      # an update without an icon keeps the current one
                ev.user.icon = old.icon
            ev.previous = old
            self.users[ev.user.user_id] = ev.user
        elif isinstance(ev, m.UserLeft):
            ev.user = self.users.pop(ev.user_id, None)
            for members in self.chat_members.values():
                members.discard(ev.user_id)
        elif isinstance(ev, m.UserStateChanged):
            if ev.user_id in self.users:
                self.users[ev.user_id].state = ev.state
        elif isinstance(ev, m.ChatJoinReply):
            self.chat_members[ev.chat_id] = set(ev.user_ids)
        elif isinstance(ev, m.ChatUserJoined):
            self.chat_members.setdefault(ev.chat_id, set()).add(ev.user_id)
        elif isinstance(ev, m.ChatUserLeft):
            self.chat_members.get(ev.chat_id, set()).discard(ev.user_id)
        elif isinstance(ev, m.ChatDeleted):
            self.chat_members.pop(ev.chat_id, None)

    def nickname(self, user_id: int) -> str:
        """The nick of a user on the server, or ``#<id>`` if unknown."""
        user = self.users.get(user_id)
        return user.nickname if user else f"#{user_id:x}"

    def room(self, chat_id: int = 1) -> "list[m.UserEntry]":
        """The users in a chat we have joined."""
        return [self.users[i] for i in sorted(self.chat_members.get(chat_id, ())) if i in self.users]

    async def _send(self, type_: int, body: bytes) -> int:
        seq, wire = self._rec_writer.pack(type_, body)
        self._writer.write(wire)
        await self._writer.drain()
        return seq

    async def request(self, type_: int, body: bytes):
        """Send a request and await its reply record (matched by sequence number)."""
        seq, wire = self._rec_writer.pack(type_, body)
        fut = asyncio.get_running_loop().create_future()
        self._pending[seq] = fut
        self._writer.write(wire)
        await self._writer.drain()
        reply = await asyncio.wait_for(fut, self._timeout)
        if isinstance(reply, m.ErrorReply) and not reply.ok:
            raise RequestError(reply)
        return reply

    async def next_event(self, timeout: float | None = None):
        if self._backlog:
            return self._backlog.pop(0)
        ev = await asyncio.wait_for(self._queue.get(), timeout)
        if isinstance(ev, Exception):
            raise KDXError("connection failed") from ev
        if ev is None:
            raise KDXError("connection closed by server")
        return ev

    async def events(self) -> AsyncIterator:
        """Async iterator over server pushes until the connection closes."""
        try:
            while True:
                yield await self.next_event()
        except KDXError:
            return

    async def wait_for(self, predicate: Callable[[object], bool], timeout: float | None = None):
        """Wait for the first event matching *predicate*; others stay queued."""
        timeout = self._timeout if timeout is None else timeout
        skipped: list = []
        try:
            while True:
                ev = await self.next_event(timeout)
                if predicate(ev):
                    return ev
                skipped.append(ev)
        finally:
            self._backlog[:0] = skipped

    # -- protocol operations ---------------------------------------------
    async def login(self) -> m.LoginReply:
        """Send the profile (type 0x64) and wait for the server's 0x65 reply.

        *profile* may be a :class:`kdx.messages.UserEntry` or a captured raw body.  If omitted, a
        stripped entry (no icon, nick = account name) is sent -- UNVERIFIED against a real server.
        """
        if self._profile is None:
            self._profile = m.UserEntry(state=6, nick=(self._nick if self._nick is not None else self.account).encode("utf-8")[:63])
        await self._send(m.T_LOGIN, m.LoginRequest(self._profile).pack())
        reply = await self.wait_for(lambda e: isinstance(e, m.LoginReply))
        nick = (self._profile.nick if isinstance(self._profile, m.UserEntry) else None)
        me = next((u for u in reversed(reply.users) if u.nick == nick), None) if nick else None
        self.login_reply = reply
        if self.server_info is None:         # the server-info record carries our real id; use it once it arrives
            self.user_id = (me or reply.users[-1]).user_id
        return reply

    async def join_chat(self, chat_id: int = 1) -> m.ChatJoinReply:
        return await self.request(m.T_CHAT_JOIN, m.ChatJoin(chat_id).pack())

    async def ping(self) -> float:
        """Send a ping (0x6c) and return the round-trip time in seconds.  The official client logs a warning when
        a ping goes unanswered.  UNTESTED live."""
        loop = asyncio.get_running_loop()
        t0 = loop.time()
        await self.request(m.T_PING, b"")
        return loop.time() - t0

    async def set_state(self, state: int) -> None:
        """Change our status icon (0x6e).  UNTESTED live."""
        await self._send(m.T_SET_STATE, m.SetState(state).pack())

    async def get_my_address(self) -> m.YourAddress:
        """Our address as seen by the server (0x73 -> 0x74).  UNTESTED live."""
        return await self.request(m.T_GET_MY_ADDRESS, b"")

    async def open_transfer(self) -> "KDXClient":
        """Open the second connection the official client uses for file transfers.

        Its handshake uses a 5-byte name (a zero byte plus the session token of the server-info record) and the
        server key (also from that record) as the Twofish key instead of a password-derived one.  EXPERIMENTAL.
        """
        if self.server_info is None:
            await self.wait_for(lambda e: isinstance(e, m.ServerInfo))
        info = self.server_info
        tc = KDXClient(self.host, info.file_port or self.port, account=b"\0" + info.session, password="",
                       blob=self._blob, key_words=struct.unpack("<8I", info.server_id), timeout=self._timeout,
                       stream_types=(m.T_DOWNLOAD_DATA,))
        await tc.connect()
        return tc

    async def download_stream(self, path, offset: int = 0):
        """Async generator for a download on a *transfer connection* (see :meth:`open_transfer`).

        Yields a :class:`kdx.messages.DownloadHeader` first, then the data as ``bytes`` chunks.  The server rounds
        *offset* down to a multiple of 4096; the real start is ``header.size - total_to_come``, available as the
        ``start`` attribute of the header after the first chunk is read (``header.start``).
        """
        seq, wire = self._rec_writer.pack(m.T_DOWNLOAD, m.DownloadRequest(tuple(path), offset=offset).pack())
        self._writer.write(wire)
        await self._writer.drain()
        header, records_done = None, 0
        while True:
            ev = await self.next_event(self._timeout)
            if isinstance(ev, m.ErrorReply) and not ev.ok:
                raise RequestError(ev)
            if isinstance(ev, m.DownloadHeader):
                header = ev
                yield header
                continue
            if isinstance(ev, Chunk) and ev.type == m.T_DOWNLOAD_DATA:
                if header is None:
                    raise KDXError("data before the download header")
                if records_done == 0:                     # the data fork
                    if header.start is None:
                        header.start = header.size - ev.header.length   # the server rounded the offset down
                    if ev.data:
                        yield ev.data
                if ev.last:
                    records_done += 1
                    if records_done == 2:                 # one record per fork; the resource fork is discarded
                        return
            # anything else on a transfer connection is ignored

    @contextlib.asynccontextmanager
    async def _transfer_connection(self):
        """The shared transfer connection (one transfer at a time).  It is dropped after any failure or abandoned
        download, because unread data would corrupt the next one."""
        async with self._transfer_lock:
            t = self._transfer
            if t is None or t._task is None or t._task.done():
                t = self._transfer = await self.open_transfer()
            ok = False
            try:
                yield t
                ok = True
            finally:
                if not ok:
                    self._transfer = None
                    await t.close()

    async def download(self, path, offset: int = 0):
        """Download a file (or the tail of it) and return ``(header, data)``.

        For big files prefer :meth:`download_to`, which does not hold the file in memory."""
        async with self._transfer_connection() as t:
            header, parts = None, []
            async for item in t.download_stream(path, offset):
                if isinstance(item, m.DownloadHeader):
                    header = item
                else:
                    parts.append(item)
            return header, b"".join(parts)

    async def download_to(self, path, local_path, resume: bool = True, progress=None) -> int:
        """Download into *local_path*, resuming a partial file when *resume* is true.  Returns the file size.

        *progress* is an optional callable ``progress(bytes_done, total)``."""
        import os
        have = os.path.getsize(local_path) if resume and os.path.exists(local_path) else 0
        async with self._transfer_connection() as t:
            header, done, f = None, 0, None
            try:
                async for item in t.download_stream(path, have):
                    if isinstance(item, m.DownloadHeader):
                        header = item
                        continue
                    if f is None:
                        f = open(local_path, "r+b" if os.path.exists(local_path) else "wb")
                        f.seek(header.start)
                        done = header.start
                    f.write(item)
                    done += len(item)
                    if progress:
                        progress(done, header.size)
                if f is None:                              # empty file, or nothing left to fetch
                    open(local_path, "ab").close()
                else:
                    f.truncate(header.size)
            finally:
                if f is not None:
                    f.close()
            return header.size

    # -- file operations (the writes need the matching privilege; they raise RequestError otherwise) --------
    async def create_folder(self, parent, name: str, access: str = "", owner: str = ""):
        return await self.request(m.T_CREATE_FOLDER, m.CreateFolder(tuple(parent), name, access, owner).pack())

    async def move(self, destination, source, names):
        return await self.request(m.T_MOVE_ITEMS, m.MoveItems(tuple(destination), tuple(source), tuple(names)).pack())

    async def trash(self, folder, names):
        """Move items into the server's trash (KDX's delete)."""
        return await self.request(m.T_MOVE_TO_TRASH, m.MoveToTrash(tuple(folder), tuple(names)).pack())

    async def rename(self, path, new_name: str) -> None:
        """Rename a file or folder.  The server never answers; list the folder to confirm."""
        await self._send(m.T_SET_FILE_INFO, m.RenameItem(tuple(path), new_name).pack())

    async def file_info(self, path):
        """:class:`kdx.messages.FileInfo` (or ``VolumeInfo`` for a volume)."""
        return await self.request(m.T_GET_FILE_INFO, m.pack_path(path))

    async def search_files(self, query: str) -> m.SearchResults:
        return await self.request(m.T_FILE_SEARCH, m.FileSearch(query).pack())

    async def list_files(self, path=()) -> m.FileList:
        """List a folder of the server's file area; *path* is a sequence of folder names (empty = root)."""
        return await self.request(m.T_FILE_LIST_REQUEST, m.pack_path(path))

    async def list_newsgroups(self) -> m.NewsGroupList:
        return await self.request(m.T_NEWS_LIST_REQUEST, b"")

    async def list_posts(self, group_id: int) -> m.NewsPostList:
        return await self.request(m.T_NEWS_POSTS_REQUEST, struct.pack(">I", group_id))

    async def get_post(self, group_id: int, post_id: int) -> m.NewsPost:
        return await self.request(m.T_NEWS_GET_POST, m.PostRef(group_id, post_id).pack())

    async def post_news(self, group_id: int, subject: str, text: str):
        """Post a news message.  Needs an account class with post access.  UNTESTED against a live server."""
        return await self.request(m.T_NEWS_POST, m.PostNews(group_id, subject.encode("utf-8"), text.encode("utf-8")).pack())

    async def delete_post(self, group_id: int, post_id: int):
        """UNTESTED against a live server."""
        return await self.request(m.T_NEWS_DELETE, m.PostRef(group_id, post_id).pack())

    async def set_chat_topic(self, chat_id: int, topic: str):
        """UNTESTED against a live server."""
        return await self.request(m.T_CHAT_SET_TOPIC, m.SetChatTopic(chat_id, topic.encode("utf-8")).pack())

    async def invite_to_chat(self, chat_id: int, user_ids, message: str = ""):
        """UNTESTED against a live server."""
        return await self.request(m.T_CHAT_INVITE_SEND, m.InviteUsers(chat_id, tuple(user_ids), message.encode("utf-8")).pack())

    async def list_chats(self) -> m.ChatList:
        """Ask the server for its chat rooms (0xd6 -> 0xd7)."""
        return await self.request(m.T_CHAT_LIST_REQUEST, b"")

    async def leave_chat(self, chat_id: int) -> None:
        self.chat_members.pop(chat_id, None)
        await self._send(m.T_CHAT_LEAVE, m.ChatLeave(chat_id).pack())

    async def send_chat(self, chat_id: int, text: str) -> None:
        await self._send(m.T_CHAT_SEND, m.ChatSend(chat_id, text).pack())

    async def send_private(self, user_id: int, text: str) -> None:
        await self._send(m.T_PRIVATE_SEND, m.PrivateSend(user_id, text).pack())
