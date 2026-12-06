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

from . import messages as m
from .crypto import password_key_words
from .handshake import AUTH_LEN, ROLE_CLIENT, Handshake, Hello
from .records import RecordReader, RecordWriter

DEFAULT_PORT = 10700


class KDXError(Exception):
    pass


class RequestError(KDXError):
    """The server answered a request with an error record (type 1)."""

    def __init__(self, error: "m.ErrorReply"):
        super().__init__(f"request {error.request_type:#x} failed (code {error.code:#x})")
        self.error = error


class KDXClient:
    def __init__(self, host: str, port: int = DEFAULT_PORT, *, account: str, password: str,
                 blob: bytes, profile: "m.UserEntry | bytes | None" = None, nick: str | None = None, timeout: float = 15.0):
        self.host, self.port, self.account = host, port, account
        self._key_words = password_key_words(password)
        self._blob = blob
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

    # -- lifecycle ------------------------------------------------------
    async def __aenter__(self) -> "KDXClient":
        await self.connect()
        return self

    async def __aexit__(self, *exc) -> None:
        await self.close()

    async def connect(self) -> None:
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
        self._rec_reader = RecordReader(hs.cipher)
        self._rec_writer = RecordWriter(hs.cipher)
        self._task = asyncio.create_task(self._read_loop())

    async def close(self) -> None:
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
                data = await self._reader.read(65536)
                if not data:
                    break
                for rec in self._rec_reader.feed(data):
                    ev = m.parse_event(rec.type, rec.body, is_reply=rec.header.is_reply, seq=rec.seq)
                    fut = self._pending.pop(rec.seq, None) if rec.header.is_reply else None
                    if fut and not fut.done():
                        fut.set_result(ev)
                    else:
                        self._queue.put_nowait(ev)
        except Exception as exc:  # surface protocol/socket errors to waiters
            self._queue.put_nowait(exc)
        finally:
            self._queue.put_nowait(None)  # EOF sentinel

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
        if isinstance(reply, m.ErrorReply):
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
        self.login_reply, self.user_id = reply, (me or reply.users[-1]).user_id
        return reply

    async def join_chat(self, chat_id: int = 1) -> m.ChatJoinReply:
        return await self.request(m.T_CHAT_JOIN, m.ChatJoin(chat_id).pack())

    async def list_files(self, path=()) -> m.FileList:
        """List a folder of the server's file area; *path* is a sequence of folder names (empty = root)."""
        return await self.request(m.T_FILE_LIST_REQUEST, m.pack_path(path))

    async def list_newsgroups(self) -> m.NewsGroupList:
        return await self.request(m.T_NEWS_LIST_REQUEST, b"")

    async def list_posts(self, group_id: int) -> m.NewsPostList:
        return await self.request(m.T_NEWS_POSTS_REQUEST, struct.pack(">I", group_id))

    async def list_chats(self) -> m.ChatList:
        """Ask the server for its chat rooms (0xd6 -> 0xd7)."""
        return await self.request(m.T_CHAT_LIST_REQUEST, b"")

    async def leave_chat(self, chat_id: int) -> None:
        await self._send(m.T_CHAT_LEAVE, m.ChatLeave(chat_id).pack())

    async def send_chat(self, chat_id: int, text: str) -> None:
        await self._send(m.T_CHAT_SEND, m.ChatSend(chat_id, text).pack())

    async def send_private(self, user_id: int, text: str) -> None:
        await self._send(m.T_PRIVATE_SEND, m.PrivateSend(user_id, text).pack())
