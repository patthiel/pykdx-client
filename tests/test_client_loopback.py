"""End-to-end test of KDXClient against an in-process fake server built from the same library."""
import asyncio
import struct

import pytest

from kdx import KDXClient, messages as m
from kdx.crypto import password_key_words
from kdx.handshake import AUTH_LEN, ROLE_SERVER, Handshake, Hello
from kdx.records import RecordReader, RecordWriter
from tests.test_handshake import synthetic_blob

PROFILE = m.UserEntry(state=6, icon=bytes(range(100)), nick=b"Al", status=b"hi")


async def fake_server(reader, writer, blob, pw, log):
    first = await reader.readexactly(16)
    rest = await reader.readexactly(Hello.peek_length(first) - 16)
    hs = Handshake(ROLE_SERVER, b"", password_key_words(pw), blob)
    hs.read_hello(first + rest)
    writer.write(hs.hello_bytes())
    writer.write(hs.auth_bytes())
    hs.check_auth(await reader.readexactly(AUTH_LEN))
    rr, rw = RecordReader(hs.cipher), RecordWriter(hs.cipher)
    while True:
        data = await reader.read(65536)
        if not data:
            return
        for rec in rr.feed(data):
            log.append(rec.type)
            if rec.type == m.T_LOGIN:
                e = m.UserEntry.parse(rec.body)
                e.user_id, e.color_c = 0x1073, bytes.fromhex("03ff00")
                raw = e.pack()
                writer.write(rw.pack(m.T_LOGIN_REPLY, raw + bytes(-len(raw) % 4))[1])
            elif rec.type == m.T_CHAT_JOIN:
                writer.write(rw.pack(m.T_CHAT_JOIN_REPLY, struct.pack(">QIIIHHIHBBBBBB", 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 6, 0, 0, 0) + struct.pack(">I", 0x1073) + b"Tavern", reply_to=rec.seq)[1])
            elif rec.type == m.T_CHAT_SEND:
                _, _, _ = struct.unpack(">III", rec.body[:12])
                writer.write(rw.pack(m.T_CHAT_EVENT, struct.pack(">III", 1, 0x1073, 0) + rec.body[12:])[1])
            elif rec.type == m.T_PRIVATE_SEND:
                writer.write(rw.pack(m.T_PRIVATE_EVENT, rec.body)[1])
        await writer.drain()


def test_login_join_chat_private():
    async def scenario():
        blob, log = synthetic_blob(), []
        server = await asyncio.start_server(lambda r, w: fake_server(r, w, blob, "pw", log), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with KDXClient("127.0.0.1", port, account="alice", password="pw", blob=blob, profile=PROFILE, timeout=5) as c:
            lr = await c.login()
            assert lr.user_id == 0x1073 and lr.access == 0x03FF and c.user_id == 0x1073
            room = await c.join_chat(1)
            assert room.name == "Tavern"
            await c.send_chat(1, "hello")
            ev = await c.wait_for(lambda e: isinstance(e, m.ChatEvent))
            assert (ev.chat_id, ev.sender_id, ev.text) == (1, 0x1073, "hello")
            await c.send_private(0x1073, "psst")
            pm = await c.wait_for(lambda e: isinstance(e, m.PrivateEvent))
            assert pm.text == "psst"
        server.close()
        assert log[:3] == [m.T_LOGIN, m.T_CHAT_JOIN, m.T_CHAT_SEND]

    asyncio.run(scenario())


def test_wrong_password_fails_cleanly():
    from kdx import HandshakeError

    async def scenario():
        blob = synthetic_blob()
        server = await asyncio.start_server(lambda r, w: fake_server(r, w, blob, "right", []), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        with pytest.raises(HandshakeError):
            async with KDXClient("127.0.0.1", port, account="alice", password="wrong", blob=blob, timeout=5):
                pass
        server.close()

    asyncio.run(scenario())
