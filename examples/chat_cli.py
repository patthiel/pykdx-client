"""Tiny line-oriented chat client with a user list.

usage: chat_cli.py HOST [NICK [ACCOUNT]]            (no account = guest login)

The account password comes from the KDX_PASSWORD environment variable or a prompt, never the command line.
The handshake needs the shared text: set KDX_CLIENT_EXE=/path/to/KDXClient.exe (extracted once), unless this
checkout bundles it (private forks only; see AGENTS.md).

Type a line to say it.  Commands:
    /who        who is in this chat
    /users      everyone on the server
    /me TEXT    an action ("* nick waves")
    /away, /back
    /help, /quit
"""
import asyncio
import getpass
import os
import sys

import kdx

ROOM = 1                     # the public chat
AWAY = 1                     # UserEntry.state of someone who typed /away
QUIET = 9                    # departure reason that the official client does not announce


def safe(text: str) -> str:
    """Server-supplied text made safe to print (no terminal control codes); line breaks are kept."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(c if c.isprintable() or c == "\n" else "�" for c in text)


def name(client, user_id: int) -> str:
    return safe(client.nickname(user_id)).replace("\n", " ")


def describe(client, user) -> str:
    marks = [m for m, on in (("you", user.user_id == client.user_id), ("away", user.state == AWAY)) if on]
    status = safe(user.status_text).replace("\n", " ")
    line = "  " + safe(user.nickname).replace("\n", " ")
    if marks:
        line += f" ({', '.join(marks)})"
    if status:
        line += f" - {status}"
    return line


def user_list(client, users, title: str) -> str:
    rows = [describe(client, u) for u in sorted(users, key=lambda u: u.nickname.lower())]
    return "\n".join([f"{title}: {len(rows)}"] + rows)


def render(client, ev):
    """The line to print for a server event, or None."""
    if isinstance(ev, kdx.ChatEvent) and ev.chat_id == ROOM:
        who = name(client, ev.sender_id)
        return f"* {who} {safe(ev.text)}" if ev.action else f"<{who}> {safe(ev.text)}"
    if isinstance(ev, kdx.PrivateEvent):
        return f"[private from {name(client, ev.user_id)}] {safe(ev.text)}"
    if isinstance(ev, kdx.messages.UserUpdate):
        nick = safe(ev.user.nickname)
        if ev.previous is None:
            return f"+++ {nick} has connected"
        if ev.previous.nick != ev.user.nick:
            return f"--- {safe(ev.previous.nickname)} is now known as {nick}"
    if isinstance(ev, kdx.messages.UserStateChanged) and ev.user_id != client.user_id and ev.user_id in client.users:
        return f"--- {name(client, ev.user_id)} is {'away' if ev.state == AWAY else 'back'}"
    if isinstance(ev, kdx.messages.UserLeft) and ev.user is not None and ev.reason != QUIET:
        return f"--- {safe(ev.user.nickname)} has disconnected"
    if isinstance(ev, kdx.messages.ChatUserJoined) and ev.chat_id == ROOM and ev.user_id != client.user_id:
        return f"+++ {name(client, ev.user_id)} has joined the chat"
    if isinstance(ev, kdx.messages.ChatUserLeft) and ev.chat_id == ROOM:
        return f"--- {name(client, ev.user_id)} has left the chat"
    return None


async def command(client, line: str) -> bool:
    """Handle one input line; returns False to quit."""
    word, _, rest = line.partition(" ")
    if word == "/quit":
        return False
    if word == "/help":
        print(__doc__.split("Commands:", 1)[1].rstrip())
    elif word == "/who":
        print(user_list(client, client.room(ROOM), "in this chat"))
    elif word == "/users":
        print(user_list(client, client.users.values(), "on the server"))
    elif word in ("/away", "/back"):
        await client.set_state(AWAY if word == "/away" else 0)
    elif word == "/me" and rest:
        await client._send(kdx.messages.T_CHAT_SEND, kdx.messages.ChatSend(ROOM, rest, action=True).pack())
    elif word.startswith("/"):
        print("unknown command; try /help")
    elif line:
        await client.send_chat(ROOM, line)
    return True


async def main(host, nick="pykdx", account=""):
    exe = os.environ.get("KDX_CLIENT_EXE")
    blob = kdx.blob.extract_from_file(exe) if exe else None
    password = (os.environ.get("KDX_PASSWORD") or getpass.getpass(f"password for {account}: ")) if account else ""
    async with kdx.KDXClient(host, account=account, password=password, blob=blob, nick=nick) as client:
        await client.login()
        joined = await client.join_chat(ROOM)
        print(f"joined {safe(joined.name)}; type /help for commands")
        print(user_list(client, client.room(ROOM), "in this chat"))

        async def printer():
            async for ev in client.events():
                line = render(client, ev)
                if line:
                    print(line)
            print("*** the server closed the connection (press Enter to exit)")

        task = asyncio.create_task(printer())
        loop = asyncio.get_running_loop()
        while not task.done():
            line = await loop.run_in_executor(None, sys.stdin.readline)
            if not line or task.done() or not await command(client, line.rstrip("\n")):
                break
        task.cancel()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    try:
        asyncio.run(main(*sys.argv[1:4]))
    except kdx.HandshakeError as e:
        sys.exit(f"login failed: {e}")
    except (kdx.KDXError, OSError) as e:
        sys.exit(f"connection problem: {e}")
    except KeyboardInterrupt:
        pass
