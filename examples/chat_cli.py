"""Tiny line-oriented chat client.

usage: chat_cli.py HOST [NICK [ACCOUNT PASSWORD]]      (no account = guest login)

The handshake needs the shared text: set KDX_CLIENT_EXE=/path/to/KDXClient.exe (extracted once), unless this
checkout bundles it (private forks only; see AGENTS.md).
"""
import os
import asyncio
import sys

import kdx


async def main(host, nick="pykdx", account="", password=""):
    exe = os.environ.get("KDX_CLIENT_EXE")
    blob = kdx.blob.extract_from_file(exe) if exe else None
    async with kdx.KDXClient(host, account=account, password=password, blob=blob, nick=nick) as c:
        await c.login()
        await c.join_chat(1)

        async def printer():
            async for ev in c.events():
                if isinstance(ev, kdx.ChatEvent):
                    print(f"<{ev.sender_id:#x}> {ev.text}")
                elif isinstance(ev, kdx.PrivateEvent):
                    print(f"[pm {ev.user_id:#x}] {ev.text}")

        task = asyncio.create_task(printer())
        loop = asyncio.get_running_loop()
        while True:
            line = await loop.run_in_executor(None, sys.stdin.readline)
            if not line:
                break
            await c.send_chat(1, line.rstrip("\n"))
        task.cancel()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    asyncio.run(main(*sys.argv[1:5]))
