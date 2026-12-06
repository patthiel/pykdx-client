"""Tiny line-oriented chat client.  usage: chat_cli.py HOST ACCOUNT PASSWORD KDXClient.exe profile.bin"""
import asyncio
import sys

import kdx


async def main(host, account, password, exe, profile_path):
    blob = kdx.blob.extract_from_file(exe)
    profile = open(profile_path, "rb").read()
    async with kdx.KDXClient(host, account=account, password=password, blob=blob, profile=profile) as c:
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
    asyncio.run(main(*sys.argv[1:6]))
