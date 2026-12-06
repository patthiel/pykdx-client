"""Download a file from a KDX server's file area.

usage: download.py HOST KDXClient.exe LOCAL_FILE FOLDER [FOLDER ...] FILENAME

Guest login (no account, no password).  Resumes a partial LOCAL_FILE.
"""
import asyncio
import sys

import kdx


async def main(host, exe, local, *path):
    blob = kdx.blob.extract_from_file(exe)
    async with kdx.KDXClient(host, account="", password="", blob=blob, nick="pykdx-example") as c:
        await c.login()
        size = await c.download_to(path, local, progress=lambda done, total: print(f"\r{done}/{total}", end=""))
        print(f"\nsaved {size} bytes to {local}")


if __name__ == "__main__":
    if len(sys.argv) < 5:
        sys.exit(__doc__)
    asyncio.run(main(*sys.argv[1:]))
