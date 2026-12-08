"""Download a file from a KDX server's file area.

usage: download.py HOST LOCAL_FILE FOLDER [FOLDER ...] FILENAME

Guest login (no account, no password).  Resumes a partial LOCAL_FILE.  Set KDX_CLIENT_EXE=/path/to/KDXClient.exe
unless this checkout bundles the shared text (private forks only).
"""
import asyncio
import os
import sys

import kdx


async def main(host, local, *path):
    exe = os.environ.get("KDX_CLIENT_EXE")
    blob = kdx.blob.extract_from_file(exe) if exe else None
    async with kdx.KDXClient(host, account="", password="", blob=blob, nick="pykdx-example") as c:
        await c.login()
        size = await c.download_to(path, local, progress=lambda done, total: print(f"\r{done}/{total}", end=""))
        print(f"\nsaved {size} bytes to {local}")


if __name__ == "__main__":
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    asyncio.run(main(*sys.argv[1:]))
