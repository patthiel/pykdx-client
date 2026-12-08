"""Browse a KDX server's file area and fetch files, as a guest or with an account.

usage:
    browse.py HOST                              interactive shell, guest
    browse.py HOST --user NAME                  interactive shell, account (asks for the password)
    browse.py HOST ls [PATH]                    one command, then exit
    browse.py HOST get PATH [LOCAL_FILE]
    browse.py HOST --user NAME info PATH

The password comes from the KDX_PASSWORD environment variable or an interactive prompt - never from the command
line, where other users of the machine could see it.  The handshake needs the shared table: set
KDX_CLIENT_EXE=/path/to/KDXClient.exe unless this checkout bundles it (private forks only; see AGENTS.md).

Shell commands (quote names that contain spaces):
    ls [PATH]             list a folder
    cd [PATH]             change folder ("..", "/" work)
    pwd                   show the current folder
    get [-c] PATH [LOCAL] download a file; -c resumes a partial LOCAL file
    info PATH             size and dates of a file or folder      (needs rename/attribute rights)
    search TEXT           search the server's catalog             (the server must have one)
    mkdir NAME            create a folder                         (needs upload rights)
    rename PATH NEWNAME   rename                                  (needs rename rights)
    mv PATH FOLDER        move into another folder                (needs move rights)
    rm PATH               move to the server's trash              (needs delete rights; asks first)
    help, quit

Note: servers limit how many requests an account may send (guests: about 40 per two minutes, then a ban) and how
often one address may connect.  Do not script rapid-fire loops against a server.
"""
import argparse
import asyncio
import getpass
import os
import shlex
import sys

import kdx
from kdx.messages import ERROR_NAMES, to_datetime


def safe_text(raw) -> str:
    """Server-supplied text made safe to print: control characters (including terminal escapes) are replaced."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    return "".join(c if c.isprintable() else "�" for c in text)


def safe_filename(name: str) -> str:
    """A server-supplied name reduced to a plain local file name (no directories, no hidden or odd names)."""
    name = name.replace("\\", "/").split("/")[-1]
    name = "".join(c for c in name if c.isprintable()).strip().lstrip(".")
    return name or "download"


def resolve(cwd: tuple, text: str) -> tuple:
    parts = [] if text.startswith("/") else list(cwd)
    for piece in text.split("/"):
        if piece in ("", "."):
            continue
        if piece == "..":
            if parts:
                parts.pop()
        else:
            parts.append(piece)
    return tuple(parts)


def human(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024


def when(ms: int) -> str:
    return to_datetime(ms).strftime("%Y-%m-%d %H:%M") if ms else "-"


class Browser:
    def __init__(self, client: kdx.KDXClient):
        self.c = client
        self.cwd: tuple = ()

    async def entry(self, path: tuple):
        """The listing entry for *path*, found by listing its parent (None if there is no such item)."""
        listing = await self.c.list_files(path[:-1])
        return next((e for e in listing.entries if e.name.decode("utf-8", "replace") == path[-1]), None)

    async def ls(self, args):
        path = resolve(self.cwd, args[0]) if args else self.cwd
        listing = await self.c.list_files(path)
        for e in sorted(listing.entries, key=lambda e: (not e.is_folder, e.name.lower())):
            size = "<folder>" if e.is_folder else human(e.size)
            print(f"{size:>10}  {when(e.modified)}  {safe_text(e.name)}{'/' if e.is_folder else ''}")
        print(f"{len(listing.entries)} item(s)")

    async def cd(self, args):
        path = resolve(self.cwd, args[0]) if args else ()
        if path:
            e = await self.entry(path)
            if e is None or not e.is_folder:
                print("no such folder")
                return
        self.cwd = path

    async def pwd(self, args):
        print("/" + "/".join(safe_text(p) for p in self.cwd))

    async def get(self, args):
        resume = "-c" in args
        args = [a for a in args if a != "-c"]
        if not args:
            print("usage: get [-c] PATH [LOCAL_FILE]")
            return
        path = resolve(self.cwd, args[0])
        e = await self.entry(path) if path else None
        if e is None or e.is_folder:
            print("no such file")
            return
        local = args[1] if len(args) > 1 else safe_filename(path[-1])
        if os.path.exists(local) and not resume:
            print(f"{local} already exists: use 'get -c' to resume it, or give another local name")
            return

        def progress(done, total):
            print(f"\r{human(done)} of {human(total)}", end="", flush=True)

        size = await self.c.download_to(path, local, resume=resume, progress=progress)
        print(f"\rsaved {safe_text(local)} ({human(size)})")

    async def info(self, args):
        info = await self.c.file_info(resolve(self.cwd, args[0]))
        if isinstance(info, kdx.messages.VolumeInfo):
            print(f"volume {safe_text(info.name)}  {safe_text(info.format)}  items: {info.item_count}")
        else:
            print(f"{safe_text(info.name)}  ({safe_text(info.kind)})\nsize     {human(info.size)}\n"
                  f"created  {when(info.created)}\nmodified {when(info.modified)}")

    async def search(self, args):
        results = await self.c.search_files(" ".join(args))
        for hit in results.hits:
            print(f"{human(hit.size):>10}  /{'/'.join(safe_text(p) for p in hit.path)}")
        print(f"{len(results.hits)} result(s)")

    async def mkdir(self, args):
        path = resolve(self.cwd, args[0])
        await self.c.create_folder(path[:-1], path[-1])
        print("created")

    async def rename(self, args):
        path = resolve(self.cwd, args[0])
        await self.c.rename(path, args[1])
        await asyncio.sleep(1)                     # the server never answers a rename
        listing = await self.c.list_files(path[:-1])
        done = any(e.name.decode("utf-8", "replace") == args[1] for e in listing.entries)
        print("renamed" if done else "not renamed (no permission, or no such item)")

    async def mv(self, args):
        source = resolve(self.cwd, args[0])
        await self.c.move(resolve(self.cwd, args[1]), source[:-1], [source[-1]])
        print("moved")

    async def rm(self, args):
        path = resolve(self.cwd, args[0])
        answer = await ask(f"move /{'/'.join(path)} to the server's trash? [y/N] ")
        if answer.strip().lower() == "y":
            await self.c.trash(path[:-1], [path[-1]])
            print("moved to trash")

    async def run(self, words) -> bool:
        """Run one command; returns False to leave the shell."""
        if not words:
            return True
        name, args = words[0], words[1:]
        if name in ("quit", "exit"):
            return False
        if name == "help":
            print(__doc__.split("Shell commands", 1)[1])
            return True
        command = getattr(self, name, None) if name in COMMANDS else None
        if command is None:
            print("unknown command; try help")
            return True
        if name in NEEDS_ARGUMENT and len(args) < NEEDS_ARGUMENT[name]:
            print(f"{name} needs {NEEDS_ARGUMENT[name]} argument(s); try help")
            return True
        try:
            await command(args)
        except kdx.RequestError as e:
            code = e.error.code
            print(f"server refused: {ERROR_NAMES.get(code, 'error')} ({code:#x})")
        except asyncio.TimeoutError:
            print("no answer from the server")
        except (OSError, ValueError) as e:
            print(f"error: {e}")
        return True


COMMANDS = {"ls", "cd", "pwd", "get", "info", "search", "mkdir", "rename", "mv", "rm"}
NEEDS_ARGUMENT = {"info": 1, "search": 1, "mkdir": 1, "rename": 2, "mv": 2, "rm": 1, "get": 1}


async def ask(prompt: str) -> str:
    return await asyncio.get_running_loop().run_in_executor(None, input, prompt)


async def main(opts):
    exe = os.environ.get("KDX_CLIENT_EXE")
    blob = kdx.blob.extract_from_file(exe) if exe else None
    password = ""
    if opts.user:
        password = os.environ.get("KDX_PASSWORD") or getpass.getpass(f"password for {opts.user}: ")
    async with kdx.KDXClient(opts.host, opts.port, account=opts.user, password=password, blob=blob,
                             nick=opts.nick) as client:
        await client.login()
        shell = Browser(client)
        if opts.command:
            await shell.run(opts.command)
            return
        print(f"connected to {safe_text(opts.host)} as {safe_text(opts.user or 'guest')}; type help")
        while True:
            try:
                line = await ask(f"/{'/'.join(safe_text(p) for p in shell.cwd)}> ")
                words = shlex.split(line)
            except EOFError:
                break
            except ValueError as e:
                print(f"error: {e}")
                continue
            if not await shell.run(words):
                break


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("host")
    parser.add_argument("--port", type=int, default=kdx.DEFAULT_PORT)
    parser.add_argument("--user", default="", help="account name (omit to log in as a guest)")
    parser.add_argument("--nick", default="pykdx-browse")
    parser.add_argument("command", nargs="*", help="ls, get, info, ... (omit for a shell)")
    options, extra = parser.parse_known_args()          # options may follow HOST; "get -c" lands in extra
    options.command += extra
    try:
        asyncio.run(main(options))
    except kdx.HandshakeError as e:
        sys.exit(f"login failed: {e}")
    except (kdx.KDXError, OSError) as e:
        sys.exit(f"connection problem: {e}")
    except KeyboardInterrupt:
        pass
