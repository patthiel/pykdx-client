# pykdx-client

A Python implementation of the **Haxial KDX** client protocol, reverse engineered so that modern clients
and UIs can be built on top of it. Work in progress: handshake, encryption, record framing and basic chat are implemented and
verified against real traffic; login works against a real server (guest or account). See [`docs/PROGRESS.md`](docs/PROGRESS.md) for where things stand, [`TODO.md`](TODO.md), [`docs/PROTOCOL.md`](docs/PROTOCOL.md) and [`docs/CRYPTO.md`](docs/CRYPTO.md) (how the encryption was worked out).

> Another implementation exists: [scottanderson/kdx](https://github.com/scottanderson/kdx) (Rust client, tracker and detailed
> protocol docs; MIT/Apache-2.0). The two projects were done independently and cross-checked; the Rust docs are the best
> reference for the parts of the protocol we have not implemented yet.

> Not affiliated with Haxial Software. Written for interoperability. This repository does **not** contain any Haxial binary or
> Haxial text: the protocol's shared "story" blob must be extracted from a client you own.

### Proof it works

The official KDX client (on the server owner's machine) showing a user logging in with this library, joining the chat,
sending a message and disconnecting 3 seconds later:

![The official KDX client's chat window showing "claude has joined the chat", the message "pykdx live test #2 - hello from the Python library", and "claude has disconnected"](docs/images/live-chat-proof.png)

**Status: early development.** The snippet below shows where the API is heading; expect breaking changes.

```python
import asyncio, kdx

async def main():
    blob = kdx.blob.extract_from_file("KDXClient.exe")            # once
    async with kdx.KDXClient("kdx.example.org", account="me", password="secret", blob=blob, nick="me") as c:
        await c.login()
        await c.join_chat(1)
        await c.send_chat(1, "hello from python")
        async for ev in c.events():          # ChatEvent, PrivateEvent, RawMessage, ...
            print(ev)

asyncio.run(main())
```

The handshake needs a shared text that this repository cannot contain (see `TODO.md`); by default pass
`blob=kdx.blob.extract_from_file("KDXClient.exe")` from a client you own. Private forks may bundle it, in which case
`blob` can be omitted.

Browse a server and fetch files, as a guest or with an account: `python examples/browse.py HOST [--user NAME]`
(`ls`, `cd`, `get`, `info`, `search`, and the write commands where your account allows them; `help` lists them).

Who is online: `client.users` (everyone) and `client.room(1)` (a chat you joined) stay current;
`python examples/chat_cli.py HOST [NICK]` is a small chat client with `/who` and `/users`.

Download a file: `await c.download_to(("Folder", "file.zip"), "file.zip")` after `login()` (see `examples/download.py`).

Layers (use whichever you need): `kdx.crypto` (password key, Twofish-ECB) -> `kdx.handshake` -> `kdx.records` (framing) ->
`kdx.messages` (typed bodies) -> `kdx.client.KDXClient` (asyncio). `python -m kdx.capture` decodes pcaps (needs `tshark`).

## Speed

File data is encrypted with Twofish, so download speed depends on the cipher backend, picked automatically:

| Backend | Rough speed (Apple Silicon) | Where it comes from |
|---|---|---|
| libgcrypt | ~270 MB/s | system library: preinstalled on most Linux; `brew install libgcrypt` on macOS |
| numpy | ~27 MB/s | installed with this package, works everywhere |
| pure Python | ~1 MB/s | fallback if numpy is unavailable |

With either of the first two the network is the limit. `KDX_TWOFISH=gcrypt|numpy|python` forces one;
`kdx.crypto.BlockCipher(key).backend` tells you which is in use.

## Development: getting started

This section is for getting a working checkout. It is mainly for contributors. The library is **not ready for building real clients yet**: the API will change, and only login and basic chat are verified. If you want to experiment anyway, the same steps give you a working environment.

```bash
git clone <this repo> && cd pykdx-client
python3 -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'     # editable install plus pytest
pytest                      # offline tests; no server or Haxial files needed
```

Optional extra tests need files you must supply yourself (they are never part of this repository):

```bash
KDX_CLIENT_EXE=/path/to/KDXClient.exe pytest            # replays the real handshake using the blob from your client
KDX_CAPTURE3=/path/to/capture.pcap KDX_PASSWORD=... pytest   # checks the login decoder against a real capture (needs tshark)
```
