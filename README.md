# pykdx-client

A pure-Python (no dependencies) implementation of the **Haxial KDX** client protocol, reverse engineered so that modern clients
and UIs can be built on top of it. Work in progress: handshake, encryption, record framing and basic chat are implemented and
verified against real traffic; login works against a real server (guest or account). See [`docs/PROGRESS.md`](docs/PROGRESS.md) for where things stand, [`TODO.md`](TODO.md), [`docs/PROTOCOL.md`](docs/PROTOCOL.md) and [`docs/CRYPTO.md`](docs/CRYPTO.md) (how the encryption was worked out).

> Not affiliated with Haxial Software. Written for interoperability. This repository does **not** contain any Haxial binary or
> Haxial text: the protocol's shared "story" blob must be extracted from a client you own.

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

Download a file: `await c.download_to(("Folder", "file.zip"), "file.zip")` after `login()` (see `examples/download.py`).

Layers (use whichever you need): `kdx.crypto` (password key, Twofish-ECB) -> `kdx.handshake` -> `kdx.records` (framing) ->
`kdx.messages` (typed bodies) -> `kdx.client.KDXClient` (asyncio). `python -m kdx.capture` decodes pcaps (needs `tshark`).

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
