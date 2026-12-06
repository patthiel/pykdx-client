# pykdx-client

A pure-Python (no dependencies) implementation of the **Haxial KDX** client protocol, reverse engineered so that modern clients
and UIs can be built on top of it. Work in progress: handshake, encryption, record framing and basic chat are implemented and
verified against real traffic; login works against a real server (guest or account). See [`TODO.md`](TODO.md), [`docs/PROTOCOL.md`](docs/PROTOCOL.md) and [`docs/CRYPTO.md`](docs/CRYPTO.md) (how the encryption was worked out).

> Not affiliated with Haxial Software. Written for interoperability. This repository does **not** contain any Haxial binary or
> Haxial text: the protocol's shared "story" blob must be extracted from a client you own.

```python
import asyncio, kdx

async def main():
    blob = kdx.blob.extract_from_file("KDXClient.exe")            # once
    profile = open("profile.bin", "rb").read()                    # python -m kdx.capture cap.pcap PASSWORD --dump-profile profile.bin
    async with kdx.KDXClient("kdx.example.org", account="me", password="secret", blob=blob, profile=profile) as c:
        await c.login()
        await c.join_chat(1)
        await c.send_chat(1, "hello from python")
        async for ev in c.events():          # ChatEvent, PrivateEvent, RawMessage, ...
            print(ev)

asyncio.run(main())
```

Layers (use whichever you need): `kdx.crypto` (password key, Twofish-ECB) -> `kdx.handshake` -> `kdx.records` (framing) ->
`kdx.messages` (typed bodies) -> `kdx.client.KDXClient` (asyncio). `python -m kdx.capture` decodes pcaps (needs `tshark`).

```
pip install -e '.[dev]' && pytest            # KDX_CLIENT_EXE=/path/KDXClient.exe pytest   enables the real-blob replay test
```
