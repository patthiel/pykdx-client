# AGENTS.md

Guidance for AI coding agents (and humans) working in this repository. Keep it short; details live in the docs.

## What this project is
`pykdx-client` is a Python implementation of the **Haxial KDX** client protocol, reverse engineered
for interoperability so people can build their own clients and UIs. Import name: `kdx`. Early development: the API will
change. Verified live so far: handshake, login (account or guest), chat, chat list, user list, server info/logo/banner.

## Read first
- `docs/PROTOCOL.md` - the wire spec (handshake, records, every decoded message). Update it with every protocol finding.
- `docs/CRYPTO.md` - how the encryption was worked out.
- `TODO.md` - open questions, marked **[VERIFY]** (modelled, unconfirmed), **[RESEARCH]** (unknown) and **[BLOCKER]**.

## Layout
`src/kdx/`: `crypto.py` (key derivation, Twofish-ECB), `_twofish.py` (reference), `_backends.py` (fast ECB:
libgcrypt, numpy or pure Python; force one with `KDX_TWOFISH`), `handshake.py`, `records.py`
(framing), `messages.py` (typed bodies, `parse_event`), `image.py` (logo and icon bitmaps), `client.py` (asyncio
`KDXClient`), `capture.py` (pcap decoder), `blob.py` (extracts the shared text blob from a client you own).
Tests in `tests/`; examples in `examples/`.

## Commands
```bash
pip install -e '.[dev]'
pytest                                                                   # offline tests, no server or Haxial files needed
KDX_CLIENT_EXE=... KDX_CAPTURE3=... KDX_PASSWORD=... pytest              # extra tests that need files you supply
```
Tests must pass on Python 3.9+. Dependencies are declared in `pyproject.toml` (not a requirements.txt); add one only
when it clearly pays off (numpy is there for fast Twofish). Keep `_twofish.py` as the readable reference that every
backend is tested against.

## Reference binaries (kept outside the repo)
The Windows 1600 client, the Linux BETA5 client and the 1620 Linux **server** (`KDXServer.lexe`) are all useful to decompile.
The server is the best source for message layouts and names (`kdx.names`). Never commit any of them.

## Hard rules
- **The private story module**: `src/kdx/_story.py` (the shared handshake text) exists only in the maintainer's private,
  local-only branch `story`, with the rights holder's permission for private hobby use. It is gitignored on every other
  branch. **Never commit it to, merge `story` into, or push it from a published branch.** Do not print or quote its
  contents in issues, docs, tests or commit messages; do not build or upload a package from a tree that contains it.
  If `kdx/_story.py` is absent, clients need `blob=kdx.blob.extract_from_file(...)` as before.
- **Never commit Haxial files**: client binaries (`.exe`, `.lexe`), the extracted story blob (`story.bin`), or packet
  captures (`.pcap`) - they are copyrighted or may contain credentials. `.gitignore` covers them; do not work around it.
- **No credentials or private hosts** in code, tests, docs or commit messages. Capture-based tests read the password from
  `KDX_PASSWORD`. The one throwaway account in `tests/vectors.json` is the only exception.
- **Live servers**: only talk to a server the user owns and has told you to use, with a throwaway account, and say what
  you are about to send. Prefer read-only requests. Never send to a third-party server. Connect one at a time with pauses: the author's
  server rate-limits handshake bursts and stopped answering after about 35 in a short time. Never send admin messages
  (0x96-0xb6 range: shutdown, settings, upgrade).
- Do not copy code from Haxial's client. Describe behaviour in your own words; this is a clean-room-style interop effort.

## How to extend the protocol (the workflow that has worked)
1. Find the handler: the client's receive dispatch (`FUN_00404100` in the Windows 1600 build) maps record types to handlers.
   Decompile it (Ghidra headless) and read the field offsets and length checks.
2. Confirm against real data: a capture (`python -m kdx.capture`) or a read-only request on the user's own server.
3. Add a dataclass in `messages.py` with `parse` (and `pack` if the client sends it), register it in `parse_event`, add the
   record-type constant, and write a test using real bytes where possible.
4. Document the layout in `docs/PROTOCOL.md` and tick or add items in `TODO.md`. Mark anything not confirmed live as
   UNVERIFIED rather than guessing.

## Conventions
- All integers are big-endian. Fields whose meaning is unknown keep a neutral name (`unknown`, `reserved`) and a note.
- Be honest in docs about what is verified (live), what is verified only against captures, and what comes from code alone.
- Commit messages follow the existing style (`new:`, `chore:`, ...), lower case, imperative.
