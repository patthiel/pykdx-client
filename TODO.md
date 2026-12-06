# TODO

Legend: **[BLOCKER]** stops a useful client · **[VERIFY]** modelled but not confirmed · **[RESEARCH]** unknown territory.
Evidence so far: 3 captures (1 clean) of a KDX 1600 Windows client against a KDX server, 1 test account, no second user online.

## Step 1 - Decode the login body (0x64 / 0x65)   **mostly DONE (static analysis)**
Decoded from the Windows exe (`FUN_00403fb0` writer, `FUN_00445440` reader) and confirmed by a byte-exact repack of the real capture:
the 0x64 body is a *user entry* (28-byte header + icon + nick + status text), and 0x65 is the **user list** made of the same entries (see `kdx.messages.UserEntry`, `docs/PROTOCOL.md`).
- [x] Field layout, string limits (nick 63, status 127), 4-byte padding in lists; 0x66/0x67/0x68/0x69 layouts.
- [x] Live-verified (2026-12-06, own server): a stripped entry logs in, joins room 1 and chats.
- [ ] Meaning of `state` (0x06 sent, 2 = departed, 9 in 0x68), `flags` bits (0x04, 0x02), `icon_id` (0x296a), `color_a/b/c`, and (the icon blob is now decoded, see below).
      Capture logins with different nick/colour/away/icon settings and diff.
- [ ] `color_c` = `03ff00` is filled by the server: a user-class colour or an access mask? Capture accounts with different access classes.
- [ ] With other users online, our entry is NOT first (seen: other user first, us last). `KDXClient` now matches by nick (taking the last match); find the authoritative id (0x69 `+0x20/+0x24`? 0x6c/0x6d?).
- [ ] Error paths: wrong password (handshake status 1..4?), banned/denied account, server full, version mismatch ("server running a newer/older KDX"), duplicate login.
- [ ] **[VERIFY]** Password rules: case sensitivity, non-ASCII encoding, max length. Only an ASCII password has been tested.
- [ ] **[VERIFY]** Does the server enforce the nonce pattern (`...03a4` low word)? We copy it to be safe.
- [x] Empty password (built-in key) works live: guest login with empty account + password is accepted on the test server; it keeps the nick we send (`KDXClient(nick=...)`).
- [x] Guest login verified on the author's server (may be a server setting).

## Step 2 - Decode server data   **[RESEARCH]**
- [x] 0x69 (131 B) = server info (name, tagline, host:port, version 1620 here): `ServerInfo`. Unknown: first 32 bytes, two u32s.
- [x] 0x6a = server logo (indexed bitmap, not JPEG), 0x6b = welcome text; neither is acknowledged (`kdx.image`, `ServerLogo`, `ServerBanner`).
- [x] User list: 0x65 (list), 0x66 (update), 0x67 (join), 0x68 (leave) - see `UserEntry`, `UserUpdate`, `UserLeft`. Still to do: track them in `KDXClient` and expose a roster.
- [x] Chat join reply, user joined/left a room, chat/emote flag (0xcb/0xcd/0xce/0xcf/0xd0).
- [x] Chat list (0xd6/0xd7, live-verified), deleted chat (0xdd), `KDXClient.list_chats()` / `leave_chat()`.
- [ ] **[VERIFY]** 0xd4 invitation, 0xd2 notice, set topic (0xd1), invite (0xd3): layouts from code only; test with a second user / admin account.
- [ ] Decode 0xd5, 0xdb, 0xdf, 0xd8 and the create/edit-chat requests; what the voice-chat flag (0x02) implies (UDP audio?).
- [x] User icon decoded (32x32 palette image, `UserEntry.icon_bitmap()`); open: formats 1/2/4 never seen, nibble order of 4 bpp, transparency.
- [ ] Unit of the u64 time in 0xcb (0x3a3676a310e is not a Unix-ms timestamp).
- [ ] **[VERIFY]** Chat event field 3 (`unknown`) and the two zero fields in `ChatSend` - capture with two users, whispers, actions, emotes.
- [ ] **[VERIFY]** Private messages: is `user_id` in 0x12d the sender or the recipient? Needs two accounts online.
- [ ] **[VERIFY]** Text encoding (latin-1 vs UTF-8 vs code page) and maximum message length; control characters.
- [x] File area listing and sub-folders (`list_files`, live-verified); error replies (`RequestError`).
- [ ] File area: upload/download (separate transfer port, optional unencrypted data), file info/comments (0x19a "Folder Info", 0x1a6), creating/renaming/deleting, aliases, permissions.
- [x] News: list groups, list posts (live-verified), pushed posts (0x262, from code).
- [ ] News: posting, deleting, replying (0x259/0x25a/0x261/0x263/0x264), group flags meaning, read/unread tracking.
- [ ] Trackers, voice chat (UDP?), DCC (client-to-client `kdxclient:`/`kdxdcc:` URLs), server admin/account management (0x1f6-0x227).
- [ ] Meaning of error codes (0x1000a malformed, 0x30068 not found) and the 16 trailing bytes of 0x01 errors.
- [ ] Keepalive: the client sends small records periodically (the official client logs "failed to respond to KDX ping"). Identify the ping type and required interval; implement in `KDXClient`.
- [ ] Disconnect semantics (clean logout record? or just FIN?), and server-initiated kick/ban messages.
- [ ] Long messages / large records: records > 16 KB, TCP segmentation (handled), `0x40000` limit.

## Step 3 - Minimal prototype client against a live server   **[BLOCKER]**
The library passes 17 offline tests (byte-exact replay of a real handshake and real records, loopback client/server) but has **not yet talked to a real server**.
- [ ] Live test (opt-in, own server, throwaway account): connect -> handshake -> login with a captured profile -> join room 1 -> send/receive chat.
- [ ] Decide how a user supplies the story blob (`python -m kdx.blob KDXClient.exe`) - legal review: do not ship Haxial's text.
- [ ] Reconnect/backoff, timeouts, graceful close, handling of server push before login reply.
- [ ] Keepalive task (see Step 2).
- [ ] Example UIs: CLI chat client in `examples/`, then a Textual TUI.
- [ ] Packaging: publish to PyPI as `pykdx-client` (import name stays `kdx`), CI on 3.9-3.13.

## Next: use the server binary
- [ ] Decompile `KDXServer.lexe` handlers (Ghidra project in the author's scratch area, not in the repo) to confirm layouts marked UNVERIFIED: 0xd1/0xd2/0xd3/0xd4, news post/delete (0x263/0x264), 0x1f6 account group, file transfers (0x19c-0x19f), error codes.
- [ ] Confirm the first block's numbering above 0x70 and the tracker block base (0x2bc?).

## Cross-cutting
- [ ] **[VERIFY]** Linux BETA5 vs Windows 1600 differences. BETA5 uses a plain header (hook is a no-op); other differences unknown. Which versions does the server accept (hello `version` byte = 1 in both)?
- [ ] **[VERIFY]** Handshake status codes 1..4 and the version-mismatch warnings.
- [ ] **[RESEARCH]** Server side: a KDX-compatible server (the library's `Handshake` is already symmetric) - useful for tests and for independent servers.
- [ ] Security review: the protocol is ECB-mode Twofish with a password-hash key, a weakly obfuscated hello and a static shared blob - fine to interoperate with, but a *new* design for modern clients should not copy those choices. Document upgrade path.
- [ ] **[VERIFY]** Replay/ordering: does the server enforce seq monotonicity? We start from a random value like the official client.
- [ ] Legal: the work is for interoperability; do not redistribute Haxial binaries/story text; keep captures free of real credentials (the test vectors use a throwaway account).
