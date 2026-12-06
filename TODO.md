# TODO

Legend: **[BLOCKER]** stops a useful client · **[VERIFY]** modelled but not confirmed · **[RESEARCH]** unknown territory.
Evidence so far: 3 captures of a KDX 1600 client, live read-only checks against one 1620 server, and the 1620 Linux server binary. See `docs/PROGRESS.md`.

## Next (suggested order)
1. ~~Downloads end to end~~ **done** (`download`, `download_to` with resume, streaming of big records). Left: test a
   multi-megabyte file end to end (only the last 100 KiB of a 10 MB file was fetched), the resource fork, what flag 1 /
   access bit 0x40 mean, the unknown u32 = 1 at offset 0x30 of the header, queueing and speed limits (0x1a3).
2. **Uploads** (0x19f..0x1a2, queue and resume) - read the server handler `FUN_08051750`.
3. **Handshake quirk**: find why the server asks for blob offsets beyond the text (see `docs/PROGRESS.md`); the client
   currently retries. Look at the callers that pass the story pointer and length to `FUN_0808529c` (0x08052c8a).
4. **Roster and events**: keep a user list in `KDXClient` from 0x65-0x68/0x6f, expose chat/news pushes as async
   iterators, add keepalive pings.
5. **File operations**: create folder, delete, rename, move, copy, info/comments (0x192-0x19b), volume info (0x1a6).
6. **Accounts and admin** (0x1f6-0x226, 0x96-0xb6): read-only decoding only unless pointed at a server you run.
7. **Voice chat** (0x3e8-0x3eb) and DCC addresses (0xde/0xdf) - first find out whether audio is UDP.
8. **Trackers** (names around 0x2bc, unconfirmed), news group admin (0x258-0x25c), error code table (0x10019, 0x3xxxx).
9. Packaging: PyPI release as `pykdx-client`, CI on Python 3.9-3.13, a small Textual or Tk example UI, refresh
   `docs/writeup.html` (it describes the earlier state of the project).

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
- [x] 0x69 @0x00 = server key, @0x20 = file-transfer port, @0x24 = session token (see PROTOCOL.md, transfer connections).
- [ ] **[VERIFY]** Does the server enforce the nonce pattern (`...03a4` low word)? We copy it to be safe.
- [x] Empty password (built-in key) works live: guest login with empty account + password is accepted on the test server; it keeps the nick we send (`KDXClient(nick=...)`).
- [x] Guest login verified on the author's server (may be a server setting).

## Step 2 - Decode server data   **[RESEARCH]**
- [x] 0x69 (131 B) = server info (name, tagline, host:port, version 1620 here): `ServerInfo`. Unknown: first 32 bytes, two u32s.
- [x] 0x6a = server logo (indexed bitmap, not JPEG), 0x6b = welcome text; neither is acknowledged (`kdx.image`, `ServerLogo`, `ServerBanner`).
- [x] User list: 0x65 (list), 0x66 (update), 0x67 (join), 0x68 (leave) - see `UserEntry`, `UserUpdate`, `UserLeft`. Still to do: track them in `KDXClient` and expose a roster.
- [x] Chat join reply, user joined/left a room, chat/emote flag (0xcb/0xcd/0xce/0xcf/0xd0).
- [x] Chat list (0xd6/0xd7, live-verified), deleted chat (0xdd), `KDXClient.list_chats()` / `leave_chat()`.
- [x] 0xd1/0xd2/0xd3/0xd4 layouts confirmed from the server's code (not live-tested: they change state or need a second user).
- [ ] Decode 0xd5, 0xdb, 0xdf, 0xd8 and the create/edit-chat requests; what the voice-chat flag (0x02) implies (UDP audio?).
- [x] User icon decoded (32x32 palette image, `UserEntry.icon_bitmap()`); open: formats 1/2/4 never seen, nibble order of 4 bpp, transparency.
- [ ] Unit of the u64 time in 0xcb (0x3a3676a310e is not a Unix-ms timestamp).
- [ ] **[VERIFY]** Chat event field 3 (`unknown`) and the two zero fields in `ChatSend` - capture with two users, whispers, actions, emotes.
- [ ] **[VERIFY]** Private messages: is `user_id` in 0x12d the sender or the recipient? Needs two accounts online.
- [ ] **[VERIFY]** Text encoding (latin-1 vs UTF-8 vs code page) and maximum message length; control characters.
- [x] File area listing and sub-folders (`list_files`, live-verified); error replies (`RequestError`).
- [x] Transfer connection handshake (live-verified: connect + list).
- [x] Download data flow (0x19c -> 0x19d -> 0x19e stream), resume and a streaming record reader: live-verified.
- [ ] Then upload (0x19f..0x1a2), file info/comments (0x199/0x19a/0x19b), create/delete/rename/move/copy (0x192-0x198), volume info (0x1a6).
- [x] News: list groups, list posts (live-verified), pushed posts (0x262, from code).
- [x] News posting/deleting/fetch-one layouts confirmed from the server code; `post_news`, `delete_post`, `get_post` untested live.
- [ ] News: create/edit/delete newsgroups (0x258-0x25c), group flag meaning, read/unread tracking.
- [ ] Trackers, voice chat (UDP?), DCC (client-to-client `kdxclient:`/`kdxdcc:` URLs), server admin/account management (0x1f6-0x227).
- [ ] Meaning of error codes (0x1000a malformed, 0x30068 not found) and the 16 trailing bytes of 0x01 errors.
- [x] Keepalive: Ping 0x6c / Pong 0x6d (`KDXClient.ping()`, untested live). Open: required interval (the server updates a last-seen time on every record except 0x6c).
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
- [x] Server dispatcher found (`FUN_0804fdac` in the 1620 server maps request type -> handler); chat topic/invite and news post/delete read.
- [x] Server user actions read (ping, state, address, admin 0x96-0xb6).
- [ ] Still to read in the server: upload and the 0x19e data/chunk handling, create/delete/rename (0x192-0x198), accounts (0x1f6-0x226), the unnamed 0x70 handler, error codes 0x10019 and the 0x3xxxx range.
- [ ] Rate limiting: after ~35 handshakes in a short time the author's server stopped answering (connection refused). Document the limits and add polite backoff to the client.
- [ ] Confirm the first block's numbering above 0x70 and the tracker block base (0x2bc?).

## Cross-cutting
- [ ] **[VERIFY]** Linux BETA5 vs Windows 1600 differences. BETA5 uses a plain header (hook is a no-op); other differences unknown. Which versions does the server accept (hello `version` byte = 1 in both)?
- [ ] **[VERIFY]** Handshake status codes 1..4 and the version-mismatch warnings.
- [ ] **[RESEARCH]** Server side: a KDX-compatible server (the library's `Handshake` is already symmetric) - useful for tests and for independent servers.
- [ ] Security review: the protocol is ECB-mode Twofish with a password-hash key, a weakly obfuscated hello and a static shared blob - fine to interoperate with, but a *new* design for modern clients should not copy those choices. Document upgrade path.
- [ ] **[VERIFY]** Replay/ordering: does the server enforce seq monotonicity? We start from a random value like the official client.
- [ ] Legal: the work is for interoperability; do not redistribute Haxial binaries/story text; keep captures free of real credentials (the test vectors use a throwaway account).
