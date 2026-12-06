# KDX protocol (as reverse engineered)

Status: **client-side, TCP, KDX Client "1600" (Windows) + BETA5 (Linux)**. Everything below is verified against
real captures unless marked *(unverified)*. Authoritative implementation: `src/kdx/`. Open items: `TODO.md`.

## 1. Transport
TCP, default server port **10700** (a separate file-transfer port is configurable and is *not* analysed yet).
Everything is big-endian unless noted. One TCP connection = one session.

## 2. Handshake (both sides send two messages, no round-trip waiting)
```
C -> S  hello_c        S -> C  hello_s
C -> S  auth_c  (44)   S -> C  auth_s  (44)
```
### 2.1 Obfuscation `lcg_xor`
First BE u32 word = seed, sent in the clear. For each following word: `v = (v*2 + 0x4878) mod 2^32` (v starts as the seed),
`word ^= v`. Self-inverse. **Obfuscation only.**

### 2.2 hello (length = (len(name)+0x27) & ~3)
| off | size | field |
|---|---|---|
| 0 | 4 | seed (random) |
| 4 | 8 | magic `%TXP%KDX` |
| 12 | 1 | version = 1 |
| 13 | 1 | role: `0x10` client, `0x20` server |
| 14 | 1 | 0 |
| 15 | 1 | account-name length (<= 31); server sends 0 |
| 16 | 4 | 0 |
| 20 | 2 | 0 |
| 22 | 2 | **blob offset** the peer must quote (random in `[0, len(blob)-0x14]`) |
| 24 | 12 | nonce (3 words; official clients use `rand16<<16 \| 0x03a4`, then random) |
| 36 | n | account name (login name, **sent in clear**), zero padded |

The whole message is run through `lcg_xor`. A peer whose nonce equals ours is rejected (anti-reflection).

### 2.3 Key
256-bit Twofish key = password hash (`crypto.password_key_words`):
`w0..w4 = SHA-1(password)` (little-endian words), `w5 = w0`, `w6 = w1`, `w7 = bswap32(FNV-1(password))`,
FNV-1 = multiply-then-xor, prime `0x01000193`, **seed 1** (not the usual offset basis).
Empty password -> fixed key `eea339da 6ebeaeca 0d4b6b5e ba298eba efbf5532 c4b5a218 90186095 0907d8af`.
Key bytes = the 8 words packed little-endian.

### 2.4 auth (44 bytes, `lcg_xor` applied)
```
[0:20]  Twofish-ECB( SHA1( k0, N0, k1, k2, N1, k3, k4, N2, k5, k6, k7 )[0:16] ) || SHA1(...)[16:20]
        k = key words (LE u32), N0..N2 = the PEER's nonce words as received
[20:40] 20 bytes of the shared blob at the offset the PEER asked for in its hello
[40]    status: 0x10 = OK; 1..4 = error codes (meaning unverified)
[41:44] 0
```
The receiver recomputes with *its own* nonce and compares. The shared **blob** is a static 1578-byte text embedded in the official
client/server binaries (starts "This program including the following story is Copyright ..."). It is copyrighted and is **not**
distributed here; `kdx.blob` extracts it from a binary you own. (If a server is configured without a blob, the reference code falls
back to a 31-byte built-in string *(unverified)*.)

## 3. Record layer (after the handshake, both directions, same key)
```
record = Twofish-ECB( header16 ) || Twofish-ECB( body padded to 16 )
```
Header: four BE u32, each scrambled (KDXClient 1600 `FUN_00401730`; the Linux BETA5 header is plain):
```
w0 = rotl(type, 13)  ^ 0x6e7dfd34
w1 = rotr(flags,  6) ^ 0xe152da04        flags = 0x00010000 for a reply, else 0
w2 = rotl(seq,    7) ^ 0xa95a759b
w3 = rotr(length, 3) ^ 0x06992e25        length of the unpadded body
```
`seq`: per-direction counter starting from a random value; a reply echoes the request's `seq`. Max length 0x40000.
Padding bytes: the LE bytes of `x = seq * 0x41c64e6d + 0x3039 (mod 2^32)` repeated (receivers ignore them).

## 4. Messages (body layouts)
| type | dir | meaning | body |
|---|---|---|---|
| 0x64 | C->S | login / our user entry | a *user entry* (below) |
| 0x65 | S->C | user list | user entries, each padded to 4 bytes; for us the server fills `user_id` and `color_c` (0x1073 and `03ff00` seen) |
| 0x66 / 0x67 | S->C | user updated / joined | one user entry |
| 0x68 | S->C | user left | `u32 user_id, u8 reason` (reason 9 = quiet) |
| 0x6a | S->C | server logo | indexed-colour bitmap, see below (152x40, 8 bpp, 256 colours seen) |
| 0x6b | S->C | server banner | 4 zero bytes + text (welcome / MOTD, often ASCII art) |
| 0x69 | S->C | server info | version u16 @0x28 (1620 seen), proto u16 @0x46 (=2), then name / tagline / host:port strings |
| 0x6a | S->C | image | JPEG data (server logo?) |
| 0x6b | S->C | text | ASCII banner / welcome text (~11.7 KB seen) |
| 0xca | C->S | join/get chat | `[chat_id u32][0 u32]` |
| 0xcb | S->C | reply to 0xca | chat info, ends with the chat name (`Tavern`) |
| 0xcf | C->S | send chat | `[chat_id][0][0]` + text |
| 0xd0 | S->C | chat message | `[chat_id][sender_id][0]` + text |
| 0x12c | C->S | send private message | `[user_id][0][0][0]` + text |
| 0x12d | S->C | private message | `[user_id][0][0][0]` + text *(sender vs recipient unverified)* |

## 5. Not covered
File transfers (separate connection/port, optional unencrypted file data), voice chat, trackers, DCC, server administration,
news. See `TODO.md`.


## User entry (0x64, 0x65, 0x66, 0x67)

Decoded statically from KDXClient 1600 and verified by byte-exact repacking of a real capture
(`tests/test_userentry.py`). All integers big-endian.

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0x00 | u32 | user_id | client sends 0 |
| 0x04 | u8 | state | 0x06 sent by the test client; 2 = departed |
| 0x05 | 5 | reserved | zero |
| 0x0a | u16 | icon_id | 0x296a in the capture, purpose unverified |
| 0x0c | u16 | icon_len | length of the icon blob |
| 0x0e | 3 | color_a | 000000 |
| 0x11 | 3 | color_b | 7923d0 (user-chosen) |
| 0x14 | 3 | color_c | client 000000, server returns 03ff00 (class colour or access mask?) |
| 0x17 | u8 | flags | 0x04 set; the `/`-command code toggles bit 0x04 and tests 0x02 |
| 0x18 | u8 | extra_len | 0 in the capture |
| 0x19 | u8 | nick_len | max 63 |
| 0x1a | u8 | status_len | max 127 |
| 0x1b | u8 | reserved | |
| 0x1c | icon_len | icon | user icon, format below (1794 bytes in the capture) |
| | extra_len | extra | unknown |
| | nick_len | nick | |
| | status_len | status text | |

`state`, `flags`, the three colour triplets and the icon are *named from how the client stores them*; their
exact semantics still need captures with varied settings (see TODO.md).


## Server logo bitmap (0x6a)
Decoded from `FUN_00437930`; the record length matches the computed size exactly (776 + 152x40 = 6856) and the decoded
picture is the server's logo, which confirms the RGB palette order. Implemented in `kdx.image` (`Bitmap.parse`, `to_png`).

| Offset | Field |
|---|---|
| 0 | version (1) |
| 1, 2 | width, height (u8 each) |
| 3 | bits per pixel: 8 or 4 |
| 4 | unknown (0) |
| 5 | palette size - 1 |
| 6 | palette, 3 bytes (R,G,B) per entry |
| `(n-1 + 10 + 2n) & ~3` | pixel rows, top to bottom; 8 bpp: stride = width rounded up to 4; 4 bpp: stride = (width rounded up to 8)/2 |

## Chat room messages (decoded from `FUN_0042e460` and friends)
| Type | Dir | Layout |
|---|---|---|
| 0xca | C->S | `u32 chat_id, u32 0` - join |
| 0xcb | S->C | reply to join: `ChatJoinReply` (u64 time, chat_id, flags, member ids, name, topic-line strings) |
| 0xcd | S->C | `u32 chat_id, u32 user_id, u32 flags` - user joined (flag bit 0 = quiet) |
| 0xce | S->C | `u32 chat_id, u32 user_id, u8 reason` - user left (9 = quiet) |
| 0xcf | C->S | `u32 chat_id, u32 0, u32 flags, text` - flag 0x10000 = action/emote |
| 0xd0 | S->C | `u32 chat_id, u32 sender_id, u32 flags, text` |

| 0xcc | C->S | `u32 chat_id` - leave a chat |
| 0xd6 | C->S | empty - list chats |
| 0x01 | S->C | error | `u32 code, u32 request_type, 16 bytes ?`; seen: 0x1000a malformed request, 0x30068 folder not found |
| 0x190 | C->S | list folder | path (below); empty body = root |
| 0x191 | S->C | folder listing | `u32 count` + file entries (below). **Verified live** |
| 0x25d | C->S | list newsgroups | empty |
| 0x25e | S->C | newsgroup list | `u32 count` + group entries. **Verified live** |
| 0x25f | C->S | list posts | `u32 group_id` |
| 0x260 | S->C | posts of a group | `u32 group_id, u32 flags, u32 ?, u32 count` + posts. **Verified live** |
| 0x262 | S->C | a post was added | one post entry (layout from the code) |
| 0xd7 | S->C | reply to 0xd6: `u32 count` + chat entries (below). **Verified live** |
| 0xdd | S->C | `u32 chat_id, u32 user_id` - chat deleted by that user |
| 0xd3 | C->S | invite users: `u32 chat_id, u32 0, u16 count, u16 0, u16 0, u8 0, u8 msg_len, count*u32 user ids, message` (server code) |
| 0xd4 | S->C | invitation: `u32 chat_id, u32 sub_id, u32 inviter_id, .., u16 count @0xe, u16 flags @0x10, u8 msg/name/topic lens @0x18-0x1a, strings @0x1c` (server code) |
| 0xd1 | C->S | set topic: `u32 chat_id, u32 0, u16 0, u8 len, u8 0, topic` (server keeps 127 bytes; needs a permission bit) |
| 0xd2 | S->C | topic changed: `u64 time, u32 chat_id, u32 user_id, u64 0, u8 topic_len, u8 nick_len, u16 0, topic, nick` (server code) |
| 0xd8 | S->C | reply with the same layout as 0xcb (chat created / joined) |

Chat list entry (`ChatInfo`), padded to 4 bytes: `u32 chat_id, u32 sub_id (0 for public chats), u32 0, u16 0, u16 flags,
u16 user_count, u8 name_len, u8 desc_len, name, description`. Flags: 0x01 private/temporary, 0x02 voice (seen on a
chat named "Voice Chat"). The join request (0xca) is `[chat_id][sub_id]`, copied from the list entry.

0xda asks for editable chat info (`u32 chat_id`, reply 0xdb).

Identified but **not yet decoded**: 0xd5, 0xdb, 0xdf, 0xde (client's answer to a voice join), and many others in the
dispatcher (0x6c-0x76 user actions, 0x8c-0x9a, 0xaa-0xaf, 0xb4-0xb7, 0x190-0x1a7 and 0x1f6-0x226 file/news areas?,
0x25b-0x266, 0x2bc-0x2c8, 0x320-0x324, 0x384-0x389, 0x3e8-0x3eb, 0x44d-0x453, 0x1068-0x1069).

## User icon (the `icon` field of a user entry)
Decoded from `FUN_00402c50` and checked by rendering the captured icon (a clean 32x32 picture). `kdx.image.parse_icon`.

| Offset | Field |
|---|---|
| 0 | format 1..4: 1-2 = 4 bits per pixel, 3-4 = 8 bits per pixel (the capture uses 3) |
| 1 | palette size - 1 |
| 2 | palette, 3 bytes (R,G,B) per entry |
| after palette | 32x32 pixels, rows top to bottom, unpadded: 8 bpp = 1024 bytes, 4 bpp = 512 bytes (nibble order assumed) |

1794 = 2 + 768 + 1024. Unknown: how formats 1 and 2 (and 3 and 4) differ, and whether a palette index is transparent.

## Times
64-bit big-endian, **milliseconds since 1900-01-01 UTC** (inferred: a news post from 2008 decodes to Feb 2008 and recent
activity to 2025-2026, while 1904 or 1970 give impossible dates). `kdx.messages.to_datetime`.

## File area (0x190 / 0x191)
Request path: `[u16 count]` then per component `[u16 0][u8 len][name]`; an empty body lists the root. Entries are
addressed by *name path*, there are no ids. Reply entry (`FileEntry`, padded to 4):

| Offset | Field |
|---|---|
| 0x00 | u64 size (4096 for folders) |
| 0x08 | u64 modified (shown by the client) |
| 0x10 | u64 second time (probably created) |
| 0x18 | u64 zero |
| 0x20 | u32 flags: low byte 0x02 folder, 0x01 file, 0x40 alias; 0x01000000 on upload folders |
| 0x2e | u16 item count (0xffff unknown) |
| 0x30 | u16 icon id (0x35 upload folder, 0x2c drop box) |
| 0x34 | u8 kind: 3 folder, 4 drop box, 16 text, 61 zip seen |
| 0x35, 0x36, 0x37 | u8 lengths: name, type text, comment (the last two were empty) |
| 0x38 | name, type text, comment |

Folder names carry markers such as `[UL]` (upload) and `[DB,user]` (drop box) as part of the name. Downloading and
uploading use a separate transfer connection and are not decoded yet.

## News (0x25d..0x262)
Newsgroup entry (`NewsGroup`): `u64 time, u32 group_id, u32 0, u16 flags, u16 0, u16 0, u8 name_len, u8 desc_len,
name, description` (flags 6, 3, 1, 2 seen as a guest). Post (`NewsPost`): `u64 time, u32 group_id, u32 post_id, u32 0, u32 0,
u16 text_len, u16 0, u8 author_len, u8 len2 (empty), u8 subject_len, u8 0, author, str2, subject, text`, padded to 4.
Replies are ordinary posts titled `re: ...`; no parent id was seen.

Account management (0x1f6-0x227: passwords, classes, guest) is a separate group and is **not** decoded or exercised.

## Message names (from the server binary)
The 1620 Linux server contains a table of 164 message names. Numbering is sequential inside blocks that start at
0xc8, 0x12c, 0x190, 0x1f6, 0x258, 0x320, 0x384, 0x3e8 and 0x44c; the first block (0x64-0xb6) has gaps, so only names
anchored to a type in the server's dispatcher are listed. 34+ types already decoded from the client and live
traffic all match (see `kdx.names.MESSAGE_NAMES`, `kdx.names.name_of`). Highlights:

| Block | Contents |
|---|---|
| 0x64.. | Set Identity (our user entry), User List/Changed/Joined/Departed, Server Info/Icon/Greeting, Ping 0x6c / Pong 0x6d, Set Mini User Icon 0x6e (status change), Mini User Icon Changed 0x6f. **Not contiguous after 0x6f**: Get/Extra Server Info 0x71/0x72, Get My Address / Your Address 0x73/0x74, Disconnect User/Message 0x96/0x97, Get/User Info 0x98/0x99, Send/Rcv Broadcast 0x9a/0x9b, Get/Set Server Settings 0xaa-0xad, Shutdown 0xae, Upgrade 0xaf, Connection Monitor 0xb4.. |
| 0xc8.. | Create Private Chat 0xc8, Delete Chat 0xc9, Join 0xca, Window Info 0xcb, Leave 0xcc, user joined/departed 0xcd/0xce, chat text 0xcf/0xd0, Set Topic 0xd1, Topic Changed 0xd2, Invite 0xd3, Invitation 0xd4, Get/Chat List 0xd6/0xd7, Create Chat 0xd9, Get/Chat Info 0xda/0xdb, Set Chat 0xdc, Chat Deleted 0xdd, DCC addresses 0xde/0xdf |
| 0x12c.. | Send Private Message, Incoming Private Message |
| 0x190.. | File area: list, create folder/alias, delete, trash, rename, move, copy, info, download (3 phases), upload (4 phases), speed limit, volume info, catalog, search |
| 0x1f6.. | Account classes and accounts (get/set/create/delete/list), change own password |
| 0x258.. | Newsgroups: create/delete/get/info/set/list (0x258-0x25e), messages list 0x25f/0x260, one message 0x261/0x262, post 0x263, delete 0x264, pushed posted/deleted 0x265/0x266 |
| 0x320.. | Process monitor (admin) |
| 0x384.. | Remote view display (admin) |
| 0x3e8.. | Voice chat: start, format, data |
| 0x44c.. | Folder access rules |

Because the server has to *produce* every message the client consumes and vice versa, its code is the best reference for
the layouts still marked unverified (e.g. 0xd2, 0xd4, 0xd1, 0xd3, news post, transfers).

## Layouts confirmed from the server binary (not yet sent to a live server)
The server's parsers/builders were read in Ghidra (1620 Linux build). Writes are implemented in the library but were
**not** tested live (they would change the author's server).

| Type | Layout |
|---|---|
| 0x261 C->S | `u32 group_id, u32 post_id`; reply 0x262 = one news post. Needs the read bit |
| 0x263 C->S | post: `u32 group_id, u32 0, u32 0, u16 text_len (<=16384) @0xc, u8 subject_len (<=128) @0xe, u8 0, subject, text`; the server adds author, time and post id; needs the post bit |
| 0x264 C->S | delete: `u32 group_id, u32 post_id` (own last post, or admin) |
| 0x265 / 0x266 S->C | post added / deleted: `u32 group_id, u32 post_id, u32 post_count` - ids only, fetch the post with 0x261 |
| post `str2` | the poster's account name as stored by the server (empty in every post seen) |

## Error codes
The server throws a numeric code (type-1 record). Counts in the 1620 server, with names inferred from where they are used:
0x10002 bad or too-short request (171), 0x10014 permission denied (90), 0x10019 (57, unknown), 0x1000a malformed field (43),
0x1000c not found - chat, newsgroup or post (25), 0x10001 (11), 0x1000d (8), 0x10003 (8), 0x30073/0x30074/0x30076,
0x40074, 0x1001e, 0x640001/3/5 (rare). `kdx.messages.ERROR_NAMES`.


## Transfer connections (file download/upload)
The official client does not move files over the main connection. It opens a **second connection** with the same
handshake, but:

* the account name field is 5 bytes: `00` + the *session token* (4 bytes, `ServerInfo.session`, bytes 0x24-0x27 of the 0x69 body);
* the Twofish key is the **server key** itself (the first 32 bytes of the 0x69 body) instead of a password-derived key
  (`ServerInfo.server_key`; words are the key read as 8 little-endian u32);
* the port is `ServerInfo.file_port` (bytes 0x20-0x23; 0 = the main port). A server can use any port here.

Verified live: connecting this way works and a folder listing (0x190) over it returned the same entries as on the main
connection. The server dispatches a restricted set on such connections: 0x190, 0x192, 0x19c (download), 0x19f (upload) and
the view-display messages 0x384/0x388/0x389. `KDXClient.open_transfer()` does the handshake.

Download (0x19c, `DownloadRequest`, flag byte 0): **verified live** with files of 1 KiB, 5.5 KiB and 100 KiB (the tail of a
10 MB file), and a downloaded zip passed an integrity test.

1. Client sends 0x19c with a start offset and the path. The server rounds the offset **down to a multiple of 4096**.
2. Server replies 0x19d (`DownloadHeader`: full size, resource-fork size, modified/created times, name, a MIME-style
   type, comment).
3. Server sends the data as **one 0x19e record** whose length is the whole remaining file (so `start = size - length`),
   followed by an **empty 0x19e record** that marks the end. A multi-megabyte file is therefore a single multi-megabyte
   record: `RecordReader(stream_types={0x19e})` delivers it as `Chunk`s instead of buffering it.
4. Resume = request a later offset and append at the returned start. The flag byte at 0x17: 0 works for a guest; 1 (the
   official client's default) needs an extra access bit (0x40) and was refused with 0x10014.

API: `KDXClient.download(path, offset)`, `download_to(path, local, resume=True, progress=...)`, `download_stream()`.

## User actions (decoded from the server)
| Type | Layout |
|---|---|
| 0x6c C->S | Ping, empty; the server answers 0x6d (Pong) |
| 0x6e C->S | set status icon: first byte = new state (`UserEntry.state`); server pushes 0x6f `u32 user_id, u32 state` |
| 0x73 C->S | Get My Address, empty; reply 0x74 = length-prefixed address string |
| 0x71 C->S | needs access bit 0x04 at +0x4b: reply 0x72 = 0x30-byte header (start time, now, uptime seconds, ...) + a length-prefixed string |
| 0x96-0x9b | Disconnect User (admin) / Disconnect Message; Get User Info / User Info; Send / Receive Broadcast |
| 0xaa-0xaf | admin: Get/Set Server Settings (the body is the server's settings file, `KDXServer.stg`), Shutdown Server (body: `u16` mode (1-7) + message; the server broadcasts the message with 0x97 and exits after 5 s), Upgrade Server Software |
| 0xb4, 0xb6 | Connection Monitor open/close (admin; reply 0xb5 lists connections) |

The admin messages are documented from the server code only. They can shut down or reconfigure a server and must never
be sent to a server you do not run.

## Known quirks
* **Blob offset beyond the text**: roughly one handshake in six, a 1620 server asked for a quote at an offset past the
  end of the 1578-byte shared text (1638 seen). `BlobOffsetError`; the client retries. Cause unknown (the server derives
  the range from a caller-supplied length).
* **Rate limiting**: bursts of handshakes get the connection refused or closed before the hello.
