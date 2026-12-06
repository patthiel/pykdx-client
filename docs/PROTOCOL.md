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
| 0xd7 | S->C | reply to 0xd6: `u32 count` + chat entries (below). **Verified live** |
| 0xdd | S->C | `u32 chat_id, u32 user_id` - chat deleted by that user |
| 0xd4 | S->C | invitation to a chat (`ChatInvite`; layout from the code, not seen live) |
| 0xd2 | S->C | notice about a chat (`ChatNotice`; probably a topic change, not seen live) |
| 0xd8 | S->C | reply with the same layout as 0xcb (chat created / joined) |

Chat list entry (`ChatInfo`), padded to 4 bytes: `u32 chat_id, u32 sub_id (0 for public chats), u32 0, u16 0, u16 flags,
u16 user_count, u8 name_len, u8 desc_len, name, description`. Flags: 0x01 private/temporary, 0x02 voice (seen on a
chat named "Voice Chat"). The join request (0xca) is `[chat_id][sub_id]`, copied from the list entry.

Client requests whose layout is known only from the code and not tested: 0xd1 set topic
(`u32 chat_id, u32 0, u16 0, u8 len, u8 0, text`), 0xd3 invite users (`u32 chat_id, ..., u16 count, ..., ids, text`),
0xda ask for editable chat info (`u32 chat_id`, reply 0xdb).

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
