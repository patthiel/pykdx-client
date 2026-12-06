# Progress notes

A snapshot of where the project stands, written at the end of the first working session.  The wire spec is in
[`PROTOCOL.md`](PROTOCOL.md), how the encryption was worked out is in [`CRYPTO.md`](CRYPTO.md), and the open work
is in [`../TODO.md`](../TODO.md).

## How the work was done
1. Captured one client logging in to a server the author runs, then decrypted it offline (handshake and key
   derivation first, then the record framing).
2. Decompiled the Windows 1600 client and the Linux 1620 server in Ghidra to read each message layout.  The server is
   the better reference: it contains a table of message names and a dispatcher that maps every request type to its
   handler.
3. Checked each decoded layout against live traffic on the author's own server (read-only requests, a throwaway or
   guest account) wherever it was safe to do so.  Anything not confirmed live is marked UNVERIFIED in the docs.

## What works (verified live)
| Area | State |
|---|---|
| Handshake, key derivation, Twofish-ECB record layer | done, byte-exact against a real capture |
| Login (account or guest, with or without a nick) | done |
| User list, joins/leaves, status icon, 32x32 user icons | decoded |
| Server info, logo bitmap, welcome text | decoded |
| Chat: join, send, list rooms, user joined/left, topics, invites | decoded; join/send/list verified live |
| File area: list folders and sub-folders | done |
| File download over the transfer connection | done: header decoded, streaming, resume (`download`, `download_to`), zip integrity checked |
| News: list groups, list posts, one post | done |
| Errors (type 1 records, `RequestError`) | partly named |

## Written from the server code, never sent to a live server
Set topic, invite, post/delete news, set status, ping, get my address, the download request flags.  These could change
state on a server, so they were only checked byte-for-byte against the server's parsers.

## Things learned the hard way
* A server rate-limits bursts of handshakes (it stopped answering after roughly 35 in a short time).  Connect one at a
  time with pauses.
* The server sometimes asks for a quote of the shared text at an offset beyond the text we hold (about 1 handshake in
  6; offset 1638 against a 1578-byte text).  The client retries on a fresh connection.  The cause is unknown: the
  server's range comes from a length field that is set by the caller (`FUN_0808529c`), with a default text of
  "All your base are belong to us!" when none is given.
* The message-name table in the server is **not** contiguous in its first block (0x64-0xb6); only anchored names are used.
* KDX times are milliseconds since 1900-01-01 UTC.
* Both programs were built with CodeWarrior (Metrowerks) in the early 2000s: big-endian fields, Pascal strings,
  data/resource forks and type codes are Mac-era conventions.

## Update: downloads
The 0x19d header is fully mapped (`DownloadHeader`), the record reader can stream a record larger than 256 KiB
(`Chunk`), and `KDXClient.download` / `download_to` (with resume) were verified live, including a valid-zip check and a
resumed partial file. `examples/download.py` shows the use.

## Suggested next steps
See the "Next" list at the top of `TODO.md`.
