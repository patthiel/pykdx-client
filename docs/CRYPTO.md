# How the KDX encryption was worked out

**Short version: Twofish was never "cracked".** Twofish-256 is a sound cipher and nothing here attacks it.
What we recovered is *how KDX uses it*: how the key is derived from the password, how the handshake proves
knowledge of that key, and how records are framed. All of that is readable in the client binary, so the work
was reverse engineering, then checking the result against real traffic.

Because the key comes from the account password, anyone who knows a password can decrypt that account's
traffic. Passive eavesdroppers without the password cannot.

## 1. Pick a target and capture traffic
- The Windows 1600 client (PE32) was the best static target; the Linux BETA5 `.lexe` (ELF) served as a cross-reference
  because comparing two builds of the same protocol separates real protocol from compiler noise.
- Packet captures of one throwaway account logging in, chatting and messaging itself gave known plaintext
  ("testing!") to look for. Capture 3 was a single clean connection, which made everything repeatable.

## 2. Identify the layers from the wire
- The first bytes of each side were not encrypted but looked random. They carried `%TXP%KDX` after un-obfuscating,
  which showed a cheap reversible step on the hello (a 32-bit LCG-style XOR keyed by the first word, sent in clear).
- After the hello/auth exchange all data was a multiple of 16 bytes and identical plaintext blocks produced identical
  ciphertext blocks - the signature of a 128-bit block cipher in **ECB** mode.

## 3. Static analysis in Ghidra (headless)
- Searched the binary for cipher constants. Twofish has distinctive tables (the q0/q1 permutations, the MDS matrix and
  the 0x69 / 0x14d reduction polynomials), so finding them identified Twofish and the key-schedule function
  (`FUN_0047e5b0` is the block encrypt in the Windows build). SHA-1 was found the same way (`0x4a8a10`).
- Walked **callers** of the send/receive functions (`FUN_0046ead0`, `FUN_0046e860`, `FUN_0046f050`) and the
  handshake driver. This showed what feeds the cipher key and the order of the handshake messages.

## 4. Recover the key derivation
The password never goes on the wire. The client builds a 256-bit key as eight 32-bit words:

| Words | Value |
|---|---|
| w0..w4 | SHA-1(password), as little-endian words |
| w5, w6 | w0, w1 |
| w7 | byte-swapped FNV-1 of the password (prime 0x01000193, seed **1**, not the standard basis) |

An empty password uses a fixed built-in key. Both are in `src/kdx/crypto.py`.
The check that proved it: derive the key, decrypt the first record of the capture, and see whether the result is
structured. Wrong key gives noise; right key gives a plausible length and type. (The FNV seed was the hardest bit - a
seed of 0 or the standard offset basis produced no valid decryptions.)

## 5. The handshake proof
Each side sends a hello with a nonce and a random offset into a **shared static text blob** (the copyrighted
"story" compiled into the client), then an auth message containing

1. `Twofish(SHA-1(key words interleaved with the peer's nonce))` - proves the password, and
2. 20 bytes of the blob at the offset the *peer* chose - proves it is a genuine KDX client.

The blob is not shipped here; users extract it from a client they own (`python -m kdx.blob`).
This was verified by reproducing the real auth message byte for byte from the capture (`tests/test_handshake.py`).

## 6. The record header
Decrypting the first block of a record gave garbage in the Windows build but a clean header in the Linux build. The
Windows constructor stores a hook pointer (`FUN_00401730`) that is applied to every header: four words, each rotated
by a different amount and XORed with a constant (see `records.py`). Finding and inverting that hook was the last
missing piece of the framing.

## 7. Making it testable without the vendor tools
- A pure-Python Twofish (`_twofish.py`) keeps the library dependency-free. It passes the three official
  known-answer vectors and matched the C `twofish` package on 600 random key/block pairs.
- The test-suite replays the real handshake and records byte for byte, and also runs a client against an in-process
  server built from the same code. Finally the library was run against a real server on the author's own account.

## 8. What this means for security
KDX's design is dated: ECB mode (equal plaintext blocks are visible), a key that is a fast hash of the password (offline
guessing is cheap if the handshake is captured), a trivially reversible hello and a static shared blob. It is fine to
interoperate with, but a new design should not copy these choices.
