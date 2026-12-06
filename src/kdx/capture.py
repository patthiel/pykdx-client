"""Offline pcap decoder (needs ``tshark`` on PATH and the connection's TCP handshake in the capture).

    python -m kdx.capture capture.pcap PASSWORD [--blob story.bin] [--port 10700] [--dump-profile out.bin]

Prints every record of every complete KDX connection found.  With *--blob* the
handshake auth messages are verified too.  Useful for protocol research and for
extracting a ``profile`` blob for :class:`kdx.KDXClient`.
"""
from __future__ import annotations

import argparse
import collections
import subprocess
import sys

from . import messages as m
from .crypto import BlockCipher, password_key, password_key_words
from .handshake import AUTH_LEN, Hello, check_auth
from .records import RecordReader


def _segments(pcap: str, port: int):
    out = subprocess.run(
        ["tshark", "-r", pcap, "-Y", "tcp.len>0", "-T", "fields", "-e", "tcp.srcport", "-e", "tcp.dstport",
         "-e", "tcp.seq_raw", "-e", "tcp.payload"], capture_output=True, text=True, check=True).stdout
    conns: dict = collections.OrderedDict()
    for line in out.strip().split("\n"):
        if not line:
            continue
        sp, dp, seq, payload = line.split("\t")
        sp, dp = int(sp), int(dp)
        c2s = dp == port
        conns.setdefault(sp if c2s else dp, {"c2s": {}, "s2c": {}})["c2s" if c2s else "s2c"][int(seq)] = bytes.fromhex(payload)
    return conns


def _assemble(segs: dict[int, bytes]) -> bytes:
    out, first = b"", None
    for seq in sorted(segs):
        data = segs[seq]
        first = seq if first is None else first
        off = seq - first
        if off < len(out):
            data = data[len(out) - off:]
        out += data
    return out


def decode(pcap: str, password: str, *, port: int = 10700, blob: bytes | None = None):
    """Yield ``(client_port, account, direction, Record)`` for each complete connection."""
    key_words = password_key_words(password)
    cipher = BlockCipher(password_key(password))
    for cport, d in _segments(pcap, port).items():
        c2s, s2c = _assemble(d["c2s"]), _assemble(d["s2c"])
        if len(c2s) < 16 or len(s2c) < 16:
            continue
        c_len, s_len = Hello.peek_length(c2s[:16]), Hello.peek_length(s2c[:16])
        try:
            c_hello, s_hello = Hello.parse(c2s[:c_len]), Hello.parse(s2c[:s_len])
        except Exception:
            continue  # connection already open when the capture started
        c_auth = c2s[c_len:c_len + AUTH_LEN]
        s_auth = s2c[s_len:s_len + AUTH_LEN]
        if blob:
            check_auth(s_auth, key_words, cipher, c_hello.nonce, blob, c_hello.blob_offset)
            check_auth(c_auth, key_words, cipher, s_hello.nonce, blob, s_hello.blob_offset)
        for direction, data, skip in (("C->S", c2s, c_len + AUTH_LEN), ("S->C", s2c, s_len + AUTH_LEN)):
            for rec in RecordReader(cipher).feed(data[skip:]):
                yield cport, c_hello.name.decode("latin-1"), direction, rec


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap")
    ap.add_argument("password")
    ap.add_argument("--port", type=int, default=10700)
    ap.add_argument("--blob", help="story blob file (enables handshake verification)")
    ap.add_argument("--dump-profile", metavar="FILE", help="write the client's first (0x64) record body to FILE")
    a = ap.parse_args(argv)
    blob = open(a.blob, "rb").read() if a.blob else None
    last = None
    for cport, account, direction, rec in decode(a.pcap, a.password, port=a.port, blob=blob):
        if last != cport:
            print(f"== client port {cport} account={account!r}")
            last = cport
        txt = "".join(chr(c) if 32 <= c < 127 else "." for c in rec.body[:60])
        print(f" {direction} type={rec.type:#05x} {'REPLY' if rec.header.is_reply else '     '} "
              f"seq={rec.seq:#010x} len={len(rec.body):5d} {txt}")
        if a.dump_profile and direction == "C->S" and rec.type == m.T_LOGIN:
            open(a.dump_profile, "wb").write(rec.body)
            print(f"   (profile written to {a.dump_profile})")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
