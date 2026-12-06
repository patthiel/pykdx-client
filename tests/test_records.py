import struct

from kdx.crypto import BlockCipher, password_key
from kdx.records import REPLY_FLAG, Header, RecordReader, RecordWriter, scramble_header, unscramble_header


def test_header_roundtrip():
    for h in (Header(0xCF, 0, 0xA9483F69, 16), Header(0xCB, REPLY_FLAG, 1, 46), Header(0x6B, 0, 0xFFFFFFFF, 0x3FFFF)):
        assert unscramble_header(scramble_header(h)) == h


def test_captured_records_decode(vectors):
    cipher = BlockCipher(password_key(vectors["password"]))
    assert vectors["records"], "no vectors"
    for r in vectors["records"]:
        recs = list(RecordReader(cipher).feed(bytes.fromhex(r["wire"])))
        assert len(recs) == 1
        rec = recs[0]
        assert (rec.type, rec.header.flags, rec.seq) == (r["type"], r["flags"], r["seq"])
        assert rec.body.hex() == r["body"]


def test_captured_client_records_reproduce_byte_exact(vectors):
    """Re-encoding what the official client sent gives identical bytes (header scramble + padding + ECB)."""
    cipher = BlockCipher(password_key(vectors["password"]))
    n = 0
    for r in vectors["records"]:
        if r["dir"] != "C->S":
            continue
        w = RecordWriter(cipher, start_seq=r["seq"] - 1)
        seq, wire = w.pack(r["type"], bytes.fromhex(r["body"]), reply_to=None)
        assert seq == r["seq"]
        assert wire.hex() == r["wire"]
        n += 1
    assert n >= 4


def test_streaming_reader_handles_arbitrary_chunking(vectors):
    cipher = BlockCipher(password_key(vectors["password"]))
    stream = b"".join(bytes.fromhex(r["wire"]) for r in vectors["records"] if r["dir"] == "C->S")
    rd = RecordReader(cipher)
    got = []
    for i in range(0, len(stream), 7):  # awkward chunk size
        got += list(rd.feed(stream[i:i + 7]))
    assert [g.type for g in got] == [r["type"] for r in vectors["records"] if r["dir"] == "C->S"]


def test_reply_flag_and_seq_echo():
    cipher = BlockCipher(bytes(32))
    w = RecordWriter(cipher, start_seq=5)
    seq, wire = w.pack(0xCB, b"x", reply_to=77)
    rec = next(iter(RecordReader(cipher).feed(wire)))
    assert rec.header.is_reply and rec.seq == 77 == seq


def test_streamed_record_larger_than_max():
    import os
    import pytest
    from kdx.records import RecordError
    from kdx.records import Chunk, MAX_RECORD, RecordReader, RecordWriter
    from kdx.crypto import BlockCipher
    cipher = BlockCipher(os.urandom(32))
    big = os.urandom(MAX_RECORD + 1000)
    # the writer refuses such a body, so build the record by hand
    from kdx.records import Header, scramble_header
    hdr = scramble_header(Header(0x19E, 0x10000, 7, len(big)))
    pad = bytes(-len(big) % 16)
    wire = cipher.encrypt(hdr + big + pad)
    wire += RecordWriter(cipher, 1).pack(0x19E, b"")[1]          # empty terminator record
    rd = RecordReader(cipher, stream_types={0x19E})
    got, lasts = b"", []
    for i in range(0, len(wire), 1000):                           # feed in odd-sized pieces
        for ev in rd.feed(wire[i:i + 1000]):
            assert isinstance(ev, Chunk)
            got += ev.data
            lasts.append(ev.last)
    assert got == big and lasts[-1] is True and lasts.count(True) == 2
    with pytest.raises(RecordError):
        list(RecordReader(cipher).feed(wire))                     # without streaming it is rejected
