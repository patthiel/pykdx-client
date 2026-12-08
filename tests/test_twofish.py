import os
import random

import pytest

from kdx._twofish import Twofish

# Official Twofish known-answer tests (zero key, zero plaintext), from the AES submission.
KATS = {
    16: "9f589f5cf6122c32b6bfec2f2ae8c35a",
    24: "efa71f788965bd4453f860178fc19101",
    32: "57ff739d4dc92c1bd7fc01700cc8216f",
}


@pytest.mark.parametrize("klen,expected", KATS.items())
def test_official_kat(klen, expected):
    tf = Twofish(bytes(klen))
    ct = tf.encrypt(bytes(16))
    assert ct.hex() == expected
    assert tf.decrypt(ct) == bytes(16)


def test_roundtrip_random():
    rnd = random.Random(1234)
    for klen in (16, 24, 32):
        tf = Twofish(bytes(rnd.getrandbits(8) for _ in range(klen)))
        for _ in range(20):
            pt = bytes(rnd.getrandbits(8) for _ in range(16))
            assert tf.decrypt(tf.encrypt(pt)) == pt


def test_matches_c_twofish_package_if_installed():
    c = pytest.importorskip("twofish", reason="optional cross-check against the C package")
    rnd = random.Random(99)
    for klen in (16, 24, 32):
        key = bytes(rnd.getrandbits(8) for _ in range(klen))
        a, b = Twofish(key), c.Twofish(key)
        for _ in range(50):
            pt = bytes(rnd.getrandbits(8) for _ in range(16))
            assert a.encrypt(pt) == b.encrypt(pt)
            assert a.decrypt(pt) == b.decrypt(pt)


def test_all_backends_agree():
    """Every backend that can be loaded must match the reference implementation block for block."""
    import os

    import pytest
    from kdx._backends import BACKENDS
    from kdx._twofish import Twofish

    tested = []
    for round_ in range(3):
        key = os.urandom(32)
        data = os.urandom(16 * (1, 7, 5000)[round_])       # 5000 blocks crosses the numpy slice size
        ref = Twofish(key)
        enc = b"".join(ref.encrypt(data[i:i + 16]) for i in range(0, len(data), 16))
        for name, factory in BACKENDS.items():
            try:
                impl = factory(key)
            except Exception:
                continue                                    # that backend is not installed here
            assert impl.encrypt(data) == enc, name
            assert impl.decrypt(enc) == data, name
            assert impl.decrypt(b"") == b"", name
            tested.append(name)
    assert "python" in tested
    with pytest.raises(KeyError):
        from kdx._backends import new_backend
        new_backend(os.urandom(32), "nonsense")
