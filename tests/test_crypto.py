"""Known-answer tests. Expected values were produced with Node.js using the
code from internxt/cli (crypto.service.ts) and internxt/inxt-js (crypto.ts)."""

import hashlib

from internxt_fuse import crypto as c

MNEMONIC = "abandon ability able about above absent absorb abstract absurd abuse access accident"
BUCKET = "0123456789abcdef01234567"
INDEX = bytes([7]) * 32
PLAIN = b"Hallo Internxt! " * 4
KEY = "346074d44a6b120eb5e1c13aad735b26675d07a962f8ecb6c5e65a2a40459b58"
CT = ("0f0b839fc942803f55512b960f4626671155ab6dc7ab6de2a6afb2537b74668100177513a1f7715068a6b4df47bb57bf"
      "13c524d99d517e287ddce5b35353ce98")
HASH = "6a21fe261ea8068198d9162c09e77ccca87a9855"


def test_file_key():
    assert c.file_key(c.mnemonic_to_seed(MNEMONIC), BUCKET, INDEX).hex() == KEY


def test_ctr_and_shard_hash():
    ct = c.ctr_cipher(bytes.fromhex(KEY), INDEX[:16]).update(PLAIN)
    assert ct.hex() == CT
    assert c.shard_hash(hashlib.sha256(ct).digest()) == HASH


def test_ctr_random_access():
    ct = bytes.fromhex(CT)
    for off in range(len(ct)):
        assert c.ctr_cipher(bytes.fromhex(KEY), INDEX[:16], off).update(ct[off:]) == PLAIN[off:]


def test_cryptojs_roundtrip_and_format():
    enc = c.encrypt_text_with_key("geheim", "pw", salt=b"12345678")
    assert bytes.fromhex(enc).startswith(b"Salted__12345678")
    assert c.decrypt_text_with_key(enc, "pw") == "geheim"


def test_split_join_name():
    from internxt_fuse.api import join_name, split_name
    for name in ["a.txt", "archive.tar.gz", "README", ".bashrc", "x."]:
        assert join_name(*split_name(name)) == name
