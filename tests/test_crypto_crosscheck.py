"""Cross-check the Python crypto against the original JavaScript code (needs `node` and `npm install`
in tests/ref; skipped when unavailable, run_tests.sh installs it when npm exists)."""

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from internxt_fuse import crypto as c

REF = Path(__file__).parent / "ref"
pytestmark = pytest.mark.skipif(
    not shutil.which("node") or not (REF / "node_modules" / "bip39").exists(),
    reason="node or tests/ref/node_modules missing (run: cd tests/ref && npm install)")

MN = "abandon ability able about above absent absorb abstract absurd abuse access accident"


def reference(req: dict) -> dict:
    out = subprocess.check_output(["node", str(REF / "ref.js")], input=json.dumps(req).encode(), cwd=REF)
    return json.loads(out)


def test_python_matches_javascript_reference():
    bucket, index, plain, salt = os.urandom(12).hex(), os.urandom(32), os.urandom(100_003), os.urandom(8)
    text = "hello Ünïcode secret 1234567890abcdef"
    req = dict(mnemonic=MN, bucket=bucket, index=index.hex(), plain=plain.hex(), password="pässwort",
               salt=os.urandom(16).hex(), text=text, cbcsalt=salt.hex(),
               pyenc=c.encrypt_text_with_key(text, "user-password!"), secret="user-password!")
    ref = reference(req)
    key = c.file_key(c.mnemonic_to_seed(MN), bucket, index)
    ct = c.ctr_cipher(key, index[:16]).update(plain)
    assert c.encrypt_text_with_key(text, c.APP_CRYPTO_SECRET, salt) == ref["enc"]
    assert ref["dec"] == text
    assert c.decrypt_text(ref["enc"]) == text
    assert key.hex() == ref["key"]
    assert ct.hex() == ref["ct"]
    assert c.shard_hash(hashlib.sha256(ct).digest()) == ref["hash"]
    assert c.pass_to_hash("pässwort", req["salt"]) == ref["pbk"]
    ctb = bytes.fromhex(ref["ct"])
    for off in (1, 15, 16, 17, 4095, 50_000, 99_999):
        assert c.ctr_cipher(key, index[:16], off).update(ctb[off:off + 1000]) == plain[off:off + 1000]


def test_ctr_counter_wraparound():
    iv, k = b"\xff" * 16, os.urandom(32)
    full = Cipher(algorithms.AES(k), modes.CTR(iv)).encryptor().update(b"\0" * 64)
    assert c.ctr_cipher(k, iv, 33).update(b"\0" * 31) == full[33:]
