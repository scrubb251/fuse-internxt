"""Cryptographic primitives used by Internxt Drive.

Everything here mirrors the open-source reference implementations:
  * internxt/cli          src/services/crypto.service.ts
  * internxt/inxt-js      src/lib/utils/crypto/crypto.ts
  * internxt/sdk          src/network/{upload,download}.ts
"""

from __future__ import annotations

import hashlib
import os
import unicodedata

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# Public constant shipped with every official Internxt client (CLI .env,
# rclone-adapter crypto.go). It only obfuscates the password hash in transit;
# it is not a user secret.
APP_CRYPTO_SECRET = "6KYQBP847D4ATSFA"

AES_BLOCK = 16


# --------------------------------------------------------------------------
# CryptoJS / OpenSSL compatible AES-256-CBC ("Salted__" + salt + ciphertext)
# --------------------------------------------------------------------------

def _evp_bytes_to_key(secret: bytes, salt: bytes) -> tuple[bytes, bytes]:
    """OpenSSL EVP_BytesToKey with MD5 and 3 rounds (32 byte key, 16 byte iv)."""
    password = secret + salt
    hashes: list[bytes] = []
    digest = password
    for _ in range(3):
        h = hashlib.md5(digest).digest()
        hashes.append(h)
        digest = h + password
    return hashes[0] + hashes[1], hashes[2]


def encrypt_text_with_key(plain: str, secret: str, salt: bytes | None = None) -> str:
    salt = salt if salt is not None else os.urandom(8)
    key, iv = _evp_bytes_to_key(secret.encode(), salt)
    padder = padding.PKCS7(128).padder()
    data = padder.update(plain.encode()) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = enc.update(data) + enc.finalize()
    return (b"Salted__" + salt + ct).hex()


def decrypt_text_with_key(encrypted_hex: str, secret: str) -> str:
    raw = bytes.fromhex(encrypted_hex)
    salt, ct = raw[8:16], raw[16:]
    key, iv = _evp_bytes_to_key(secret.encode(), salt)
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    data = dec.update(ct) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return (unpadder.update(data) + unpadder.finalize()).decode()


def encrypt_text(plain: str) -> str:
    return encrypt_text_with_key(plain, APP_CRYPTO_SECRET)


def decrypt_text(encrypted_hex: str) -> str:
    return decrypt_text_with_key(encrypted_hex, APP_CRYPTO_SECRET)


# --------------------------------------------------------------------------
# Login
# --------------------------------------------------------------------------

def pass_to_hash(password: str, salt_hex: str) -> str:
    return hashlib.pbkdf2_hmac("sha1", password.encode(), bytes.fromhex(salt_hex), 10000, 32).hex()


def encrypt_password_hash(password: str, encrypted_salt: str) -> str:
    """What /auth/cli/login/access expects in the `password` field."""
    salt = decrypt_text(encrypted_salt)
    return encrypt_text(pass_to_hash(password, salt))


def bridge_password(user_id: str) -> str:
    """Network (bridge) basic-auth password: sha256(userId) as hex."""
    return hashlib.sha256(user_id.encode()).hexdigest()


# --------------------------------------------------------------------------
# File content encryption (AES-256-CTR, key derived from the mnemonic)
# --------------------------------------------------------------------------

def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """BIP39 seed (PBKDF2-HMAC-SHA512, 2048 rounds)."""
    m = unicodedata.normalize("NFKD", mnemonic).encode()
    s = unicodedata.normalize("NFKD", "mnemonic" + passphrase).encode()
    return hashlib.pbkdf2_hmac("sha512", m, s, 2048)


def file_bucket_key(seed: bytes, bucket_id: str) -> bytes:
    return hashlib.sha512(seed + bytes.fromhex(bucket_id)).digest()


def file_key(seed: bytes, bucket_id: str, index: bytes) -> bytes:
    """GenerateFileKey(mnemonic, bucketId, index) from inxt-js."""
    bk = file_bucket_key(seed, bucket_id)[:32]
    return hashlib.sha512(bk + index).digest()[:32]


def ctr_cipher(key: bytes, iv: bytes, offset: int = 0):
    """AES-256-CTR (en|de)cryptor positioned at an arbitrary byte offset.

    CTR treats the full 16-byte IV as a big-endian counter, as Node does.
    """
    block, skip = divmod(offset, AES_BLOCK)
    counter = (int.from_bytes(iv, "big") + block) % (1 << 128)
    c = Cipher(algorithms.AES(key), modes.CTR(counter.to_bytes(16, "big"))).encryptor()
    if skip:
        c.update(b"\0" * skip)
    return c


def new_file_index() -> bytes:
    return os.urandom(32)


def shard_hash(sha256_digest_of_ciphertext: bytes) -> str:
    """Shard hash sent to /files/finish: ripemd160(sha256(ciphertext))."""
    try:
        h = hashlib.new("ripemd160")
    except ValueError:  # OpenSSL 3 without legacy provider
        from Crypto.Hash import RIPEMD160  # pycryptodome

        h = RIPEMD160.new()
    h.update(sha256_digest_of_ciphertext)
    return h.hexdigest()
