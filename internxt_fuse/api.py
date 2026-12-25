"""Async client for the Internxt Drive and Network (bridge) APIs.

Endpoints and payloads follow internxt/sdk, internxt/cli and
internxt/rclone-adapter (the Go library behind rclone's Internxt backend).
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import AsyncIterator

import ipaddress
from urllib.parse import urlsplit

import httpx
import trio

from . import crypto

GATEWAY = os.environ.get("INXT_GATEWAY", "https://gateway.internxt.com")
DRIVE_API = f"{GATEWAY}/drive"
NETWORK_API = f"{GATEWAY}/network"
CLIENT_NAME = os.environ.get("INXT_CLIENT_NAME", "internxt-fuse")
CLIENT_VERSION = "0.1.0"

MULTIPART_THRESHOLD = 100 * 1024 * 1024
PART_SIZE = 15 * 1024 * 1024
IO_CHUNK = 1024 * 1024
SEND_SLICE = 256 * 1024  # request bodies are sent in slices of this size, see _put_part
FINISH_TIMEOUT = httpx.Timeout(300, connect=20)  # the server assembles all parts before it answers
PART_ATTEMPTS = 4  # tries per multipart part (network errors, HTTP 5xx/408/429)
PART_RETRY_DELAY = 1.0  # seconds before the 2nd try, doubled each time
UPLOAD_CONCURRENCY = 4  # parallel parts; memory use is about UPLOAD_CONCURRENCY * PART_SIZE

CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "internxt-fuse"
log = logging.getLogger(__name__)
CREDENTIALS_FILE = CONFIG_DIR / "credentials.json"


class InternxtError(Exception):
    def __init__(self, msg: str, status: int | None = None):
        super().__init__(msg)
        self.status = status


@dataclass
class Credentials:
    email: str
    token: str
    mnemonic: str
    bucket: str
    bridge_user: str
    user_id: str
    root_folder_uuid: str

    def save(self, path: Path = CREDENTIALS_FILE) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(path.parent, 0o700)  # mkdir's mode is ignored for an already existing directory
        tmp = path.with_suffix(".tmp")
        tmp.unlink(missing_ok=True)  # never reuse a leftover file (its mode or a symlink could be wrong)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(asdict(self), f, indent=2)
        os.replace(tmp, path)

    @classmethod
    def load(cls, path: Path = CREDENTIALS_FILE) -> "Credentials":
        return cls(**json.loads(path.read_text()))

    def token_expiry(self) -> float:
        try:
            payload = self.token.split(".")[1]
            payload += "=" * (-len(payload) % 4)
            return float(json.loads(base64.urlsafe_b64decode(payload))["exp"])
        except Exception:
            return 0.0


def _headers(token: str | None = None) -> dict[str, str]:
    h = {"internxt-client": CLIENT_NAME, "internxt-version": CLIENT_VERSION}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


# --------------------------------------------------------------------------
# Transport security: every request, including redirects and the storage URLs
# handed out by the server, must use HTTPS. Plain HTTP is only accepted for
# the local machine (tests, local mock servers).
# --------------------------------------------------------------------------

def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_url(url: str | httpx.URL, allow_loopback: bool = True) -> None:
    """Raise InternxtError unless the URL is https:// (or http:// to localhost, if allow_loopback)."""
    parts = urlsplit(str(url))
    if parts.scheme == "https" or (allow_loopback and parts.scheme == "http" and _is_loopback(parts.hostname or "")):
        return
    shown = f"{parts.scheme}://{parts.netloc}{parts.path}"  # no query string: it may carry signed tokens
    raise InternxtError(f"Refusing to use insecure URL {shown!r}: HTTPS is required "
                        "(plain HTTP is only allowed for localhost)")


def check_storage_url(url: str) -> None:
    """Storage URLs are chosen by the server: HTTPS only, no localhost exception (no SSRF to local services)."""
    check_url(url, allow_loopback=False)


def _check_request(request: httpx.Request) -> None:
    check_url(request.url)


async def _check_request_async(request: httpx.Request) -> None:
    check_url(request.url)


def _sync_client(**kw) -> httpx.Client:
    return httpx.Client(event_hooks={"request": [_check_request]}, **kw)


def _check(r: httpx.Response, what: str) -> httpx.Response:
    if r.status_code >= 300:  # 4xx/5xx, or a redirect that was not followed (login does not follow redirects)
        try:
            body = r.text[:300]
        except httpx.ResponseNotRead:  # streamed response, body not loaded
            body = ""
        raise InternxtError(f"{what} failed: HTTP {r.status_code} {body}", r.status_code)
    return r


def _describe(e: BaseException) -> str:
    """Error type plus message: httpx timeouts have an empty message."""
    return f"{type(e).__name__}: {e}" if str(e) else type(e).__name__


def _retryable(e: Exception) -> bool:
    if isinstance(e, httpx.TransportError):
        return True
    return isinstance(e, InternxtError) and (e.status is None or e.status >= 500 or e.status in (408, 429))


# --------------------------------------------------------------------------
# Login (synchronous, used by the `login` command only)
# --------------------------------------------------------------------------

def needs_2fa(email: str) -> bool:
    check_url(DRIVE_API)
    with _sync_client(headers=_headers(), timeout=30) as c:
        r = _check(c.post(f"{DRIVE_API}/auth/login", json={"email": email.lower()}), "login")
    return bool(r.json().get("tfa"))


def login(email: str, password: str, tfa: str | None = None) -> Credentials:
    email = email.lower()
    check_url(DRIVE_API)
    with _sync_client(headers=_headers(), timeout=30) as c:
        details = _check(c.post(f"{DRIVE_API}/auth/login", json={"email": email}), "login").json()
        body = {"email": email, "password": crypto.encrypt_password_hash(password, details["sKey"])}
        if tfa:
            body["tfa"] = tfa
        data = _check(c.post(f"{DRIVE_API}/auth/cli/login/access", json=body), "login/access").json()
    user = data["user"]
    return Credentials(
        email=email,
        token=data.get("newToken") or data["token"],
        mnemonic=crypto.decrypt_text_with_key(user["mnemonic"], password),
        bucket=user["bucket"],
        bridge_user=user["bridgeUser"],
        user_id=user["userId"],
        root_folder_uuid=user.get("rootFolderUuid") or user["rootFolderId"],
    )


# --------------------------------------------------------------------------
# Async API used by the filesystem
# --------------------------------------------------------------------------

class InternxtAPI:
    def __init__(self, creds: Credentials, save_path: Path | None = CREDENTIALS_FILE,
                 transport: httpx.AsyncBaseTransport | None = None):
        check_url(DRIVE_API)
        check_url(NETWORK_API)
        self.creds = creds
        self._save_path = save_path
        self._seed = crypto.mnemonic_to_seed(creds.mnemonic)
        # TLS certificates are verified (httpx default, never disabled); the hook rejects any non-HTTPS
        # request, also after a redirect and for the storage URLs returned by the server.
        self._http = httpx.AsyncClient(timeout=httpx.Timeout(60, connect=20), follow_redirects=True,
                                       transport=transport, event_hooks={"request": [_check_request_async]})
        self._bridge_auth = (creds.bridge_user, crypto.bridge_password(creds.user_id))

    async def aclose(self) -> None:
        await self._http.aclose()

    @property
    def root_uuid(self) -> str:
        return self.creds.root_folder_uuid

    # ---- plumbing -------------------------------------------------------

    async def refresh_token(self) -> None:
        """Fetch a new token now and save it; raises InternxtError if the server refuses."""
        r = await self._http.get(f"{DRIVE_API}/users/cli/refresh", headers=_headers(self.creds.token))
        new = r.json().get("newToken") if r.status_code == 200 else None
        if not new:
            raise InternxtError(f"token refresh failed (HTTP {r.status_code})")
        self.creds.token = new
        if self._save_path:
            self.creds.save(self._save_path)

    async def _refresh_if_needed(self) -> None:
        if self.creds.token_expiry() - time.time() > 3 * 86400:
            return
        try:
            await self.refresh_token()
        except (InternxtError, ValueError, httpx.HTTPError):
            pass  # keep the old token; the request itself reports an expired session

    async def _drive(self, method: str, path: str, what: str, **kw) -> httpx.Response:
        await self._refresh_if_needed()
        r = await self._http.request(method, f"{DRIVE_API}{path}", headers=_headers(self.creds.token), **kw)
        return _check(r, what)

    async def _net(self, method: str, path: str, what: str, **kw) -> httpx.Response:
        headers = _headers() | kw.pop("headers", {})
        r = await self._http.request(method, f"{NETWORK_API}{path}", auth=self._bridge_auth, headers=headers, **kw)
        return _check(r, what)

    async def _paged(self, path: str, key: str) -> list[dict]:
        out: list[dict] = []
        params: dict = {"limit": 1000}
        while True:
            data = (await self._drive("GET", path, f"list {key}", params=params)).json()
            out.extend(data.get(key, []))
            cur = data.get("nextCursor")
            if not cur:
                return out
            params = {"limit": 1000, "cursor": cur}

    # ---- folders --------------------------------------------------------

    async def list_folder(self, uuid: str) -> tuple[list[dict], list[dict]]:
        folders = await self._paged(f"/folders/v2/content/{uuid}/folders", "folders")
        files = await self._paged(f"/folders/v2/content/{uuid}/files", "files")
        return folders, files

    async def create_folder(self, parent_uuid: str, name: str) -> dict:
        now = _now()
        body = {"plainName": name, "parentFolderUuid": parent_uuid, "creationTime": now, "modificationTime": now}
        return (await self._drive("POST", "/folders", "create folder", json=body)).json()

    async def rename_folder(self, uuid: str, name: str) -> None:
        await self._drive("PUT", f"/folders/{uuid}/meta", "rename folder", json={"plainName": name})

    async def move_folder(self, uuid: str, dest_uuid: str, name: str | None = None) -> None:
        body = {"destinationFolder": dest_uuid} | ({"name": name} if name else {})
        await self._drive("PATCH", f"/folders/{uuid}", "move folder", json=body)

    async def trash(self, uuid: str, kind: str) -> None:
        body = {"items": [{"uuid": uuid, "type": kind}]}
        await self._drive("POST", "/storage/trash/add", "trash", json=body)

    # ---- file metadata --------------------------------------------------

    async def create_file_entry(self, folder_uuid: str, name: str, size: int, file_id: str | None) -> dict:
        plain, ext = split_name(name)
        now = _now()
        body = {
            "name": plain, "plainName": plain, "type": ext, "size": size,
            "bucket": self.creds.bucket, "folderUuid": folder_uuid, "encryptVersion": "03-aes",
            "creationTime": now, "date": now, "modificationTime": now,
        }
        if file_id:
            body["fileId"] = file_id
        return (await self._drive("POST", "/files", "create file", json=body)).json()

    async def replace_file(self, uuid: str, file_id: str | None, size: int) -> dict:
        body = {"size": size, "modificationTime": _now()} | ({"fileId": file_id} if file_id else {})
        return (await self._drive("PUT", f"/files/{uuid}", "replace file", json=body)).json()

    async def rename_file(self, uuid: str, name: str) -> None:
        plain, ext = split_name(name)
        await self._drive("PUT", f"/files/{uuid}/meta", "rename file", json={"plainName": plain, "type": ext})

    async def move_file(self, uuid: str, dest_uuid: str, name: str | None = None) -> None:
        body: dict = {"destinationFolder": dest_uuid}
        if name:
            plain, ext = split_name(name)
            body |= {"name": plain, "type": ext}
        await self._drive("PATCH", f"/files/{uuid}", "move file", json=body)

    async def usage(self) -> tuple[int, int]:
        used = (await self._drive("GET", "/users/usage", "usage")).json()
        limit = (await self._drive("GET", "/users/limit", "limit")).json()
        return int(used.get("total", used.get("drive", 0))), int(limit.get("maxSpaceBytes", 0))

    # ---- content --------------------------------------------------------

    async def _file_info(self, file_id: str) -> dict:
        b = self.creds.bucket
        info = (await self._net("GET", f"/buckets/{b}/files/{file_id}/info", "file info",
                                headers={"x-api-version": "2"})).json()
        if not info.get("version") or info["version"] == 1:
            raise InternxtError("legacy v1 file format is not supported yet")
        return info

    async def download(self, file_id: str, offset: int = 0, length: int | None = None) -> AsyncIterator[bytes]:
        """Yield decrypted plaintext bytes [offset, offset+length)."""
        info = await self._file_info(file_id)
        index = bytes.fromhex(info["index"])
        key, iv = crypto.file_key(self._seed, self.creds.bucket, index), index[:16]
        total = int(info["size"])
        end = total if length is None else min(total, offset + length)
        if offset >= end:
            return
        dec = crypto.ctr_cipher(key, iv, offset)
        shard_start = 0
        for shard in sorted(info["shards"], key=lambda s: s["index"]):
            size = int(shard.get("size") or total)
            s_from, s_to = max(offset, shard_start), min(end, shard_start + size)
            if s_from < s_to:
                whole = s_from == shard_start and s_to == shard_start + size
                check_storage_url(shard["url"])
                rng = {"Range": f"bytes={s_from - shard_start}-{s_to - shard_start - 1}"}
                got = 0
                sha = hashlib.sha256() if whole and shard.get("hash") else None
                async with self._http.stream("GET", shard["url"], headers=rng) as r:
                    _check(r, "download")
                    if r.status_code != 206 and not whole:
                        raise InternxtError("download failed: server ignored the Range request")
                    async for chunk in r.aiter_bytes(IO_CHUNK):
                        got += len(chunk)
                        if got > s_to - s_from:
                            raise InternxtError("download failed: server sent more data than requested")
                        if sha:
                            sha.update(chunk)
                        yield dec.update(chunk)
                if got != s_to - s_from:
                    raise InternxtError(f"download failed: expected {s_to - s_from} bytes, got {got}")
                if sha and crypto.shard_hash(sha.digest()) != shard["hash"]:
                    raise InternxtError("download failed: shard hash mismatch (data was modified)")
            shard_start += size

    async def _put_part(self, url: str, ct: bytes) -> httpx.Response:
        """PUT one encrypted part.

        The body is sent in small slices (with an explicit Content-Length). httpx applies the write
        timeout to every single write, so with the whole part as one block a slow uplink would hit the
        timeout merely because the block is big; in slices it only fires when no data moves for that long.
        """
        async def body():
            view = memoryview(ct)
            for i in range(0, len(view), SEND_SLICE):
                yield bytes(view[i:i + SEND_SLICE])

        return await self._http.put(url, content=body(), headers={"Content-Length": str(len(ct)),
                                                                   "Content-Type": "application/octet-stream"})

    async def upload(self, path: str) -> str | None:
        """Encrypt and upload a local file, return its network fileId (None if empty)."""
        size = os.path.getsize(path)
        if size == 0:
            return None
        index = crypto.new_file_index()
        key, iv = crypto.file_key(self._seed, self.creds.bucket, index), index[:16]
        b = self.creds.bucket
        parts = -(-size // PART_SIZE) if size > MULTIPART_THRESHOLD else 1
        start = (await self._net("POST", f"/v2/buckets/{b}/files/start", "start upload",
                                 params={"multiparts": parts},
                                 json={"uploads": [{"index": 0, "size": size}]})).json()
        up = start["uploads"][0]
        for u in [up.get("url"), *(up.get("urls") or [])]:
            if u:
                check_storage_url(u)
        enc = crypto.ctr_cipher(key, iv)
        sha = hashlib.sha256()

        with open(path, "rb") as f:
            def read_chunk(n: int) -> bytes:
                """Read, encrypt and hash the next n bytes (runs in a worker thread, one at a time)."""
                ct = enc.update(f.read(n))
                sha.update(ct)
                return ct

            if parts == 1:
                async def body():
                    while ct := await trio.to_thread.run_sync(read_chunk, IO_CHUNK):
                        yield ct
                r = await self._http.put(up["url"], content=body(),
                                         headers={"Content-Type": "application/octet-stream",
                                                  "Content-Length": str(size)})
                _check(r, "upload")
                shard = {"uuid": up["uuid"]}
            else:
                # CTR encryption and the shard hash must run in file order, so parts are
                # read/encrypted sequentially here while the PUTs run concurrently. The
                # limiter bounds the number of encrypted parts held in memory; the first
                # failing part cancels the nursery and with it all other uploads.
                limiter = trio.CapacityLimiter(max(1, UPLOAD_CONCURRENCY))
                done: dict[int, dict] = {}

                async def put_part(n: int, url: str, ct: bytes) -> None:
                    try:
                        for attempt in range(1, max(1, PART_ATTEMPTS) + 1):
                            try:
                                r = _check(await self._put_part(url, ct), f"upload part {n}")
                                break
                            except (httpx.TransportError, InternxtError) as e:
                                if attempt >= PART_ATTEMPTS or not _retryable(e):
                                    if isinstance(e, InternxtError):
                                        raise
                                    raise InternxtError(f"upload part {n} failed after {attempt} tries: "
                                                        f"{_describe(e)}") from e
                                log.warning("upload part %d failed (%s), retry %d/%d",
                                            n, _describe(e), attempt, PART_ATTEMPTS - 1)
                                await trio.sleep(PART_RETRY_DELAY * 2 ** (attempt - 1))
                        done[n] = {"PartNumber": n, "ETag": r.headers["etag"]}
                    finally:
                        limiter.release_on_behalf_of(n)

                try:
                    async with trio.open_nursery() as nursery:
                        for n, url in enumerate(up["urls"], start=1):
                            await limiter.acquire_on_behalf_of(n)
                            try:
                                ct = await trio.to_thread.run_sync(read_chunk, PART_SIZE)
                            except BaseException:
                                limiter.release_on_behalf_of(n)
                                raise
                            nursery.start_soon(put_part, n, url, ct)
                except BaseExceptionGroup as eg:
                    raise eg.exceptions[0] from None  # callers expect the plain InternxtError
                done = [done[n] for n in sorted(done)]
                shard = {"uuid": up["uuid"], "UploadId": up["UploadId"], "parts": done}

        shard["hash"] = crypto.shard_hash(sha.digest())
        fin = await self._net("POST", f"/v2/buckets/{b}/files/finish", "finish upload",
                              timeout=FINISH_TIMEOUT, json={"index": index.hex(), "shards": [shard]})
        return fin.json()["id"]


def split_name(name: str) -> tuple[str, str]:
    """Internxt stores 'report.pdf' as plainName='report', type='pdf'."""
    base, dot, ext = name.rpartition(".")
    if not dot or not base or not ext:
        return name, ""
    return base, ext


def join_name(plain: str, ext: str | None) -> str:
    return f"{plain}.{ext}" if ext else plain


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
