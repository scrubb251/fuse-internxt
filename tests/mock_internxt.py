"""In-memory imitation of the Internxt Drive + Network HTTP APIs.

Used with httpx.MockTransport so the real InternxtAPI (HTTP calls, AES-CTR,
shard hashes, range downloads) is exercised without an account. It validates
what a real server would check: bridge basic auth, Bearer token, shard hash.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import uuid as uuidlib

import httpx

from internxt_fuse import crypto
from internxt_fuse.api import Credentials

MNEMONIC = "abandon ability able about above absent absorb abstract absurd abuse access accident"


def make_creds() -> Credentials:
    payload = base64.urlsafe_b64encode(json.dumps({"exp": 4102444800}).encode()).decode().rstrip("=")
    return Credentials(email="test@example.com", token=f"x.{payload}.y", mnemonic=MNEMONIC,
                       bucket="0123456789abcdef01234567", bridge_user="bridge@example.com",
                       user_id="user-id-123", root_folder_uuid=str(uuidlib.uuid4()))


class MockInternxt:
    PAGE = 2  # tiny page size so cursor pagination is exercised

    def __init__(self, creds: Credentials):
        self.creds = creds
        self.stale_trash_listing = False  # listings still return trashed entries (as if EXISTS), like a lagging server
        self.folders: dict[str, dict] = {creds.root_folder_uuid: {"uuid": creds.root_folder_uuid,
                                                                  "plainName": "", "parentUuid": None,
                                                                  "status": "EXISTS"}}
        self.files: dict[str, dict] = {}
        self.blobs: dict[str, dict] = {}  # fileId -> {index, data}
        self.pending: dict[str, bytes] = {}  # upload uuid -> ciphertext
        self.calls: list[str] = []
        self.password = "correct horse"  # for the login endpoints
        self.tfa_code: str | None = None  # set to require 2FA
        self.tokens = {creds.token}  # bearer tokens the server accepts
        self.fail_uploads = False
        self.transport = httpx.MockTransport(self.handle)

    # ---------------------------------------------------------- helpers
    def plaintext(self, file_uuid: str) -> bytes:
        f = self.files[file_uuid]
        if not f.get("fileId"):
            return b""
        blob = self.blobs[f["fileId"]]
        idx = bytes.fromhex(blob["index"])
        key = crypto.file_key(crypto.mnemonic_to_seed(MNEMONIC), self.creds.bucket, idx)
        return crypto.ctr_cipher(key, idx[:16]).update(blob["data"])

    def find(self, parent: str, name: str):
        for f in self.folders.values():
            if f["parentUuid"] == parent and f["plainName"] == name and f["status"] == "EXISTS":
                return "folder", f
        for f in self.files.values():
            full = f["plainName"] + ("." + f["type"] if f["type"] else "")
            if f["folderUuid"] == parent and full == name and f["status"] == "EXISTS":
                return "file", f
        return None, None

    def _page(self, items, req, key):
        start = int(req.url.params.get("cursor") or 0)
        page = items[start:start + self.PAGE]
        nxt = str(start + self.PAGE) if start + self.PAGE < len(items) else None
        return httpx.Response(200, json={key: page, "nextCursor": nxt})

    # ---------------------------------------------------------- handler
    def handle(self, req: httpx.Request) -> httpx.Response:
        path, m = req.url.path, req.method
        self.calls.append(f"{m} {path}")
        body = json.loads(req.content) if req.content and req.headers.get("content-type", "").startswith(
            "application/json") else None

        if req.url.host == "storage.mock":
            return self._storage(req)
        if path.startswith("/network/"):
            exp = "Basic " + base64.b64encode(
                f"{self.creds.bridge_user}:{crypto.bridge_password(self.creds.user_id)}".encode()).decode()
            if req.headers.get("authorization") != exp:
                return httpx.Response(401)
            return self._network(m, path[len("/network"):], req, body)
        if path.startswith("/drive/auth/"):
            return self._auth(path[len("/drive"):], body)
        if path.startswith("/drive/"):
            if req.headers.get("authorization", "").removeprefix("Bearer ") not in self.tokens:
                return httpx.Response(401)
            return self._drive(m, path[len("/drive"):], req, body)
        return httpx.Response(404)

    def _auth(self, path, body):
        salt = "00ff" * 8  # server side salt (hex)
        if path == "/auth/login":
            return httpx.Response(200, json={"sKey": crypto.encrypt_text(salt), "tfa": self.tfa_code is not None,
                                             "hasKeys": True})
        if path == "/auth/cli/login/access":
            expected = crypto.encrypt_password_hash(self.password, crypto.encrypt_text(salt))
            sent = crypto.decrypt_text(body["password"])
            if body["email"] != self.creds.email or sent != crypto.decrypt_text(expected):
                return httpx.Response(401, json={"message": "Wrong login credentials"})
            if self.tfa_code is not None and body.get("tfa") != self.tfa_code:
                return httpx.Response(401, json={"message": "Wrong 2-factor auth code"})
            c = self.creds
            self.tokens.add("login-token")
            return httpx.Response(200, json={"newToken": "login-token", "user": {
                "email": c.email, "userId": c.user_id, "bridgeUser": c.bridge_user, "bucket": c.bucket,
                "rootFolderId": c.root_folder_uuid,
                "mnemonic": crypto.encrypt_text_with_key(MNEMONIC, self.password)}})
        return httpx.Response(404)

    def _storage(self, req):
        key = req.url.path.strip("/")
        if req.method == "PUT":
            if self.fail_uploads:
                return httpx.Response(500)
            data = req.read()
            self.pending[key] = data
            return httpx.Response(200, headers={"ETag": '"' + hashlib.md5(data).hexdigest() + '"'})
        data = self.blobs[key]["data"]
        rng = req.headers.get("range")
        if rng:
            a, b = re.match(r"bytes=(\d+)-(\d+)", rng).groups()
            return httpx.Response(206, content=data[int(a):int(b) + 1])
        return httpx.Response(200, content=data)

    def _network(self, m, path, req, body):
        if m == "POST" and path.endswith("/files/start"):
            u = str(uuidlib.uuid4())
            n = int(req.url.params.get("multiparts", 1))
            if n > 1:
                return httpx.Response(200, json={"uploads": [{
                    "index": 0, "uuid": u, "url": None, "UploadId": "upload-" + u,
                    "urls": [f"https://storage.mock/{u}/{i}" for i in range(1, n + 1)]}]})
            return httpx.Response(200, json={"uploads": [{"index": 0, "uuid": u,
                                                          "url": f"https://storage.mock/{u}", "urls": None}]})
        if m == "POST" and path.endswith("/files/finish"):
            shard = body["shards"][0]
            if shard.get("parts"):
                if shard.get("UploadId") != "upload-" + shard["uuid"]:
                    return httpx.Response(400, json={"error": "bad UploadId"})
                chunks = []
                for part in sorted(shard["parts"], key=lambda p: p["PartNumber"]):
                    chunk = self.pending.pop(f"{shard['uuid']}/{part['PartNumber']}")
                    if part["ETag"].strip('"') != hashlib.md5(chunk).hexdigest():
                        return httpx.Response(400, json={"error": "etag mismatch"})
                    chunks.append(chunk)
                data = b"".join(chunks)
            else:
                data = self.pending.pop(shard["uuid"])
            if crypto.shard_hash(hashlib.sha256(data).digest()) != shard["hash"]:
                return httpx.Response(400, json={"error": "hash mismatch"})
            fid = uuidlib.uuid4().hex[:24]
            self.blobs[fid] = {"index": body["index"], "data": data, "hash": shard["hash"]}
            return httpx.Response(200, json={"id": fid})
        mm = re.match(r"/buckets/\w+/files/(\w+)/info", path)
        if m == "GET" and mm:
            fid = mm.group(1)
            b = self.blobs[fid]
            return httpx.Response(200, json={"index": b["index"], "version": 2, "size": len(b["data"]),
                                             "shards": [{"index": 0, "size": len(b["data"]), "hash": b.get("hash") or crypto.shard_hash(hashlib.sha256(b["data"]).digest()),
                                                         "url": f"https://storage.mock/{fid}"}]})
        return httpx.Response(404)

    def _drive(self, m, path, req, body):
        mm = re.match(r"/folders/v2/content/([\w-]+)/(folders|files)$", path)
        if m == "GET" and mm:
            parent, kind = mm.groups()
            src = self.folders if kind == "folders" else self.files
            pk = "parentUuid" if kind == "folders" else "folderUuid"
            items = [dict(v, size=str(v.get("size", 0)), status="EXISTS") if kind == "files" else dict(v, status="EXISTS")
                     for v in src.values() if v[pk] == parent and (v["status"] == "EXISTS" or self.stale_trash_listing)]
            return self._page(items, req, kind)
        if m == "POST" and path == "/folders":
            if self.find(body["parentFolderUuid"], body["plainName"])[0]:
                return httpx.Response(409)
            u = str(uuidlib.uuid4())
            self.folders[u] = {"uuid": u, "plainName": body["plainName"], "parentUuid": body["parentFolderUuid"],
                               "status": "EXISTS", "updatedAt": body["modificationTime"]}
            return httpx.Response(201, json=self.folders[u])
        if m == "POST" and path == "/files":
            u = str(uuidlib.uuid4())
            self.files[u] = {"uuid": u, "plainName": body["plainName"], "type": body["type"],
                             "size": body["size"], "fileId": body.get("fileId"), "folderUuid": body["folderUuid"],
                             "status": "EXISTS", "modificationTime": body["modificationTime"]}
            return httpx.Response(201, json=self.files[u])
        if m == "POST" and path == "/storage/trash/add":
            for it in body["items"]:
                (self.folders if it["type"] == "folder" else self.files)[it["uuid"]]["status"] = "TRASHED"
            return httpx.Response(200, json={})
        mm = re.match(r"/(folders|files)/([\w-]+)(/meta)?$", path)
        if mm:
            kind, u, meta = mm.groups()
            store = self.folders if kind == "folders" else self.files
            item = store[u]
            if m == "PUT" and meta:
                item["plainName"] = body["plainName"]
                if kind == "files":
                    item["type"] = body.get("type", item["type"])
            elif m == "PATCH":
                item["parentUuid" if kind == "folders" else "folderUuid"] = body["destinationFolder"]
                if body.get("name"):
                    item["plainName"] = body["name"]
                if kind == "files" and "type" in body:
                    item["type"] = body["type"]
            elif m == "PUT" and kind == "files":
                item["fileId"], item["size"] = body.get("fileId"), body["size"]
            else:
                return httpx.Response(405)
            return httpx.Response(200, json=item)
        if m == "GET" and path == "/users/cli/refresh":
            tok = f"refreshed-{len(self.tokens)}"
            self.tokens.add(tok)
            return httpx.Response(200, json={"newToken": tok})
        if path == "/users/usage":
            return httpx.Response(200, json={"total": sum(len(b["data"]) for b in self.blobs.values())})
        if path == "/users/limit":
            return httpx.Response(200, json={"maxSpaceBytes": 10 * 1024 ** 3})
        return httpx.Response(404)
