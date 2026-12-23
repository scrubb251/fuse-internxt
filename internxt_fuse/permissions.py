"""POSIX permission storage.

Internxt has no notion of Unix modes or owners, so they are kept in one hidden JSON
file in the Drive root (`.internxt-fuse-permissions.json`). Through the mount the file is
read-only (0444); only this module writes it. Entries are keyed by item UUID, so they
survive renames and moves, and only deviations from the defaults are stored.

    {"version": 1, "entries": {"<uuid>": {"mode": "0600", "uid": 1000, "gid": 1000}}}

uid/gid are numeric and therefore only meaningful on machines that use the same ids.
"""

from __future__ import annotations

import json
import stat

META_NAME = ".internxt-fuse-permissions.json"
META_MODE = stat.S_IFREG | 0o444
DEFAULT_DIR_MODE = 0o755
DEFAULT_FILE_MODE = 0o644

Perm = tuple[int, int, int]  # (mode & 0o7777, uid, gid)


class PermissionStore:
    def __init__(self, default_uid: int, default_gid: int):
        self.default_uid, self.default_gid = default_uid, default_gid
        self.entries: dict[str, Perm] = {}
        self.dirty = False
        self.loaded_ok = True  # False: loading failed, never overwrite the remote file

    def default(self, kind: str) -> Perm:
        return (DEFAULT_DIR_MODE if kind == "dir" else DEFAULT_FILE_MODE, self.default_uid, self.default_gid)

    def get(self, uuid: str | None, kind: str, local: Perm | None = None) -> Perm:
        if uuid is not None and uuid in self.entries:
            return self.entries[uuid]
        return local or self.default(kind)

    def set(self, uuid: str, kind: str, perm: Perm) -> None:
        if perm == self.default(kind):
            if self.entries.pop(uuid, None) is not None:
                self.dirty = True
        elif self.entries.get(uuid) != perm:
            self.entries[uuid] = perm
            self.dirty = True

    def discard(self, uuid: str) -> None:
        if self.entries.pop(uuid, None) is not None:
            self.dirty = True

    def dumps(self) -> bytes:
        entries = {u: {"mode": f"{m:04o}", "uid": uid, "gid": gid} for u, (m, uid, gid) in sorted(self.entries.items())}
        return json.dumps({"version": 1, "entries": entries}, indent=1).encode()

    def loads(self, raw: bytes) -> None:
        data = json.loads(raw)
        if data.get("version") != 1:
            raise ValueError(f"unsupported permissions file version {data.get('version')!r}")
        self.entries = {u: (int(e["mode"], 8) & 0o7777, int(e["uid"]), int(e["gid"]))
                        for u, e in data["entries"].items()}
        self.dirty = False
