"""POSIX permission storage.

Internxt has no notion of Unix modes or owners, so they are kept in one hidden JSON
file in the Drive root (`.internxt-fuse-permissions.json`). Through the mount the file is
read-only (0444); only this module writes it. Entries are keyed by item UUID, so they
survive renames and moves, and only deviations from the defaults are stored.

    {"version": 2,
     "entries":  {"<uuid>": {"mode": "0600", "uid": 1000, "gid": 1000}},
     "worm_dirs": ["<folder uuid>"],
     "locked":   {"<file uuid>": {"at": "2026-12-23T12:00:00Z"}}}

`worm_dirs` are folders in which a file becomes write-once ("locked") as soon as nobody has
write permission any more; `locked` records the files that reached that state and when.
Version 1 files (without WORM data) are still read; version 2 is written so that older
modules, which would drop the WORM data, refuse to load it.

uid/gid are numeric and therefore only meaningful on machines that use the same ids.
"""

from __future__ import annotations

import json
import stat
import time

META_NAME = ".internxt-fuse-permissions.json"
META_MODE = stat.S_IFREG | 0o444
DEFAULT_DIR_MODE = 0o755
DEFAULT_FILE_MODE = 0o644

Perm = tuple[int, int, int]  # (mode & 0o7777, uid, gid)


class PermissionStore:
    def __init__(self, default_uid: int, default_gid: int):
        self.default_uid, self.default_gid = default_uid, default_gid
        self.entries: dict[str, Perm] = {}
        self.worm_dirs: set[str] = set()
        self.locked: dict[str, str] = {}  # file uuid -> ISO time of locking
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

    def add_worm_dir(self, uuid: str) -> None:
        if uuid not in self.worm_dirs:
            self.worm_dirs.add(uuid)
            self.dirty = True

    def lock(self, uuid: str) -> None:
        self.locked[uuid] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.dirty = True

    def unlock(self, uuid: str) -> None:
        """Only used to roll back a lock that could not be saved."""
        self.locked.pop(uuid, None)

    def dumps(self) -> bytes:
        entries = {u: {"mode": f"{m:04o}", "uid": uid, "gid": gid} for u, (m, uid, gid) in sorted(self.entries.items())}
        return json.dumps({"version": 2, "entries": entries, "worm_dirs": sorted(self.worm_dirs),
                           "locked": {u: {"at": at} for u, at in sorted(self.locked.items())}}, indent=1).encode()

    def loads(self, raw: bytes) -> None:
        data = json.loads(raw)
        if data.get("version") not in (1, 2):
            raise ValueError(f"unsupported permissions file version {data.get('version')!r}")
        self.entries = {u: (int(e["mode"], 8) & 0o7777, int(e["uid"]), int(e["gid"]))
                        for u, e in data["entries"].items()}
        self.worm_dirs = set(data.get("worm_dirs", []))
        self.locked = {u: str(e.get("at", "")) for u, e in data.get("locked", {}).items()}
        self.dirty = False
