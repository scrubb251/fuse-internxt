"""POSIX permission storage.

Internxt has no notion of Unix modes or owners, so they are kept in one hidden JSON
file in the Drive root (`.internxt-fuse-permissions.json`). Through the mount the file is
read-only (0444); only this module writes it. Entries are keyed by item UUID, so they
survive renames and moves, and only deviations from the defaults are stored.

    {"version": 2,
     "entries":  {"<uuid>": {"mode": "0600", "uid": 1000, "gid": 1000}},
     "locked":   {"<file uuid>": {"at": "2026-12-23T12:00:00Z", "until": "2028-12-22T12:00:00Z"}}}

WORM: a file becomes write-once ("locked") as soon as nobody has write permission any more.
`locked` records when that happened and until when the lock lasts; the end date is fixed at
locking time. After `until` the file is an ordinary read-only file again.
Version 1 files (without WORM data) are still read; version 2 is written so that older
modules, which would drop the WORM data, refuse to load it.

uid/gid are numeric and therefore only meaningful on machines that use the same ids.
"""

from __future__ import annotations

import calendar
import json
import re
import stat
import time

META_NAME = ".internxt-fuse-permissions.json"
META_MODE = stat.S_IFREG | 0o444
DEFAULT_DIR_MODE = 0o755
DEFAULT_FILE_MODE = 0o644

Perm = tuple[int, int, int]  # (mode & 0o7777, uid, gid)

DEFAULT_RETENTION = "2y"
_UNITS = {"s": 1, "min": 60, "h": 3600, "d": 86400, "w": 7 * 86400, "y": 365 * 86400}


def parse_duration(text: str) -> float:
    """Accepted: <number><s|min|h|d|w|y> (y = 365 days), e.g. '2y', '90d', '12h'."""
    t = text.strip().lower()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(s|min|h|d|w|y)", t)
    if not m or float(m.group(1)) <= 0:
        raise ValueError(f"invalid duration {text!r} (allowed: number + s, min, h, d, w or y, e.g. 2y, 90d)")
    return float(m.group(1)) * _UNITS[m.group(2)]


def to_iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def from_iso(text: str) -> float:
    return float(calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ")))


class PermissionStore:
    def __init__(self, default_uid: int, default_gid: int):
        self.default_uid, self.default_gid = default_uid, default_gid
        self.entries: dict[str, Perm] = {}
        self.locked: dict[str, tuple[str, str]] = {}  # file uuid -> (locked at, locked until), ISO UTC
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

    def lock(self, uuid: str, now: float, retention: float) -> None:
        self.locked[uuid] = (to_iso(now), to_iso(now + retention))
        self.dirty = True

    def unlock(self, uuid: str) -> None:
        """Only used to roll back a lock that could not be saved."""
        self.locked.pop(uuid, None)

    def is_locked(self, uuid: str | None, now: float) -> bool:
        entry = self.locked.get(uuid) if uuid else None
        return entry is not None and now < from_iso(entry[1])

    def has_active_locks(self, now: float) -> bool:
        return any(now < from_iso(until) for _, until in self.locked.values())

    def prune(self, now: float) -> None:
        """Forget expired locks (they are ordinary read-only files again)."""
        for uuid in [u for u, (_, until) in self.locked.items() if now >= from_iso(until)]:
            del self.locked[uuid]

    def merge_remote(self, other: "PermissionStore") -> None:
        """Take over what another mount saved meanwhile, so that saving never drops its locks.

        Locks are united (the later end date wins); permission entries are only added for items
        this mount knows nothing about. Conflicting entries keep this mount's value."""
        for uuid, (at, until) in other.locked.items():
            mine = self.locked.get(uuid)
            if mine is None or from_iso(until) > from_iso(mine[1]):
                self.locked[uuid] = (at, until)
                self.dirty = True
        for uuid, perm in other.entries.items():
            if uuid not in self.entries:
                self.entries[uuid] = perm
                self.dirty = True

    def dumps(self) -> bytes:
        entries = {u: {"mode": f"{m:04o}", "uid": uid, "gid": gid} for u, (m, uid, gid) in sorted(self.entries.items())}
        return json.dumps({"version": 2, "entries": entries,
                           "locked": {u: {"at": at, "until": until} for u, (at, until) in sorted(self.locked.items())}},
                          indent=1).encode()

    def loads(self, raw: bytes) -> None:
        data = json.loads(raw)
        if data.get("version") not in (1, 2):
            raise ValueError(f"unsupported permissions file version {data.get('version')!r}")
        self.entries = {u: (int(e["mode"], 8) & 0o1777, int(e["uid"]), int(e["gid"]))
                        for u, e in data["entries"].items()}
        self.locked = {u: (str(e["at"]), str(e["until"])) for u, e in data.get("locked", {}).items()}
        for at, until in self.locked.values():
            from_iso(at), from_iso(until)  # validate: raises ValueError on malformed dates
        self.dirty = False
