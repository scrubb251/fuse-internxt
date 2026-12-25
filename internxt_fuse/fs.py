"""pyfuse3 filesystem on top of InternxtAPI.

Design
  * Inodes map 1:1 to Internxt folder/file UUIDs (kept in memory).
  * Directory listings are cached for `dir_ttl` seconds.
  * Read-only opens stream ranges straight from the network (AES-CTR allows
    decrypting at any offset) with a small read-ahead buffer.
  * Writable opens materialise the whole file in a local cache file; on
    flush/close a dirty file is encrypted and uploaded as a new network
    object and the Drive entry is created or replaced.
"""

from __future__ import annotations

import errno
import logging
import os
import shutil
import stat
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime

import pyfuse3
import trio

from .api import InternxtError, join_name
from .permissions import META_MODE, META_NAME, PermissionStore, Perm

TRASH_GRACE = 120.0  # seconds a just-trashed entry stays hidden even if the server still lists it

log = logging.getLogger("internxt_fuse")

READAHEAD = 4 * 1024 * 1024


@dataclass
class Node:
    inode: int
    kind: str  # "dir" | "file"
    name: str
    parent: int
    uuid: str | None  # None for files created locally but not yet uploaded
    size: int = 0
    mtime: float = 0.0
    file_id: str | None = None
    children: dict[str, int] | None = None
    listed_at: float = 0.0
    local_perm: Perm | None = None  # for files not uploaded yet (no uuid)


@dataclass
class OpenFile:
    node: Node
    refs: int = 0
    path: str | None = None  # local cache file (writable mode)
    dirty: bool = False
    upload_failed: bool = False  # the last upload attempt failed and nothing was written since
    buf_off: int = 0
    buf: bytes = b""
    lock: trio.Lock = field(default_factory=trio.Lock)


def _ts(item: dict) -> float:
    for k in ("modificationTime", "updatedAt", "createdAt"):
        v = item.get(k)
        if v:
            try:
                return datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp()
            except ValueError:
                pass
    return time.time()


def _valid_name(name) -> bool:
    """Names come from the server: reject anything the kernel/FUSE cannot represent safely."""
    return isinstance(name, str) and name not in ("", ".", "..") and "/" not in name and "\0" not in name


def _err(e: Exception) -> pyfuse3.FUSEError:
    if isinstance(e, pyfuse3.FUSEError):
        return e
    log.exception("backend error")
    if isinstance(e, InternxtError):
        return pyfuse3.FUSEError({404: errno.ENOENT, 409: errno.EEXIST, 402: errno.ENOSPC,
                                  403: errno.EACCES, 401: errno.EACCES}.get(e.status or 0, errno.EIO))
    return pyfuse3.FUSEError(errno.EIO)


SPACE_MARGIN = 64 * 1024 * 1024  # free space to keep beyond the size of a file that is cached locally


def _pread(path: str, off: int, size: int) -> bytes:
    fd = os.open(path, os.O_RDONLY)
    try:
        return os.pread(fd, size, off)
    finally:
        os.close(fd)


def _pwrite(path: str, off: int, buf: bytes) -> None:
    fd = os.open(path, os.O_WRONLY)
    try:
        view = memoryview(buf)
        while view:
            n = os.pwrite(fd, view, off)
            view, off = view[n:], off + n
    finally:
        os.close(fd)


def _write_chunk(f, chunk: bytes) -> None:
    f.write(chunk)


def _os_err(e: OSError, cache_dir: str) -> pyfuse3.FUSEError:
    if e.errno == errno.ENOSPC:
        log.error("no space left in the local cache directory %s (use --cache-dir to pick a bigger disk)", cache_dir)
        return pyfuse3.FUSEError(errno.ENOSPC)
    log.exception("local cache I/O error")
    return pyfuse3.FUSEError(e.errno or errno.EIO)


class InternxtFS(pyfuse3.Operations):
    supports_dot_lookup = False
    enable_writeback_cache = False

    def __init__(self, api, cache_dir: str | None = None, dir_ttl: float = 30.0,
                 worm_retention: float = 2 * 365 * 86400, worm_exclude: list[str] | None = None):
        super().__init__()
        self.api = api
        self.worm_exclude_paths = worm_exclude or []  # folders (with subfolders) where no NEW locks are created
        self.worm_excluded: set[str] = set()  # their uuids, resolved at startup; per mount, not persisted
        self.startup_error: Exception | None = None
        self.worm_retention = worm_retention  # seconds a file stays locked; 0 = WORM not enabled (no new locks)
        self.now = time.time  # replaceable clock (tests)
        self.readonly = False  # set when the permissions (and thus WORM flags) could not be loaded
        self.dir_ttl = dir_ttl
        self.cache_dir = cache_dir or tempfile.mkdtemp(prefix="internxt-fuse-")
        self.uid, self.gid = os.getuid(), os.getgid()
        self.perms = PermissionStore(self.uid, self.gid)
        self._perm_changed_at = 0.0
        self._perm_lock = trio.Lock()
        self._perms_ready = trio.Event()
        self.perm_error: Exception | None = None  # set when the permissions file could not be loaded
        self._meta: dict = {}  # uuid / file_id of the permissions file in the Drive
        root = Node(pyfuse3.ROOT_INODE, "dir", "", pyfuse3.ROOT_INODE, api.root_uuid, mtime=time.time())
        self.nodes: dict[int, Node] = {root.inode: root}
        self.by_uuid: dict[str, int] = {api.root_uuid: root.inode}
        self.next_inode = pyfuse3.ROOT_INODE + 1
        self.open_files: dict[int, OpenFile] = {}  # by inode; fh == inode
        self.dir_handles: dict[int, list[tuple[str, int]]] = {}
        self.next_dh = 1
        self._trashed: dict[str, float] = {}  # uuid -> monotonic time we trashed it (see TRASH_GRACE)

    # ------------------------------------------------------------------ util

    def _node(self, inode: int) -> Node:
        try:
            return self.nodes[inode]
        except KeyError:
            raise pyfuse3.FUSEError(errno.ENOENT)

    def _upsert(self, parent: Node, kind: str, name: str, uuid: str, item: dict) -> Node:
        ino = self.by_uuid.get(uuid)
        if ino is None:
            ino, self.next_inode = self.next_inode, self.next_inode + 1
            self.by_uuid[uuid] = ino
            self.nodes[ino] = Node(ino, kind, name, parent.inode, uuid)
        n = self.nodes[ino]
        n.name, n.parent = name, parent.inode
        if ino not in self.open_files or not self.open_files[ino].dirty:
            n.mtime = _ts(item)
            if kind == "file":
                n.size = int(item.get("size") or 0)
                n.file_id = item.get("fileId")
        return n

    async def _children(self, d: Node) -> dict[str, int]:
        if d.kind != "dir":
            raise pyfuse3.FUSEError(errno.ENOTDIR)
        if d.children is not None and time.monotonic() - d.listed_at < self.dir_ttl:
            return d.children
        try:
            folders, files = await self.api.list_folder(d.uuid)
        except Exception as e:
            raise _err(e)
        now = time.monotonic()
        self._trashed = {u: t for u, t in self._trashed.items() if now - t < TRASH_GRACE}

        def gone(item: dict) -> bool:
            # the listing can lag behind a trash call and still return the entry for a moment
            return item.get("uuid") in self._trashed or item.get("status") in ("TRASHED", "DELETED")

        folders = [f for f in folders if not gone(f)]
        files = [f for f in files if not gone(f)]
        kids: dict[str, int] = {}
        for f in folders:
            name = f.get("plainName") or f.get("name")
            if not _valid_name(name):
                log.warning("ignoring folder with invalid name %r", name)
                continue
            kids[name] = self._upsert(d, "dir", name, f["uuid"], f).inode
        for f in files:
            base = f.get("plainName") or f.get("name")
            name = join_name(base, f.get("type")) if isinstance(base, str) else None
            if not _valid_name(name):
                log.warning("ignoring file with invalid name %r", name)
                continue
            kids[name] = self._upsert(d, "file", name, f["uuid"], f).inode
        # keep local files that are not uploaded yet
        for name, ino in (d.children or {}).items():
            n = self.nodes.get(ino)
            if n and n.uuid is None and name not in kids:
                kids[name] = ino
        d.children, d.listed_at = kids, time.monotonic()
        return kids

    def _attr(self, n: Node) -> pyfuse3.EntryAttributes:
        a = pyfuse3.EntryAttributes()
        a.st_ino = n.inode
        a.generation = 0
        a.entry_timeout = a.attr_timeout = 5
        mode, uid, gid = self._perm(n)
        if n.kind == "dir":
            a.st_mode, a.st_nlink, a.st_size = stat.S_IFDIR | mode, 2, 4096
        else:
            of = self.open_files.get(n.inode)
            size = os.path.getsize(of.path) if of and of.path else n.size
            a.st_mode, a.st_nlink, a.st_size = stat.S_IFREG | mode, 1, size
            if self._is_meta(n):
                a.st_mode = META_MODE
        a.st_uid, a.st_gid = uid, gid
        a.st_blksize = 512 * 1024
        a.st_blocks = (a.st_size + 511) // 512
        ns = int(n.mtime * 1e9)
        a.st_atime_ns = a.st_mtime_ns = a.st_ctime_ns = ns
        return a

    async def _child(self, parent_inode: int, name: bytes) -> Node:
        kids = await self._children(self._node(parent_inode))
        ino = kids.get(os.fsdecode(name))
        if ino is None:
            raise pyfuse3.FUSEError(errno.ENOENT)
        return self.nodes[ino]

    # ---------------------------------------------------------- permissions

    def _is_meta(self, n: Node) -> bool:
        return n.parent == pyfuse3.ROOT_INODE and n.name == META_NAME and n.kind == "file"

    def _deny_meta(self, n: Node) -> None:
        if self._is_meta(n):
            raise pyfuse3.FUSEError(errno.EACCES)

    def _perm(self, n: Node) -> Perm:
        return self.perms.get(n.uuid, n.kind, n.local_perm)

    def _set_perm(self, n: Node, perm: Perm) -> None:
        if n.uuid is None:
            n.local_perm = perm
            return
        self.perms.set(n.uuid, n.kind, perm)
        self._perm_changed_at = time.monotonic()

    def _initial_perm(self, n: Node, mode: int, ctx) -> None:
        """Owner and mode of a newly created item (umask applied)."""
        mode = mode & ~getattr(ctx, "umask", 0o022) & 0o7777
        self._set_perm(n, (mode, ctx.uid, ctx.gid))

    def init(self):
        # pyfuse3 calls this synchronously inside the trio loop, before requests are served.
        trio.lowlevel.spawn_system_task(self._startup)

    async def _startup(self) -> None:
        await self._load_permissions()
        if self.perm_error is not None:
            # Without the permissions file the WORM flags are unknown, so nothing may be changed.
            self.readonly = True
            log.warning("permissions file not loaded: mount is READ-ONLY")
        elif self.worm_exclude_paths:
            try:
                for path in self.worm_exclude_paths:
                    self.worm_excluded.add((await self._resolve_dir(path)).uuid)
            except Exception as e:
                log.exception("could not resolve --worm-exclude")
                self.startup_error = e
        self._perms_ready.set()
        await self._perm_flusher()

    async def _resolve_dir(self, path: str) -> Node:
        node = self.nodes[pyfuse3.ROOT_INODE]
        parts = [p for p in path.split("/") if p]
        if not parts:
            raise ValueError("--worm-exclude must not be the root folder (to switch WORM off completely, omit --worm)")
        for part in parts:
            ino = (await self._children(node)).get(part)
            if ino is None or self.nodes[ino].kind != "dir":
                raise ValueError(f"Excluded folder {path!r} does not exist in the Drive")
            node = self.nodes[ino]
        return node

    def _worm_applies(self, n: Node) -> bool:
        """New locks are created unless WORM is off or n lies in an excluded folder (existing locks always hold)."""
        if self.worm_retention <= 0:
            return False
        cur = n
        while True:
            if cur.uuid is not None and cur.uuid in self.worm_excluded:
                return False
            if cur.inode == pyfuse3.ROOT_INODE:
                return True
            cur = self.nodes[cur.parent]

    # ------------------------------------------------------------------ WORM

    def _check_writable(self) -> None:
        if self.readonly:
            raise pyfuse3.FUSEError(errno.EROFS)

    def _is_locked(self, n: Node) -> bool:
        return self.perms.is_locked(n.uuid, self.now())

    def _deny_locked(self, n: Node) -> None:
        if self._is_locked(n):
            raise pyfuse3.FUSEError(errno.EPERM)

    async def _dir_has_locked(self, d: Node) -> bool:
        for ino in (await self._children(d)).values():
            k = self.nodes[ino]
            if (k.kind == "file" and self._is_locked(k)) or (k.kind == "dir" and await self._dir_has_locked(k)):
                return True
        return False

    async def _maybe_lock(self, n: Node) -> None:
        """Lock a file once nobody has write permission any more. Saved before returning."""
        if n.kind != "file" or n.uuid is None or self._is_locked(n) or self._is_meta(n) or not self._worm_applies(n):
            return
        if self._perm(n)[0] & 0o222:
            return
        self.perms.lock(n.uuid, self.now(), self.worm_retention)
        try:
            await self.flush_permissions(strict=True)
        except Exception:
            self.perms.unlock(n.uuid)
            raise pyfuse3.FUSEError(errno.EIO)
        log.info("locked %s until %s (WORM)", n.name, self.perms.locked[n.uuid][1])

    async def wait_ready(self) -> None:
        """Wait until the permission file has been loaded (check `perm_error` afterwards)."""
        await self._perms_ready.wait()

    async def _ready(self) -> None:
        """Requests wait until the permission file has been loaded."""
        await self._perms_ready.wait()

    async def _load_permissions(self) -> None:
        root = self.nodes[pyfuse3.ROOT_INODE]
        try:
            kids = await self._children(root)
            ino = kids.get(META_NAME)
            if ino is None:
                return
            n = self.nodes[ino]
            self._meta = {"uuid": n.uuid, "file_id": n.file_id}
            raw = b"".join([c async for c in self.api.download(n.file_id)]) if n.file_id else b""
            if raw.strip():
                self.perms.loads(raw)
            log.info("loaded %d permission entries", len(self.perms.entries))
        except Exception as e:
            log.exception("could not load %s; permissions stay at defaults and will NOT be saved", META_NAME)
            self.perm_error = e
            self.perms.loaded_ok = False

    async def _merge_remote_permissions(self) -> None:
        """Another mount may have saved the permissions file since we loaded it: merge instead of overwriting."""
        root = self.nodes[pyfuse3.ROOT_INODE]
        _, files = await self.api.list_folder(root.uuid)
        item = next((f for f in files
                     if join_name(f.get("plainName") or f.get("name"), f.get("type")) == META_NAME), None)
        if item is None or item.get("fileId") == self._meta.get("file_id"):
            return
        raw = b"".join([c async for c in self.api.download(item["fileId"])]) if item.get("fileId") else b""
        if raw.strip():
            other = PermissionStore(self.uid, self.gid)
            other.loads(raw)  # unreadable remote file: raises, nothing is overwritten
            self.perms.merge_remote(other)
            log.warning("permissions file was changed by another mount; merged its locks")
        self._meta = {"uuid": item["uuid"], "file_id": item.get("fileId")}

    async def flush_permissions(self, strict: bool = False) -> None:
        """Save the permissions file. With strict=True failures are raised instead of retried later."""
        if not self.perms.dirty:
            return
        if not self.perms.loaded_ok:
            if strict:
                raise RuntimeError("permissions file was not loaded")
            return
        async with self._perm_lock:
            if not self.perms.dirty:
                return
            self.perms.dirty = False
            fd, path = tempfile.mkstemp(dir=self.cache_dir)
            try:
                await self._merge_remote_permissions()
                self.perms.prune(self.now())
                raw = self.perms.dumps()
                with os.fdopen(fd, "wb") as f:
                    f.write(raw)
                file_id = await self.api.upload(path)
                root = self.nodes[pyfuse3.ROOT_INODE]
                try:
                    if self._meta.get("uuid"):
                        await self.api.replace_file(self._meta["uuid"], file_id, len(raw))
                    else:
                        raise InternxtError("no meta file yet", 404)
                except InternxtError as e:
                    if e.status != 404:
                        raise
                    item = await self.api.create_file_entry(root.uuid, META_NAME, len(raw), file_id)
                    self._meta["uuid"] = item["uuid"]
                self._meta["file_id"] = file_id
                root.listed_at = 0.0  # pick the new file up on next listing
            except Exception:
                self.perms.dirty = True
                log.exception("could not save permissions, will retry")
                if strict:
                    raise
            finally:
                os.unlink(path)

    async def _perm_flusher(self) -> None:
        while True:
            await trio.sleep(1)
            if self.perms.dirty and time.monotonic() - self._perm_changed_at >= 2:
                await self.flush_permissions()

    # ------------------------------------------------------------- metadata

    async def lookup(self, parent_inode, name, ctx=None):
        await self._ready()
        return self._attr(await self._child(parent_inode, name))

    async def getattr(self, inode, ctx=None):
        await self._ready()
        return self._attr(self._node(inode))

    async def setattr(self, inode, attr, fields, fh, ctx):
        await self._ready()
        n = self._node(inode)
        changing = (fields.update_size or fields.update_mode or fields.update_uid or fields.update_gid
                    or fields.update_mtime or fields.update_atime)
        if changing:
            self._check_writable()
            self._deny_locked(n)
        if fields.update_size or fields.update_mode or fields.update_uid or fields.update_gid:
            self._deny_meta(n)
        if fields.update_mode or fields.update_uid or fields.update_gid:
            old_perm = mode, uid, gid = self._perm(n)
            if fields.update_mode:
                mode = attr.st_mode & 0o7777
            if fields.update_uid:
                uid = attr.st_uid
            if fields.update_gid:
                gid = attr.st_gid
            self._set_perm(n, (mode, uid, gid))
            if fields.update_mode and n.kind == "file":
                try:
                    of = self.open_files.get(n.inode)
                    if of and of.dirty and not mode & 0o222 and self._worm_applies(n):
                        await self._commit(of)  # lock only after the data is safely stored
                    await self._maybe_lock(n)
                except BaseException:
                    self._set_perm(n, old_perm)
                    raise
        if fields.update_size:
            if n.kind == "dir":
                raise pyfuse3.FUSEError(errno.EISDIR)
            of = await self._materialize(n)
            try:
                async with of.lock:
                    grow = attr.st_size - os.path.getsize(of.path)
                    if grow > 0:
                        self._check_cache_space(grow)
                    try:
                        await trio.to_thread.run_sync(os.truncate, of.path, attr.st_size)
                    except OSError as e:
                        raise _os_err(e, self.cache_dir)
                of.dirty, of.upload_failed = True, False
                n.mtime = time.time()
                if of.refs == 0:
                    await self._commit(of)
            finally:
                if of.refs == 0:
                    self._drop(of)
        if fields.update_mtime:
            n.mtime = attr.st_mtime_ns / 1e9  # kept locally only
        return self._attr(n)

    async def statfs(self, ctx):
        s = pyfuse3.StatvfsData()
        try:
            used, total = await self.api.usage()
        except Exception:
            used, total = 0, 1 << 40
        bs = 4096
        s.f_bsize = s.f_frsize = bs
        s.f_blocks = max(total, used) // bs
        s.f_bfree = s.f_bavail = max(total - used, 0) // bs
        s.f_files, s.f_ffree, s.f_favail = 1 << 20, 1 << 20, 1 << 20
        s.f_namemax = 255
        return s

    async def opendir(self, inode, ctx):
        await self._ready()
        kids = await self._children(self._node(inode))
        dh, self.next_dh = self.next_dh, self.next_dh + 1
        self.dir_handles[dh] = sorted(kids.items())
        return dh

    async def readdir(self, fh, start_id, token):
        entries = self.dir_handles.get(fh, [])
        for i in range(start_id, len(entries)):
            name, ino = entries[i]
            if ino not in self.nodes:
                continue
            if not pyfuse3.readdir_reply(token, os.fsencode(name), self._attr(self.nodes[ino]), i + 1):
                return

    async def releasedir(self, fh):
        self.dir_handles.pop(fh, None)

    # ------------------------------------------------------------ mutations

    async def mkdir(self, parent_inode, name, mode, ctx):
        await self._ready()
        self._check_writable()
        parent = self._node(parent_inode)
        kids = await self._children(parent)
        sname = os.fsdecode(name)
        if sname in kids:
            raise pyfuse3.FUSEError(errno.EEXIST)
        try:
            item = await self.api.create_folder(parent.uuid, sname)
        except Exception as e:
            raise _err(e)
        n = self._upsert(parent, "dir", sname, item["uuid"], item)
        self._initial_perm(n, mode, ctx)
        n.children, n.listed_at = {}, time.monotonic()
        kids[sname] = n.inode
        return self._attr(n)

    async def _remove(self, parent_inode, name, kind):
        parent = self._node(parent_inode)
        self._check_writable()
        n = await self._child(parent_inode, name)
        self._deny_meta(n)
        self._deny_locked(n)
        if kind == "dir":
            if n.kind != "dir":
                raise pyfuse3.FUSEError(errno.ENOTDIR)
            if await self._children(n):
                raise pyfuse3.FUSEError(errno.ENOTEMPTY)
        elif n.kind == "dir":
            raise pyfuse3.FUSEError(errno.EISDIR)
        if n.uuid:
            try:
                await self.api.trash(n.uuid, "folder" if kind == "dir" else "file")
            except Exception as e:
                raise _err(e)
            self._trashed[n.uuid] = time.monotonic()
            self.by_uuid.pop(n.uuid, None)
            self.perms.discard(n.uuid)
        parent.children.pop(n.name, None)
        if n.inode not in self.open_files:
            self.nodes.pop(n.inode, None)
        else:
            n.uuid = None  # still open: becomes an anonymous local file

    async def unlink(self, parent_inode, name, ctx):
        await self._remove(parent_inode, name, "file")

    async def rmdir(self, parent_inode, name, ctx):
        await self._remove(parent_inode, name, "dir")

    async def rename(self, old_parent, old_name, new_parent, new_name, flags, ctx):
        if flags:
            raise pyfuse3.FUSEError(errno.EINVAL)
        src_dir, dst_dir = self._node(old_parent), self._node(new_parent)
        n = await self._child(old_parent, old_name)
        dst_kids = await self._children(dst_dir)
        sname = os.fsdecode(new_name)
        self._check_writable()
        self._deny_meta(n)
        self._deny_locked(n)
        if n.kind == "dir" and self.perms.has_active_locks(self.now()) and await self._dir_has_locked(n):
            raise pyfuse3.FUSEError(errno.EPERM)
        if old_parent != new_parent or sname != n.name:
            if new_parent == pyfuse3.ROOT_INODE and sname == META_NAME:
                raise pyfuse3.FUSEError(errno.EACCES)
        if sname in dst_kids and dst_kids[sname] != n.inode:
            target = self.nodes[dst_kids[sname]]
            if target.kind != n.kind:
                raise pyfuse3.FUSEError(errno.EISDIR if target.kind == "dir" else errno.ENOTDIR)
            await self._remove(new_parent, new_name, target.kind)
        try:
            if n.uuid is not None:
                if old_parent == new_parent:
                    await (self.api.rename_folder if n.kind == "dir" else self.api.rename_file)(n.uuid, sname)
                else:
                    mover = self.api.move_folder if n.kind == "dir" else self.api.move_file
                    await mover(n.uuid, dst_dir.uuid, sname)
        except Exception as e:
            raise _err(e)
        src_dir.children.pop(n.name, None)
        n.name, n.parent = sname, dst_dir.inode
        dst_kids[sname] = n.inode

    # ------------------------------------------------------------- file I/O

    def _get_open(self, n: Node) -> OpenFile:
        of = self.open_files.get(n.inode)
        if of is None:
            of = self.open_files[n.inode] = OpenFile(n)
        return of

    def _check_cache_space(self, needed: int) -> None:
        """Fail early with ENOSPC when the local cache cannot hold `needed` more bytes."""
        try:
            free = shutil.disk_usage(self.cache_dir).free
        except OSError:
            return
        if free < needed + SPACE_MARGIN:
            log.error("not enough local space in %s: need %d MiB (+%d MiB reserve), %d MiB free; "
                      "use --cache-dir to pick a bigger disk", self.cache_dir, needed >> 20,
                      SPACE_MARGIN >> 20, free >> 20)
            raise pyfuse3.FUSEError(errno.ENOSPC)

    async def _materialize(self, n: Node, truncate: bool = False) -> OpenFile:
        of = self._get_open(n)
        async with of.lock:
            if of.path is None:
                if n.file_id and n.size and not truncate:
                    self._check_cache_space(n.size)
                fd, path = tempfile.mkstemp(dir=self.cache_dir)
                try:
                    with os.fdopen(fd, "wb") as f:
                        if n.file_id and n.size and not truncate:
                            async for chunk in self.api.download(n.file_id):
                                await trio.to_thread.run_sync(_write_chunk, f, chunk)
                except BaseException as e:
                    os.unlink(path)
                    if isinstance(e, OSError):
                        raise _os_err(e, self.cache_dir)
                    if isinstance(e, Exception):
                        raise _err(e)
                    raise
                of.path, of.buf = path, b""
                if truncate:
                    of.dirty, of.upload_failed = True, False
        return of

    async def open(self, inode, flags, ctx):
        await self._ready()
        n = self._node(inode)
        writable = flags & (os.O_WRONLY | os.O_RDWR)
        if writable:
            self._check_writable()
            self._deny_meta(n)
            self._deny_locked(n)
            of = await self._materialize(n, truncate=bool(flags & os.O_TRUNC))
        else:
            of = self._get_open(n)
        of.refs += 1
        fi = pyfuse3.FileInfo(fh=inode)
        fi.keep_cache = False
        return fi

    async def create(self, parent_inode, name, mode, flags, ctx):
        await self._ready()
        parent = self._node(parent_inode)
        kids = await self._children(parent)
        sname = os.fsdecode(name)
        if sname in kids:
            raise pyfuse3.FUSEError(errno.EEXIST)
        self._check_writable()
        if parent.inode == pyfuse3.ROOT_INODE and sname == META_NAME:
            raise pyfuse3.FUSEError(errno.EACCES)
        ino, self.next_inode = self.next_inode, self.next_inode + 1
        n = self.nodes[ino] = Node(ino, "file", sname, parent.inode, None, mtime=time.time())
        kids[sname] = ino
        self._initial_perm(n, mode, ctx)
        of = await self._materialize(n, truncate=True)
        of.refs += 1
        return pyfuse3.FileInfo(fh=ino), self._attr(n)

    async def read(self, fh, off, size):
        of = self.open_files[fh]
        if of.path:
            try:
                return await trio.to_thread.run_sync(_pread, of.path, off, size)
            except OSError as e:
                raise _os_err(e, self.cache_dir)
        n = of.node
        if off >= n.size or not n.file_id:
            return b""
        async with of.lock:
            if not (of.buf_off <= off and off + size <= of.buf_off + len(of.buf)):
                want = min(max(size, READAHEAD), n.size - off)
                try:
                    data = b"".join([c async for c in self.api.download(n.file_id, off, want)])
                except Exception as e:
                    raise _err(e)
                of.buf_off, of.buf = off, data
            s = off - of.buf_off
            return of.buf[s:s + size]

    async def write(self, fh, off, buf):
        of = self.open_files[fh]
        if of.path is None:
            raise pyfuse3.FUSEError(errno.EBADF)
        self._check_writable()
        self._deny_locked(of.node)
        # The lock keeps writes from changing the file while _commit uploads it.
        async with of.lock:
            try:
                await trio.to_thread.run_sync(_pwrite, of.path, off, bytes(buf))
            except OSError as e:
                raise _os_err(e, self.cache_dir)
            of.dirty, of.upload_failed = True, False
        of.node.mtime = time.time()
        return len(buf)

    async def _commit(self, of: OpenFile) -> None:
        """Upload a dirty cache file and create/replace the Drive entry."""
        n = of.node
        parent = self.nodes.get(n.parent)
        if parent is None or (n.uuid is None and n.name not in (parent.children or {})):
            of.dirty = False  # deleted while open
            return
        self._deny_locked(n)
        async with of.lock:
            size = os.path.getsize(of.path)
            try:
                file_id = await self.api.upload(of.path)
                if n.uuid is None:
                    item = await self.api.create_file_entry(parent.uuid, n.name, size, file_id)
                    n.uuid = item["uuid"]
                    self.by_uuid[n.uuid] = n.inode
                    if n.local_perm:
                        self._set_perm(n, n.local_perm)
                        n.local_perm = None
                else:
                    await self.api.replace_file(n.uuid, file_id, size)
            except Exception as e:
                of.upload_failed = True
                raise _err(e)
            n.size, n.file_id, n.mtime = size, file_id, time.time()
            of.dirty = False
        await self._maybe_lock(n)  # created/written read-only: now final

    async def flush(self, fh):
        of = self.open_files.get(fh)
        if of and of.dirty:
            await self._commit(of)

    async def fsync(self, fh, datasync):
        await self.flush(fh)

    def _drop(self, of: OpenFile) -> None:
        if of.path:
            try:
                os.unlink(of.path)
            except FileNotFoundError:
                pass
        self.open_files.pop(of.node.inode, None)
        n = of.node
        if n.uuid is None and n.inode in self.nodes and n.name not in (self.nodes[n.parent].children or {}):
            self.nodes.pop(n.inode, None)

    async def release(self, fh):
        of = self.open_files.get(fh)
        if not of:
            return
        of.refs -= 1
        if of.refs <= 0:
            if of.dirty and of.upload_failed:
                # flush() already reported this failure to the application; do not start the whole
                # (possibly very long) upload over again without a new write.
                log.error("upload of %s failed, local copy kept at %s", of.node.name, of.path)
                of.path = None  # keep the file on disk for recovery
            elif of.dirty:
                try:
                    await self._commit(of)
                except pyfuse3.FUSEError:
                    log.error("upload of %s failed, local copy kept at %s", of.node.name, of.path)
                    of.path = None  # keep the file on disk for recovery
            self._drop(of)
