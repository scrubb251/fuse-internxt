"""Permission handling: modes/owners are enforced by the kernel and persisted in a hidden JSON file."""

import errno
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from internxt_fuse.permissions import META_NAME, PermissionStore
from tests.conftest import mounted, needs_fuse

pytestmark = needs_fuse


def meta_json(mock):
    f = next((f for f in mock.files.values() if f["plainName"] + "." + f["type"] == META_NAME), None)
    return json.loads(mock.plaintext(f["uuid"])) if f else None


def test_defaults_and_no_meta_file_when_nothing_changed(mount):
    mp, mock = mount
    (mp / "d").mkdir()
    (mp / "d" / "f.txt").write_text("x")
    assert stat.S_IMODE((mp / "d").stat().st_mode) == 0o755
    assert stat.S_IMODE((mp / "d" / "f.txt").stat().st_mode) == 0o644
    assert meta_json(mock) is None


def test_chmod_is_persisted_and_survives_remount(tmp_path, mock):
    with mounted(tmp_path, mock, "m1") as (mp, fs, run):
        (mp / "secret.txt").write_text("s")
        (mp / "dir").mkdir()
        os.chmod(mp / "secret.txt", 0o600)
        os.chmod(mp / "dir", 0o700)
        assert stat.S_IMODE((mp / "secret.txt").stat().st_mode) == 0o600
        run(fs.flush_permissions)
        data = meta_json(mock)
        assert sorted(e["mode"] for e in data["entries"].values()) == ["0600", "0700"]
    with mounted(tmp_path, mock, "m2") as (mp, fs, run):
        assert stat.S_IMODE((mp / "secret.txt").stat().st_mode) == 0o600
        assert stat.S_IMODE((mp / "dir").stat().st_mode) == 0o700
        os.chmod(mp / "secret.txt", 0o644)  # back to default -> entry removed
        run(fs.flush_permissions)
        assert len(meta_json(mock)["entries"]) == 1


def test_permissions_follow_rename_and_move_and_vanish_on_delete(tmp_path, mock):
    with mounted(tmp_path, mock) as (mp, fs, run):
        (mp / "a.txt").write_text("a")
        os.chmod(mp / "a.txt", 0o640)
        (mp / "sub").mkdir()
        os.rename(mp / "a.txt", mp / "sub" / "b.txt")
        assert stat.S_IMODE((mp / "sub" / "b.txt").stat().st_mode) == 0o640
        os.unlink(mp / "sub" / "b.txt")
        run(fs.flush_permissions)
        assert meta_json(mock)["entries"] == {}


def test_content_rewrite_keeps_mode(tmp_path, mock):
    with mounted(tmp_path, mock) as (mp, fs, run):
        (mp / "a.txt").write_text("one")
        os.chmod(mp / "a.txt", 0o600)
        (mp / "a.txt").write_text("two")
        assert stat.S_IMODE((mp / "a.txt").stat().st_mode) == 0o600


def test_new_file_respects_umask_and_mode(tmp_path, mock):
    with mounted(tmp_path, mock) as (mp, fs, run):
        old = os.umask(0o077)
        try:
            fd = os.open(mp / "private", os.O_CREAT | os.O_WRONLY, 0o666)
            os.close(fd)
            os.mkdir(mp / "pd", 0o777)
        finally:
            os.umask(old)
        assert stat.S_IMODE((mp / "private").stat().st_mode) == 0o600
        assert stat.S_IMODE((mp / "pd").stat().st_mode) == 0o700


def test_meta_file_is_readonly_through_the_mount(tmp_path, mock):
    with mounted(tmp_path, mock) as (mp, fs, run):
        (mp / "x").write_text("x")
        os.chmod(mp / "x", 0o600)
        run(fs.flush_permissions)
        meta = mp / META_NAME
        assert META_NAME in os.listdir(mp)
        assert stat.S_IMODE(meta.stat().st_mode) == 0o444
        assert json.loads(meta.read_text())["version"] == 2
        for op in (lambda: open(meta, "w"), lambda: os.unlink(meta), lambda: os.chmod(meta, 0o666),
                   lambda: os.rename(meta, mp / "other"), lambda: os.rename(mp / "x", meta),
                   lambda: os.truncate(meta, 0)):
            with pytest.raises(PermissionError):
                op()
        with pytest.raises(PermissionError):
            (mp / META_NAME).write_text("{}")  # create over existing is also refused


@pytest.mark.skipif(os.getuid() != 0, reason="needs root to switch users")
def test_kernel_enforces_permissions_for_other_users(mock):
    # The unprivileged user must be able to traverse to the mountpoint, so use a dedicated directory
    # directly below /tmp instead of pytest's tmp_path (its parents may be private, e.g. under /root).
    tmp_path = Path(tempfile.mkdtemp(dir="/tmp", prefix="inxt-perm-"))
    os.chmod(tmp_path, 0o755)
    try:
        _kernel_enforces_permissions_for_other_users(tmp_path, mock)
    finally:
        shutil.rmtree(tmp_path, ignore_errors=True)


def _kernel_enforces_permissions_for_other_users(tmp_path, mock):
    with mounted(tmp_path, mock, allow_other=True) as (mp, fs, run):
        (mp / "private.txt").write_text("secret")
        os.chmod(mp / "private.txt", 0o600)
        (mp / "public.txt").write_text("hi")
        os.chmod(mp / "public.txt", 0o644)
        code = f"""
import os, sys
os.setgid(65534); os.setuid(65534)
res = {{}}
for name, flags in [("private.txt", os.O_RDONLY), ("public.txt", os.O_RDONLY), ("public.txt", os.O_WRONLY)]:
    try:
        os.close(os.open({str(mp)!r} + "/" + name, flags)); res[name + str(flags)] = "ok"
    except PermissionError:
        res[name + str(flags)] = "denied"
print(res)
"""
        out = subprocess.check_output([sys.executable, "-c", code], text=True)
        assert eval(out) == {"private.txt0": "denied", "public.txt0": "ok", "public.txt1": "denied"}


def test_store_roundtrip_and_defaults():
    s = PermissionStore(1000, 1000)
    s.set("u1", "file", (0o600, 1000, 1000))
    s.set("u2", "dir", (0o755, 1000, 1000))  # default -> not stored
    s.set("u3", "file", (0o644, 0, 0))  # different owner -> stored
    s2 = PermissionStore(1000, 1000)
    s2.loads(s.dumps())
    assert s2.entries == {"u1": (0o600, 1000, 1000), "u3": (0o644, 0, 0)}
    with pytest.raises(ValueError):
        s2.loads(b'{"version": 3, "entries": {}}')


# ---- loading errors -------------------------------------------------------

def _plant_meta(mock, content: bytes):
    """Put a (possibly broken) permissions file into the mock Drive root."""
    import hashlib

    from internxt_fuse import crypto
    import uuid as uuidlib

    idx = os.urandom(32)
    key = crypto.file_key(crypto.mnemonic_to_seed(__import__("tests.mock_internxt", fromlist=["x"]).MNEMONIC),
                          mock.creds.bucket, idx)
    ct = crypto.ctr_cipher(key, idx[:16]).update(content)
    fid = uuidlib.uuid4().hex[:24]
    mock.blobs[fid] = {"index": idx.hex(), "data": ct}
    u = str(uuidlib.uuid4())
    mock.files[u] = {"uuid": u, "plainName": ".internxt-fuse-permissions", "type": "json", "size": len(content),
                     "fileId": fid, "folderUuid": mock.creds.root_folder_uuid, "status": "EXISTS",
                     "modificationTime": "2026-01-01T00:00:00.000Z"}
    return u


def _serve_in_thread(fs, mp, ignore):
    """Mount `fs` and run cli.serve; returns (exit code, reports)."""
    import threading

    import pyfuse3
    import trio

    from internxt_fuse import cli

    reports = []

    def report(ok, text=""):
        reports.append((ok, text))
        if ok:
            pyfuse3.terminate()  # we only want to know that the mount came up

    pyfuse3.init(fs, str(mp), set(pyfuse3.default_options))
    result = {}
    t = threading.Thread(target=lambda: result.update(code=trio.run(cli.serve, fs, ignore, report)), daemon=True)
    t.start()
    t.join(10)
    pyfuse3.close(unmount=True)
    return result["code"], reports


@pytest.mark.parametrize("content", [b"not json", b'{"version": 99, "entries": {}}'])
def test_unreadable_permissions_file_aborts_mount(tmp_path, mock, content):
    from internxt_fuse.api import InternxtAPI
    from internxt_fuse.fs import InternxtFS

    _plant_meta(mock, content)
    mp = tmp_path / "m"
    mp.mkdir()
    fs = InternxtFS(InternxtAPI(mock.creds, save_path=None, transport=mock.transport), cache_dir=str(tmp_path))
    code, reports = _serve_in_thread(fs, mp, ignore=False)
    assert code == 1
    assert reports[0][0] is False and "ignore-permission-errors" in reports[0][1]


def test_ignore_flag_mounts_read_only_and_never_overwrites_broken_file(tmp_path, mock):
    broken = b"not json"
    u = _plant_meta(mock, broken)
    with mounted(tmp_path, mock) as (mp, fs, run):  # default_options only, no cli involved
        assert fs.perm_error is not None and fs.readonly
        for op in (lambda: (mp / "a").write_text("a"), lambda: (mp / "d").mkdir()):
            with pytest.raises(OSError) as e:
                op()
            assert e.value.errno == errno.EROFS  # WORM state unknown -> read-only
        assert os.listdir(mp) == [META_NAME]  # reading still works
        assert mock.plaintext(u) == broken  # remote file untouched

    from internxt_fuse.api import InternxtAPI
    from internxt_fuse.fs import InternxtFS

    mp2 = tmp_path / "m2"
    mp2.mkdir()
    fs2 = InternxtFS(InternxtAPI(mock.creds, save_path=None, transport=mock.transport), cache_dir=str(tmp_path))
    code, reports = _serve_in_thread(fs2, mp2, ignore=True)
    assert code == 0 and reports == [(True, "")]


def test_missing_permissions_file_is_not_an_error(tmp_path, mock):
    from internxt_fuse.api import InternxtAPI
    from internxt_fuse.fs import InternxtFS

    mp = tmp_path / "m"
    mp.mkdir()
    fs = InternxtFS(InternxtAPI(mock.creds, save_path=None, transport=mock.transport), cache_dir=str(tmp_path))
    code, reports = _serve_in_thread(fs, mp, ignore=False)
    assert code == 0 and reports == [(True, "")]
