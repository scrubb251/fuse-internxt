"""Permission handling: modes/owners are enforced by the kernel and persisted in a hidden JSON file."""

import json
import os
import stat
import subprocess
import sys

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
        assert json.loads(meta.read_text())["version"] == 1
        for op in (lambda: open(meta, "w"), lambda: os.unlink(meta), lambda: os.chmod(meta, 0o666),
                   lambda: os.rename(meta, mp / "other"), lambda: os.rename(mp / "x", meta),
                   lambda: os.truncate(meta, 0)):
            with pytest.raises(PermissionError):
                op()
        with pytest.raises(PermissionError):
            (mp / META_NAME).write_text("{}")  # create over existing is also refused


@pytest.mark.skipif(os.getuid() != 0, reason="needs root to switch users")
def test_kernel_enforces_permissions_for_other_users(tmp_path, mock):
    for d in [tmp_path, *tmp_path.parents]:  # let the unprivileged user traverse to the mountpoint
        if d != d.parent and str(d).startswith("/tmp"):
            os.chmod(d, os.stat(d).st_mode | 0o005)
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
        s2.loads(b'{"version": 2, "entries": {}}')
