"""WORM folders: a file becomes final once nobody has write permission any more."""

import errno
import os
import stat

import pytest

from internxt_fuse.permissions import META_NAME
from tests.conftest import mounted, needs_fuse
from tests.test_permissions import _plant_meta, meta_json

pytestmark = needs_fuse


@pytest.fixture()
def worm(tmp_path, mock):
    """Drive with /Archiv (WORM) and /Normal; yields (mp, fs, run, mock). Tests are run as root,
    so every refusal below comes from the module and not from the kernel permission check."""
    with mounted(tmp_path, mock, "setup") as (mp, fs, run):
        (mp / "Archiv").mkdir()
        (mp / "Normal").mkdir()
    with mounted(tmp_path, mock, "mnt", worm_dirs=["/Archiv"]) as (mp, fs, run):
        yield mp, fs, run, mock


def eperm(op):
    with pytest.raises(OSError) as e:
        op()
    assert e.value.errno == errno.EPERM, e.value


def test_chmod_readonly_locks_file_and_persists_flag(worm):
    mp, fs, run, mock = worm
    (mp / "Archiv" / "a.txt").write_text("final")
    os.chmod(mp / "Archiv" / "a.txt", 0o444)
    data = meta_json(mock)  # saved before chmod returned, no explicit flush
    assert len(data["worm_dirs"]) == 1
    (lock,) = data["locked"].values()
    assert lock["at"].endswith("Z") and lock["at"].startswith("20")
    f = mp / "Archiv" / "a.txt"
    eperm(lambda: open(f, "w"))
    eperm(lambda: open(f, "a"))
    eperm(lambda: os.truncate(f, 0))
    eperm(lambda: os.unlink(f))
    eperm(lambda: os.rename(f, mp / "Archiv" / "b.txt"))
    eperm(lambda: os.rename(f, mp / "Normal" / "b.txt"))
    eperm(lambda: os.chmod(f, 0o644))  # not even the owner/root can re-enable writing
    eperm(lambda: os.chown(f, 1, 1))
    eperm(lambda: os.utime(f, (1, 1)))
    (mp / "Archiv" / "other.txt").write_text("x")
    eperm(lambda: os.rename(mp / "Archiv" / "other.txt", f))  # cannot be replaced either
    assert f.read_text() == "final"


def test_not_locked_outside_worm_folder_or_while_writable(worm):
    mp, fs, run, mock = worm
    (mp / "Normal" / "n.txt").write_text("1")
    os.chmod(mp / "Normal" / "n.txt", 0o444)
    (mp / "Normal" / "n.txt").unlink()  # fine, not a WORM folder
    (mp / "Archiv" / "w.txt").write_text("1")
    os.chmod(mp / "Archiv" / "w.txt", 0o644)
    os.chmod(mp / "Archiv" / "w.txt", 0o464)  # someone (group) still has write permission
    (mp / "Archiv" / "w.txt").unlink()
    assert meta_json(mock)["locked"] == {}


def test_create_with_readonly_mode_locks_after_close(worm):
    mp, fs, run, mock = worm
    fd = os.open(mp / "Archiv" / "c.txt", os.O_CREAT | os.O_WRONLY, 0o444)
    os.write(fd, b"data")  # still writable through the open descriptor
    os.write(fd, b" more")
    assert not meta_json(mock) or not meta_json(mock)["locked"]
    os.close(fd)
    assert (mp / "Archiv" / "c.txt").read_text() == "data more"
    assert len(meta_json(mock)["locked"]) == 1
    eperm(lambda: open(mp / "Archiv" / "c.txt", "w"))


def test_chmod_with_data_still_in_open_descriptor_commits_first(worm):
    mp, fs, run, mock = worm
    fd = os.open(mp / "Archiv" / "d.txt", os.O_CREAT | os.O_WRONLY, 0o644)
    os.write(fd, b"first")
    os.chmod(mp / "Archiv" / "d.txt", 0o444)  # data is uploaded, then locked
    with pytest.raises(OSError) as e:
        os.write(fd, b"later")
    assert e.value.errno == errno.EPERM
    os.close(fd)
    assert (mp / "Archiv" / "d.txt").read_text() == "first"


def test_lock_survives_remount_even_without_worm_option(tmp_path, mock):
    # pyfuse3 supports one mount per process, so mounts are strictly sequential
    with mounted(tmp_path, mock, "m1") as (mp, fs, run):
        (mp / "Archiv").mkdir()
    with mounted(tmp_path, mock, "m2", worm_dirs=["/Archiv"]) as (mp, fs, run):
        (mp / "Archiv" / "k.txt").write_text("keep")
        os.chmod(mp / "Archiv" / "k.txt", 0o400)
    with mounted(tmp_path, mock, "m3") as (mp2, fs2, run2):  # no worm_dirs argument
        eperm(lambda: open(mp2 / "Archiv" / "k.txt", "w"))
        eperm(lambda: os.unlink(mp2 / "Archiv" / "k.txt"))
        eperm(lambda: os.rmdir(mp2 / "Archiv"))
        (mp2 / "Archiv" / "new.txt").write_text("x")  # folder is still WORM: new file lockable
        os.chmod(mp2 / "Archiv" / "new.txt", 0o444)
        assert len(meta_json(mock)["locked"]) == 2


def test_folders_in_worm_tree(worm):
    mp, fs, run, mock = worm
    eperm(lambda: os.rename(mp / "Archiv", mp / "Archiv2"))
    eperm(lambda: os.rename(mp / "Archiv", mp / "Normal" / "Archiv"))
    eperm(lambda: os.rmdir(mp / "Archiv"))
    (mp / "Archiv" / "sub").mkdir()
    (mp / "Archiv" / "sub" / "f.txt").write_text("1")
    os.rename(mp / "Archiv" / "sub", mp / "Archiv" / "sub2")  # no locked content yet
    os.chmod(mp / "Archiv" / "sub2" / "f.txt", 0o444)  # nested folders inherit WORM
    assert len(meta_json(mock)["locked"]) == 1
    eperm(lambda: os.rename(mp / "Archiv" / "sub2", mp / "Archiv" / "sub3"))  # contains a locked file
    eperm(lambda: os.rename(mp / "Archiv" / "sub2", mp / "Normal" / "sub2"))
    (mp / "Archiv" / "empty").mkdir()
    os.rmdir(mp / "Archiv" / "empty")  # structure without locked files stays editable


def test_readonly_file_moved_into_worm_folder_gets_locked(worm):
    mp, fs, run, mock = worm
    (mp / "Normal" / "m.txt").write_text("m")
    os.chmod(mp / "Normal" / "m.txt", 0o444)
    os.rename(mp / "Normal" / "m.txt", mp / "Archiv" / "m.txt")
    assert len(meta_json(mock)["locked"]) == 1
    eperm(lambda: os.unlink(mp / "Archiv" / "m.txt"))


def test_lock_not_granted_if_flag_cannot_be_saved(worm, monkeypatch):
    mp, fs, run, mock = worm
    (mp / "Archiv" / "x.txt").write_text("x")

    async def boom(path):
        raise RuntimeError("network down")

    monkeypatch.setattr(fs.api, "upload", boom)
    with pytest.raises(OSError) as e:
        os.chmod(mp / "Archiv" / "x.txt", 0o444)
    assert e.value.errno == errno.EIO
    monkeypatch.undo()
    assert stat.S_IMODE(os.stat(mp / "Archiv" / "x.txt").st_mode) == 0o644  # mode rolled back
    (mp / "Archiv" / "x.txt").write_text("still writable")
    assert not meta_json(mock) or not meta_json(mock)["locked"]


def test_unknown_worm_dir_fails_startup(tmp_path, mock):
    with mounted(tmp_path, mock, worm_dirs=["/gibt-es-nicht"]) as (mp, fs, run):
        assert fs.startup_error is not None and "gibt-es-nicht" in str(fs.startup_error)
    with mounted(tmp_path, mock, "m2", worm_dirs=["/"]) as (mp, fs, run):
        assert fs.startup_error is not None


def test_worm_option_ignored_when_mount_is_read_only(tmp_path, mock):
    _plant_meta(mock, b"not json")
    with mounted(tmp_path, mock, worm_dirs=["/x"]) as (mp, fs, run):
        assert fs.readonly and fs.startup_error is None
        assert fs.perms.worm_dirs == set()


def test_old_version_1_file_is_still_read(tmp_path, mock):
    _plant_meta(mock, b'{"version": 1, "entries": {}}')
    with mounted(tmp_path, mock) as (mp, fs, run):
        assert fs.perm_error is None
        (mp / "a").write_text("a")
