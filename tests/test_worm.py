"""WORM: a file becomes final once nobody has write permission any more (for a fixed retention time)."""

import errno
import json
import os
import stat

import pytest

from internxt_fuse.permissions import META_NAME, from_iso, parse_duration
from tests.conftest import mounted, needs_fuse
from tests.test_permissions import _plant_meta, meta_json

HOUR = 3600


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def eperm(op):
    with pytest.raises(OSError) as e:
        op()
    assert e.value.errno == errno.EPERM, e.value


def denied_write(op):
    """Opening or truncating a read-only file for writing. As root only the module can refuse (EPERM); as a normal
    user the kernel permission check (default_permissions) may refuse first (EACCES)."""
    if os.geteuid() == 0:
        return eperm(op)
    with pytest.raises(OSError) as e:
        op()
    assert e.value.errno in (errno.EPERM, errno.EACCES), e.value


@pytest.fixture()
def clock():
    return Clock()


@pytest.fixture()
def worm(tmp_path, mock, clock):
    """Mount with a 1 hour retention and a fake clock. Refusals below come from the module; when
    not running as root the kernel may refuse some opens first (see denied_write)."""
    with mounted(tmp_path, mock, "mnt", worm_retention=HOUR) as (mp, fs, run):
        fs.now = clock
        yield mp, fs, run, mock


def locks(mock):
    data = meta_json(mock)
    return data["locked"] if data else {}


@needs_fuse
def test_chmod_readonly_locks_file_everywhere_and_persists_dates(worm, clock):
    mp, fs, run, mock = worm
    (mp / "docs").mkdir()
    f = mp / "docs" / "a.txt"
    f.write_text("final")
    os.chmod(f, 0o444)
    (lock,) = locks(mock).values()  # saved before chmod returned, no explicit flush
    assert from_iso(lock["at"]) == clock.t and from_iso(lock["until"]) == clock.t + HOUR
    denied_write(lambda: open(f, "w"))
    denied_write(lambda: open(f, "a"))
    denied_write(lambda: os.truncate(f, 0))
    eperm(lambda: os.unlink(f))
    eperm(lambda: os.rename(f, mp / "docs" / "b.txt"))
    eperm(lambda: os.rename(f, mp / "b.txt"))
    eperm(lambda: os.chmod(f, 0o644))  # not even root/owner can re-enable writing
    eperm(lambda: os.chown(f, 1, 1))
    eperm(lambda: os.utime(f, (1, 1)))
    (mp / "docs" / "other.txt").write_text("x")
    eperm(lambda: os.rename(mp / "docs" / "other.txt", f))  # cannot be replaced either
    assert f.read_text() == "final"


@needs_fuse
def test_files_with_write_permission_stay_normal(worm):
    mp, fs, run, mock = worm
    (mp / "w.txt").write_text("1")
    os.chmod(mp / "w.txt", 0o644)
    os.chmod(mp / "w.txt", 0o464)  # group still has write permission: no lock
    assert locks(mock) == {}
    os.chmod(mp / "w.txt", 0o644)  # (the owner could not write with 0o464 when not running as root)
    (mp / "w.txt").write_text("2")
    (mp / "w.txt").unlink()
    assert locks(mock) == {}


@needs_fuse
def test_create_with_readonly_mode_locks_after_close(worm):
    mp, fs, run, mock = worm
    fd = os.open(mp / "c.txt", os.O_CREAT | os.O_WRONLY, 0o444)
    os.write(fd, b"data")  # still writable through the open descriptor
    os.write(fd, b" more")
    assert locks(mock) == {}
    os.close(fd)
    assert (mp / "c.txt").read_text() == "data more"
    assert len(locks(mock)) == 1
    denied_write(lambda: open(mp / "c.txt", "w"))


@needs_fuse
def test_chmod_with_data_still_in_open_descriptor_commits_first(worm):
    mp, fs, run, mock = worm
    fd = os.open(mp / "d.txt", os.O_CREAT | os.O_WRONLY, 0o644)
    os.write(fd, b"first")
    os.chmod(mp / "d.txt", 0o444)  # data is uploaded, then locked
    with pytest.raises(OSError) as e:
        os.write(fd, b"later")
    assert e.value.errno == errno.EPERM
    os.close(fd)
    assert (mp / "d.txt").read_text() == "first"


@needs_fuse
def test_lock_expires_and_file_becomes_ordinary_readonly_file(worm, clock):
    mp, fs, run, mock = worm
    f = mp / "e.txt"
    f.write_text("e")
    os.chmod(f, 0o444)
    clock.advance(HOUR - 1)
    eperm(lambda: os.unlink(f))
    clock.advance(2)  # retention is over
    os.chmod(f, 0o644)  # may be released again ...
    f.write_text("changed")
    os.chmod(f, 0o600)
    f.unlink()  # ... or deleted
    assert not f.exists()


@needs_fuse
def test_expired_lock_can_be_deleted_directly_and_expired_entries_are_pruned(worm, clock):
    mp, fs, run, mock = worm
    (mp / "x.txt").write_text("x")
    os.chmod(mp / "x.txt", 0o444)
    clock.advance(HOUR + 1)
    (mp / "x.txt").unlink()
    (mp / "y.txt").write_text("y")
    os.chmod(mp / "y.txt", 0o400)  # saving again prunes the expired entry
    assert len(locks(mock)) == 1


@needs_fuse
def test_expiry_is_fixed_at_lock_time_and_survives_remount_with_other_retention(tmp_path, mock, clock):
    with mounted(tmp_path, mock, "m1", worm_retention=HOUR) as (mp, fs, run):
        fs.now = clock
        (mp / "k.txt").write_text("keep")
        os.chmod(mp / "k.txt", 0o400)
        until = from_iso(next(iter(locks(mock).values()))["until"])
    assert until == clock.t + HOUR
    with mounted(tmp_path, mock, "m2", worm_retention=10 * HOUR) as (mp, fs, run):  # different duration, no lock option
        fs.now = clock
        denied_write(lambda: open(mp / "k.txt", "w"))
        eperm(lambda: os.unlink(mp / "k.txt"))
        (mp / "n.txt").write_text("n")
        os.chmod(mp / "n.txt", 0o400)
        new = [from_iso(v["until"]) for v in locks(mock).values()]
        assert sorted(new) == [clock.t + HOUR, clock.t + 10 * HOUR]  # old lock unchanged
        clock.advance(HOUR + 1)
        (mp / "k.txt").unlink()
        eperm(lambda: os.unlink(mp / "n.txt"))


@needs_fuse
def test_worm_not_enabled_creates_no_locks_but_existing_locks_hold(tmp_path, mock, clock):
    with mounted(tmp_path, mock, "m1", worm_retention=HOUR) as (mp, fs, run):  # --worm
        fs.now = clock
        (mp / "old.txt").write_text("old")
        os.chmod(mp / "old.txt", 0o444)
    with mounted(tmp_path, mock, "m2", worm_retention=0) as (mp, fs, run):  # mounted without --worm
        fs.now = clock
        (mp / "o.txt").write_text("o")
        os.chmod(mp / "o.txt", 0o444)
        (mp / "o.txt").unlink()  # no new lock
        assert len(locks(mock)) == 1
        eperm(lambda: os.unlink(mp / "old.txt"))  # but the old one holds until it expires
        denied_write(lambda: open(mp / "old.txt", "w"))
        clock.advance(HOUR + 1)
        (mp / "old.txt").unlink()


@needs_fuse
def test_directories_with_locked_files_cannot_be_renamed_or_moved(worm, clock):
    mp, fs, run, mock = worm
    (mp / "A").mkdir()
    (mp / "A" / "sub").mkdir()
    (mp / "A" / "sub" / "f.txt").write_text("1")
    os.rename(mp / "A", mp / "A1")  # no lock yet: fine
    os.chmod(mp / "A1" / "sub" / "f.txt", 0o444)
    eperm(lambda: os.rename(mp / "A1", mp / "A2"))
    eperm(lambda: os.rename(mp / "A1" / "sub", mp / "moved"))
    with pytest.raises(OSError) as e:
        os.rmdir(mp / "A1" / "sub")
    assert e.value.errno == errno.ENOTEMPTY  # a folder with a locked file can never be emptied
    (mp / "A1" / "empty").mkdir()
    os.rename(mp / "A1" / "empty", mp / "A1" / "empty2")  # unrelated folders stay editable
    clock.advance(HOUR + 1)
    os.rename(mp / "A1", mp / "A2")


@needs_fuse
def test_lock_not_granted_if_flag_cannot_be_saved(worm, monkeypatch):
    mp, fs, run, mock = worm
    (mp / "x.txt").write_text("x")

    async def boom(path):
        raise RuntimeError("network down")

    monkeypatch.setattr(fs.api, "upload", boom)
    with pytest.raises(OSError) as e:
        os.chmod(mp / "x.txt", 0o444)
    assert e.value.errno == errno.EIO
    monkeypatch.undo()
    assert stat.S_IMODE(os.stat(mp / "x.txt").st_mode) == 0o644  # mode rolled back
    (mp / "x.txt").write_text("still writable")
    assert locks(mock) == {}


# ---- excluded folders -----------------------------------------------------

@needs_fuse
def test_excluded_folders_get_no_new_locks_but_existing_locks_hold(tmp_path, mock, clock):
    with mounted(tmp_path, mock, "m1", worm_retention=HOUR) as (mp, fs, run):
        fs.now = clock
        (mp / "git" / "objects").mkdir(parents=True)
        (mp / "other").mkdir()
        (mp / "git" / "old.txt").write_text("old")
        os.chmod(mp / "git" / "old.txt", 0o444)  # locked while git was not excluded
    with mounted(tmp_path, mock, "m2", worm_retention=HOUR, worm_exclude=["/git"]) as (mp, fs, run):
        fs.now = clock
        assert fs.startup_error is None
        for f in (mp / "git" / "a", mp / "git" / "objects" / "b"):  # subfolders are included
            f.write_text("x")
            os.chmod(f, 0o444)
            f.unlink()  # not locked
        (mp / "other" / "c").write_text("c")
        os.chmod(mp / "other" / "c", 0o444)
        eperm(lambda: os.unlink(mp / "other" / "c"))  # elsewhere WORM applies
        eperm(lambda: os.unlink(mp / "git" / "old.txt"))  # an existing lock cannot be sidestepped
        denied_write(lambda: open(mp / "git" / "old.txt", "w"))
    with mounted(tmp_path, mock, "m3") as (mp, fs, run):  # exclusion belongs to one mount only
        (mp / "git" / "again").write_text("1")
        os.chmod(mp / "git" / "again", 0o444)
        eperm(lambda: os.unlink(mp / "git" / "again"))


@needs_fuse
def test_unknown_or_root_exclude_fails_startup(tmp_path, mock):
    with mounted(tmp_path, mock, worm_exclude=["/does-not-exist"]) as (mp, fs, run):
        assert fs.startup_error is not None and "does-not-exist" in str(fs.startup_error)
    with mounted(tmp_path, mock, "m2", worm_exclude=["/"]) as (mp, fs, run):
        assert fs.startup_error is not None and "omit --worm" in str(fs.startup_error)


@needs_fuse
def test_read_only_mount_when_permissions_cannot_be_loaded(tmp_path, mock):
    _plant_meta(mock, b"not json")
    with mounted(tmp_path, mock, worm_exclude=["/x"]) as (mp, fs, run):
        assert fs.readonly and fs.startup_error is None  # exclusion ignored, mount is read-only anyway


@needs_fuse
def test_old_version_1_file_is_still_read(tmp_path, mock):
    _plant_meta(mock, b'{"version": 1, "entries": {}}')
    with mounted(tmp_path, mock) as (mp, fs, run):
        assert fs.perm_error is None
        (mp / "a").write_text("a")


@needs_fuse
def test_malformed_lock_dates_are_a_load_error(tmp_path, mock):
    _plant_meta(mock, b'{"version": 2, "entries": {}, "locked": {"u": {"at": "x", "until": "y"}}}')
    with mounted(tmp_path, mock) as (mp, fs, run):
        assert fs.perm_error is not None and fs.readonly


# ---- duration parsing -----------------------------------------------------

@pytest.mark.parametrize("text,seconds", [("2y", 2 * 365 * 86400), ("90d", 90 * 86400), ("12h", 43200),
                                          ("30min", 1800), ("2w", 14 * 86400), ("45s", 45), ("0.5y", 182.5 * 86400),
                                          (" 3D ", 3 * 86400)])
def test_parse_duration(text, seconds):
    assert parse_duration(text) == seconds


@pytest.mark.parametrize("text", ["", "y", "2", "-1d", "2 years", "0", "0d", "1mo", "abc"])
def test_parse_duration_rejects_garbage(text):
    with pytest.raises(ValueError):
        parse_duration(text)


def test_cli_requires_worm_flag_for_its_options(capsys):
    from internxt_fuse import cli
    for args, name in ((["--worm-retention", "1y"], "--worm-retention"), (["--worm-exclude", "/a"], "--worm-exclude"),
                       (["--worm-retention", "1y", "--worm-exclude", "/a"], "--worm-retention and --worm-exclude")):
        with pytest.raises(SystemExit) as e:
            cli.main(["mount", *args, "/tmp"])
        assert e.value.code == 2
        err = capsys.readouterr().err
        assert name in err and "only applies together with --worm" in err


# ---- two mounts of the same Drive ------------------------------------------

@needs_fuse
def test_locks_saved_by_another_mount_are_not_overwritten(worm, clock):
    from tests.test_permissions import _plant_meta
    mp, fs, run, mock = worm
    (mp / "a.txt").write_text("a")
    os.chmod(mp / "a.txt", 0o444)
    assert len(locks(mock)) == 1
    # another mount saves its own lock meanwhile (new network object behind the same Drive entry)
    meta = next(f for f in mock.files.values() if f["plainName"] + "." + f["type"] == META_NAME)
    other = {"version": 2, "entries": {}, "locked": {"other-file-uuid": {"at": "2026-12-25T00:00:00Z",
                                                                           "until": "2099-01-01T00:00:00Z"}}}
    planted = _plant_meta(mock, json.dumps(other).encode())
    meta["fileId"] = mock.files.pop(planted)["fileId"]
    (mp / "b.txt").write_text("b")
    os.chmod(mp / "b.txt", 0o444)
    assert len(locks(mock)) == 3 and "other-file-uuid" in locks(mock)
