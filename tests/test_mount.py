"""End-to-end test: real kernel FUSE mount backed by the in-memory Internxt mock."""

import os
import shutil
import pytest

from tests.conftest import needs_fuse

pytestmark = needs_fuse


def test_write_read_roundtrip_is_encrypted(mount):
    mp, mock = mount
    data = os.urandom(3 * 1024 * 1024 + 123)
    (mp / "big.bin").write_bytes(data)
    assert (mp / "big.bin").read_bytes() == data
    # server only ever saw ciphertext
    blob = next(iter(mock.blobs.values()))["data"]
    assert len(blob) == len(data) and blob != data
    # and the stored metadata is split into name/type like the real API
    f = next(iter(mock.files.values()))
    assert (f["plainName"], f["type"], f["size"]) == ("big", "bin", len(data))


def test_dirs_listing_pagination_and_rename_move(mount):
    mp, mock = mount
    (mp / "docs").mkdir()
    for i in range(5):  # > mock page size 2
        (mp / "docs" / f"f{i}.txt").write_text(f"hello {i}")
    assert sorted(os.listdir(mp / "docs")) == [f"f{i}.txt" for i in range(5)]
    (mp / "docs" / "f0.txt").rename(mp / "docs" / "renamed.md")
    (mp / "other").mkdir()
    shutil.move(str(mp / "docs" / "renamed.md"), str(mp / "other" / "moved.md"))
    assert (mp / "other" / "moved.md").read_text() == "hello 0"
    assert not (mp / "docs" / "f0.txt").exists()
    shutil.move(str(mp / "other"), str(mp / "docs" / "other2"))
    assert (mp / "docs" / "other2" / "moved.md").read_text() == "hello 0"


def test_random_access_read_of_remote_file(mount):
    mp, mock = mount
    data = os.urandom(10 * 1024 * 1024)
    (mp / "r.bin").write_bytes(data)
    mock.calls.clear()
    with open(mp / "r.bin", "rb") as f:
        for off in (0, 17, 4096 * 3 + 5, 9_000_000, len(data) - 10):
            f.seek(off)
            assert f.read(1000) == data[off:off + 1000]


def test_overwrite_append_truncate(mount):
    mp, mock = mount
    p = mp / "a.txt"
    p.write_text("one")
    with open(p, "a") as f:
        f.write("two")
    assert p.read_text() == "onetwo"
    p.write_text("x")
    assert p.read_text() == "x"
    with open(p, "r+b") as f:
        f.truncate(0)
    assert p.read_bytes() == b""
    assert len(mock.files) == 1  # replaced, not duplicated


def test_empty_file_delete_and_errors(mount):
    mp, mock = mount
    (mp / "empty").touch()
    assert (mp / "empty").stat().st_size == 0
    (mp / "d").mkdir()
    (mp / "d" / "x").write_text("x")
    with pytest.raises(OSError):
        os.rmdir(mp / "d")  # not empty
    os.unlink(mp / "d" / "x")
    os.rmdir(mp / "d")
    assert not (mp / "d").exists()
    assert not (mp / "nope").exists()
    (mp / "d2").mkdir()
    with pytest.raises(FileExistsError):
        (mp / "d2").mkdir()


def test_statfs_and_unicode_names(mount):
    mp, _ = mount
    st = os.statvfs(mp)
    assert st.f_blocks > 0
    (mp / "Über größe.txt").write_text("ä")
    assert "Über größe.txt" in os.listdir(mp)


def test_trashed_entries_stay_hidden_while_server_listing_lags(mount):
    mp, mock = mount
    mock.stale_trash_listing = True
    (mp / "gone").mkdir()
    (mp / "gone.txt").write_text("x")
    (mp / "gone").rmdir()
    (mp / "gone.txt").unlink()
    assert os.listdir(mp) == []
    assert not (mp / "gone").exists()


def test_not_enough_local_space_gives_enospc(mount, monkeypatch):
    import errno
    from internxt_fuse import fs as fs_mod
    mp, mock = mount
    (mp / "big.bin").write_bytes(os.urandom(100_000))
    monkeypatch.setattr(fs_mod, "SPACE_MARGIN", 1 << 60)  # pretend the cache disk is (almost) full
    with pytest.raises(OSError) as ei:
        open(mp / "big.bin", "r+b")
    assert ei.value.errno == errno.ENOSPC
    # reading does not need a local copy and keeps working
    assert len((mp / "big.bin").read_bytes()) == 100_000


def test_large_file_roundtrip_with_threaded_io(mount):
    mp, mock = mount
    data = os.urandom(5 * 1024 * 1024 + 7)
    p = mp / "t.bin"
    with open(p, "wb") as f:
        f.write(data)
        f.seek(100)
        f.write(b"X" * 50)
    expect = bytearray(data)
    expect[100:150] = b"X" * 50
    assert p.read_bytes() == bytes(expect)
    os.truncate(p, 1234)
    assert p.read_bytes() == bytes(expect[:1234])


def test_failed_upload_is_not_started_again_on_release(mount):
    mp, mock = mount
    puts = {"n": 0}
    orig = mock._storage

    def counting(req):
        if req.method == "PUT":
            puts["n"] += 1
        return orig(req)

    mock._storage = counting
    mock.fail_uploads = True
    with pytest.raises(OSError):
        (mp / "f.bin").write_bytes(b"x" * 1000)  # close() reports the failed upload
    assert puts["n"] == 1  # flush tried once; release must not upload the same data again
