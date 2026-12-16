"""End-to-end test: real kernel FUSE mount backed by the in-memory Internxt mock."""

import os
import shutil
import threading
import time

import pyfuse3
import pytest
import trio

from internxt_fuse.api import InternxtAPI
from internxt_fuse.fs import InternxtFS
from tests.mock_internxt import MockInternxt, make_creds

pytestmark = pytest.mark.skipif(
    not os.path.exists("/dev/fuse") or not os.access("/dev/fuse", os.R_OK | os.W_OK),
    reason="/dev/fuse not available")


@pytest.fixture()
def mount(tmp_path):
    creds = make_creds()
    mock = MockInternxt(creds)
    api = InternxtAPI(creds, save_path=None, transport=mock.transport)
    mp = tmp_path / "mnt"
    mp.mkdir()
    fs = InternxtFS(api, cache_dir=str(tmp_path), dir_ttl=0)
    opts = set(pyfuse3.default_options) | {"fsname=internxt-test"}
    pyfuse3.init(fs, str(mp), opts)
    box = {}

    async def run():
        box["token"] = trio.lowlevel.current_trio_token()
        await pyfuse3.main()

    t = threading.Thread(target=lambda: trio.run(run), daemon=True)
    t.start()
    time.sleep(0.3)
    yield mp, mock
    box["token"].run_sync_soon(pyfuse3.terminate)
    t.join(5)
    pyfuse3.close(unmount=True)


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
