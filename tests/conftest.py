import contextlib
import os
import threading
import time

import pyfuse3
import pytest
import trio

from internxt_fuse.api import InternxtAPI
from internxt_fuse.fs import InternxtFS
from tests.mock_internxt import MockInternxt, make_creds

needs_fuse = pytest.mark.skipif(
    not os.path.exists("/dev/fuse") or not os.access("/dev/fuse", os.R_OK | os.W_OK),
    reason="/dev/fuse not available")


@contextlib.contextmanager
def mounted(tmp_path, mock, name="mnt", allow_other=False, **fs_kwargs):
    """Mount a fresh InternxtFS (backed by `mock`) and yield (mountpoint, fs, run_async)."""
    api = InternxtAPI(mock.creds, save_path=None, transport=mock.transport)
    mp = tmp_path / name
    mp.mkdir()
    fs = InternxtFS(api, cache_dir=str(tmp_path), dir_ttl=0, **fs_kwargs)
    opts = set(pyfuse3.default_options) | {"fsname=internxt-test"}
    if allow_other:
        opts.add("allow_other")
    pyfuse3.init(fs, str(mp), opts)
    box = {}

    async def run():
        box["token"] = trio.lowlevel.current_trio_token()
        await pyfuse3.main()

    t = threading.Thread(target=lambda: trio.run(run), daemon=True)
    t.start()
    time.sleep(0.3)

    def run_async(fn, *args):
        return trio.from_thread.run(fn, *args, trio_token=box["token"])

    try:
        yield mp, fs, run_async
    finally:
        box["token"].run_sync_soon(pyfuse3.terminate)
        t.join(5)
        pyfuse3.close(unmount=True)


@pytest.fixture()
def mock():
    return MockInternxt(make_creds())


@pytest.fixture()
def mount(tmp_path, mock):
    with mounted(tmp_path, mock) as (mp, fs, _):
        yield mp, mock
