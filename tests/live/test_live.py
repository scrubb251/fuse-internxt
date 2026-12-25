"""OPTIONAL smoke test against a REAL Internxt account (skipped unless credentials are given).

    ./run_tests.sh tests/live        (asks for the values), or set INXT_TEST_EMAIL / INXT_TEST_PASSWORD [/ INXT_TEST_TFA]

Use a throw-away test account. Everything happens in a folder `internxt-fuse-live-<random>` in the
Drive root, which is moved to the trash at the end. Permissions are not touched, so the hidden
permissions file is not created. 
"""

import os
import threading
import time
import uuid

import pyfuse3
import pytest
import trio

from internxt_fuse import api
from internxt_fuse.api import InternxtAPI
from internxt_fuse.fs import InternxtFS
from tests.conftest import needs_fuse

EMAIL, PASSWORD = os.environ.get("INXT_TEST_EMAIL"), os.environ.get("INXT_TEST_PASSWORD")
pytestmark = [needs_fuse, pytest.mark.skipif(not (EMAIL and PASSWORD), reason="INXT_TEST_EMAIL/PASSWORD not set")]


@pytest.fixture()
def live(tmp_path):
    tfa = (os.environ.get("INXT_TEST_TFA") or "").strip() or None
    if not tfa and api.needs_2fa(EMAIL):  # without the code the server answers a bare "Wrong login credentials"
        pytest.fail("This account uses 2FA: set INXT_TEST_TFA to the current code.")
    try:
        creds = api.login(EMAIL, PASSWORD, tfa)
    except api.InternxtError as e:
        pytest.fail(f"{e} (checked: e-mail {EMAIL!r}, password length {len(PASSWORD)}, 2FA code "
                    f"{'given' if tfa else 'not needed'})")
    client = InternxtAPI(creds, save_path=None)
    fs = InternxtFS(client, cache_dir=str(tmp_path), dir_ttl=0)
    mp = tmp_path / "mnt"
    mp.mkdir()
    pyfuse3.init(fs, str(mp), set(pyfuse3.default_options) | {"fsname=internxt-live"})
    box = {}

    async def run():
        box["token"] = trio.lowlevel.current_trio_token()
        await pyfuse3.main()

    t = threading.Thread(target=lambda: trio.run(run), daemon=True)
    t.start()
    time.sleep(1)
    work = mp / f"internxt-fuse-live-{uuid.uuid4().hex[:8]}"
    try:
        yield work
    finally:
        try:
            for name in os.listdir(work):  # best effort: remove what the test left behind
                p = work / name
                if p.is_file():
                    p.unlink()
            work.rmdir()  # goes to the Drive trash
        except OSError:
            pass
        box["token"].run_sync_soon(pyfuse3.terminate)
        t.join(10)
        pyfuse3.close(unmount=True)
        trio.run(client.aclose)


def test_real_account_roundtrip(live):
    live.mkdir()
    small, big = b"Hello Internxt\n", os.urandom(5 * 1024 * 1024 + 7)
    (live / "small.txt").write_bytes(small)
    (live / "big.bin").write_bytes(big)
    assert (live / "small.txt").read_bytes() == small
    assert (live / "big.bin").read_bytes() == big
    with open(live / "big.bin", "rb") as f:
        f.seek(1_234_567)
        assert f.read(4096) == big[1_234_567:1_234_567 + 4096]
    (live / "sub").mkdir()
    os.rename(live / "small.txt", live / "sub" / "renamed.txt")
    assert sorted(os.listdir(live)) == ["big.bin", "sub"]
    assert (live / "sub" / "renamed.txt").read_bytes() == small
    (live / "sub" / "renamed.txt").unlink()
    (live / "sub").rmdir()
    assert os.listdir(live) == ["big.bin"]


def test_token_refresh_against_real_service():
    """Force a refresh (normally only done < 3 days before expiry) and keep working with the new token.

    Fails (instead of silently using the old token) if the service refuses the refresh."""
    tfa = (os.environ.get("INXT_TEST_TFA") or "").strip() or None
    creds = api.login(EMAIL, PASSWORD, tfa)
    old = creds.token
    client = InternxtAPI(creds, save_path=None)

    async def go():
        try:
            await client.refresh_token()
            assert creds.token and creds.token != old
            await client.list_folder(creds.root_folder_uuid)  # authenticated call with the new token
        finally:
            await client.aclose()

    trio.run(go)
