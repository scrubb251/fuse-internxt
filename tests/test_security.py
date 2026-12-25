"""Transport security: HTTPS is enforced everywhere, certificates are verified."""

import json
import os
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
import trio

from internxt_fuse import api as api_mod
from internxt_fuse.api import InternxtAPI, InternxtError, check_url

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("url", ["https://gateway.internxt.com/drive", "https://s3.example.com/x?sig=1",
                                 "http://localhost:8080/x", "http://127.0.0.1:9", "http://127.5.5.5/x", "http://[::1]:80/"])
def test_allowed_urls(url):
    check_url(url)


@pytest.mark.parametrize("url", ["http://gateway.internxt.com/drive", "http://example.com", "http://localhost.evil.com/x",
                                 "http://127.0.0.1.evil.com", "http://10.0.0.1/x", "ftp://localhost/x", "ws://localhost/",
                                 "//example.com/x", "gateway.internxt.com"])
def test_rejected_urls(url):
    with pytest.raises(InternxtError, match="HTTPS"):
        check_url(url)


def test_error_message_does_not_leak_signed_query():
    with pytest.raises(InternxtError) as e:
        check_url("http://storage.example.com/obj?X-Amz-Signature=SECRET&token=SECRET")
    assert "SECRET" not in str(e.value)


def run(client, fn):
    async def go():
        try:
            return await fn()
        finally:
            await client.aclose()

    return trio.run(go)


def downgrade_storage_urls(mock):
    """Make the server hand out http:// storage URLs."""
    orig = mock._network

    def patched(m, path, req, body):
        r = orig(m, path, req, body)
        if r.status_code == 200 and b"storage.mock" in r.content:
            return httpx.Response(200, content=r.content.replace(b"https://storage.mock", b"http://storage.mock"),
                                  headers={"content-type": "application/json"})
        return r

    mock._network = patched


def test_http_storage_url_is_refused_for_upload_and_download(mock, tmp_path):
    client = InternxtAPI(mock.creds, save_path=None, transport=mock.transport)
    f = tmp_path / "f"
    f.write_bytes(b"secret data" * 100)
    fid = run(client, lambda: client.upload(str(f)))  # https works
    downgrade_storage_urls(mock)

    client = InternxtAPI(mock.creds, save_path=None, transport=mock.transport)
    with pytest.raises(InternxtError, match="HTTPS"):
        run(client, lambda: client.upload(str(f)))
    client = InternxtAPI(mock.creds, save_path=None, transport=mock.transport)

    async def download():
        return [c async for c in client.download(fid)]

    with pytest.raises(InternxtError, match="HTTPS"):
        run(client, download)
    assert not [c for c in mock.calls if "storage" in c and c.startswith("http:")]


def test_redirect_to_http_is_refused_and_never_followed(mock):
    reached = []
    orig = mock.handle

    def handle(req):
        if req.url.host == "evil.example":
            reached.append(str(req.url))
            return httpx.Response(200, json={"folders": [], "nextCursor": None})
        if req.url.path.startswith("/drive/folders/v2/content/"):
            return httpx.Response(302, headers={"Location": "http://evil.example/steal"})
        return orig(req)

    client = InternxtAPI(mock.creds, save_path=None, transport=httpx.MockTransport(handle))
    with pytest.raises(InternxtError, match="HTTPS"):
        run(client, lambda: client.list_folder(mock.creds.root_folder_uuid))
    assert reached == []  # the bearer token was never sent there


def test_https_redirect_is_still_followed(mock):
    orig = mock.handle

    def handle(req):
        if req.url.path == "/drive/users/limit":
            return httpx.Response(307, headers={"Location": "https://gateway.internxt.com/drive/users/limit2"})
        if req.url.path == "/drive/users/limit2":
            return httpx.Response(200, json={"maxSpaceBytes": 5})
        return orig(req)

    client = InternxtAPI(mock.creds, save_path=None, transport=httpx.MockTransport(handle))
    assert run(client, lambda: client.usage())[1] == 5


def test_insecure_gateway_is_refused_up_front(mock, monkeypatch):
    monkeypatch.setattr(api_mod, "DRIVE_API", "http://gateway.example.com/drive")
    with pytest.raises(InternxtError, match="HTTPS"):
        InternxtAPI(mock.creds, save_path=None, transport=mock.transport)
    with pytest.raises(InternxtError, match="HTTPS"):
        api_mod.login("a@b.c", "pw")
    with pytest.raises(InternxtError, match="HTTPS"):
        api_mod.needs_2fa("a@b.c")


def test_login_does_not_follow_redirects(mock, monkeypatch):
    real, reached = httpx.Client, []

    def handle(req):
        if req.url.host == "evil.example":
            reached.append(str(req.url))
        return httpx.Response(302, headers={"Location": "http://evil.example/x"})

    monkeypatch.setattr(api_mod.httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handle), **kw))
    with pytest.raises(InternxtError, match="302"):
        api_mod.needs_2fa("a@b.c")
    assert reached == []


def test_certificate_verification_is_never_disabled():
    src = (ROOT / "internxt_fuse" / "api.py").read_text() + (ROOT / "internxt_fuse" / "cli.py").read_text()
    assert "verify" not in src and "trust_env=False" not in src


def _cli(args, gateway, tmp_path):
    env = dict(os.environ, XDG_CONFIG_HOME=str(tmp_path / "xdg"), INXT_GATEWAY=gateway, PYTHONPATH=str(ROOT))
    return subprocess.run([sys.executable, "-m", "internxt_fuse", *args], env=env, capture_output=True, text=True,
                          timeout=60, cwd="/", input="")


def test_cli_login_refuses_insecure_gateway_before_asking_for_a_password(tmp_path):
    r = _cli(["login", "--email", "a@b.c"], "http://gateway.example.com", tmp_path)
    assert r.returncode == 1 and "HTTPS" in r.stderr and "Traceback" not in r.stderr


def test_cli_mount_refuses_insecure_gateway(tmp_path):
    from tests.mock_internxt import make_creds
    make_creds().save(tmp_path / "xdg" / "internxt-fuse" / "credentials.json")
    (tmp_path / "m").mkdir()
    r = _cli(["mount", str(tmp_path / "m")], "http://gateway.example.com", tmp_path)
    assert r.returncode == 1 and "HTTPS" in r.stderr and "Traceback" not in r.stderr


# ---- hardening: storage URLs, credentials file, names, permissions file, logging

def test_storage_url_rejects_loopback_http():
    from internxt_fuse.api import check_storage_url
    check_storage_url("https://storage.example.com/x")
    for u in ("http://127.0.0.1:9/x", "http://localhost/x", "http://storage.example.com/x"):
        with pytest.raises(InternxtError):
            check_storage_url(u)


def test_credentials_file_hardened(tmp_path):
    import os, stat
    from internxt_fuse.api import Credentials
    d = tmp_path / "cfg"
    d.mkdir(mode=0o755)
    (tmp_path / "target").write_text("x")
    (d / "credentials.tmp").symlink_to(tmp_path / "target")  # planted symlink must not be followed
    c = Credentials("a@b.c", "t", "m", "b", "u", "i", "r")
    c.save(d / "credentials.json")
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(d / "credentials.json").st_mode) == 0o600
    assert (tmp_path / "target").read_text() == "x"
    assert Credentials.load(d / "credentials.json") == c


def test_permissions_file_drops_setuid():
    from internxt_fuse.permissions import PermissionStore
    s = PermissionStore(1000, 1000)
    s.loads(b'{"version": 2, "entries": {"u": {"mode": "6755", "uid": 0, "gid": 0}}}')
    assert s.entries["u"][0] == 0o755


def test_invalid_server_names_filtered():
    from internxt_fuse.fs import _valid_name
    assert _valid_name("a b.txt")
    for n in (None, "", ".", "..", "a/b", "a\0b"):
        assert not _valid_name(n)


def test_http_loggers_quiet():
    import logging
    from internxt_fuse.cli import _quiet_http_loggers
    _quiet_http_loggers()
    assert logging.getLogger("httpx").level == logging.WARNING
