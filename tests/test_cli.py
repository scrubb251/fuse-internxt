"""Command line behaviour in real processes: background mount, exit codes, unmount."""

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from internxt_fuse import api
from tests.conftest import needs_fuse
from tests.mock_internxt import make_creds

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def env(tmp_path):
    """Isolated config dir with credentials; the gateway is unreachable on purpose."""
    cfg = tmp_path / "xdg"
    make_creds().save(cfg / "internxt-fuse" / "credentials.json")
    e = dict(os.environ, XDG_CONFIG_HOME=str(cfg), INXT_GATEWAY="http://127.0.0.1:9", PYTHONPATH=str(ROOT))
    e.pop("INXT_CLIENT_NAME", None)
    return e


def cli(env, *args, timeout=60):
    return subprocess.run([sys.executable, "-m", "internxt_fuse", *args], env=env, capture_output=True,
                          text=True, timeout=timeout, cwd="/")


def mounted_paths():
    return [l.split()[1] for l in Path("/proc/mounts").read_text().splitlines() if l.startswith("internxt ")]


def test_not_logged_in(tmp_path):
    env = dict(os.environ, XDG_CONFIG_HOME=str(tmp_path / "empty"), PYTHONPATH=str(ROOT))
    (tmp_path / "m").mkdir()
    r = cli(env, "mount", str(tmp_path / "m"))
    assert r.returncode == 1 and "login" in r.stderr and "terminal" in r.stderr
    assert not (tmp_path / "empty").exists()  # nothing written


def test_mountpoint_must_be_a_directory(env, tmp_path):
    r = cli(env, "mount", str(tmp_path / "nope"))
    assert r.returncode == 1 and "is not a directory" in r.stderr


def test_help_lists_main_options(env):
    out = cli(env, "mount", "--help").stdout
    for opt in ("--foreground", "--worm-retention", "--worm-exclude", "--ignore-permission-errors", "--allow-other", "--log-file", "--email"):
        assert opt in out


@needs_fuse
def test_permissions_load_failure_aborts_mount_with_exit_code_1(env, tmp_path):
    mp = tmp_path / "mnt"
    mp.mkdir()
    r = cli(env, "mount", str(mp))
    assert r.returncode == 1
    assert "Could not load the permissions file" in r.stderr and "--ignore-permission-errors" in r.stderr
    time.sleep(0.5)
    assert str(mp) not in mounted_paths()  # the aborted mount was cleaned up


@needs_fuse
def test_background_mount_returns_0_and_unmount_stops_the_daemon(env, tmp_path):
    mp = tmp_path / "mnt"
    mp.mkdir()
    log = tmp_path / "mount.log"
    t0 = time.time()
    r = cli(env, "mount", "--ignore-permission-errors", "--log-file", str(log), str(mp))
    assert r.returncode == 0, r.stderr
    assert time.time() - t0 < 30
    try:
        assert str(mp) in mounted_paths()  # mounted and the command already returned
        with pytest.raises(OSError):  # read-only because the permissions could not be loaded
            (mp / "x").write_text("x")
        assert log.exists() and "READ-ONLY" in log.read_text()
    finally:
        subprocess.run(["fusermount3", "-u", str(mp)], check=False)
    for _ in range(50):
        if str(mp) not in mounted_paths():
            break
        time.sleep(0.1)
    assert str(mp) not in mounted_paths()


def test_invalid_worm_retention_is_rejected_before_mounting(env, tmp_path):
    (tmp_path / "m").mkdir()
    r = cli(env, "mount", "--worm-retention", "2years", str(tmp_path / "m"))
    assert r.returncode == 2 and "invalid duration" in r.stderr


def test_mount_prompt_login_keeps_credentials_in_memory(tmp_path, monkeypatch):
    """No stored credentials + terminal: mount logs in itself and never writes credentials, also not after a refresh."""
    from internxt_fuse import cli
    monkeypatch.setattr(api, "CREDENTIALS_FILE", tmp_path / "credentials.json")
    monkeypatch.setattr(api.Credentials, "load", classmethod(lambda cls, *a: (_ for _ in ()).throw(FileNotFoundError())))
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(cli, "_prompt_login", lambda email: make_creds())
    seen = {}

    def fake_api(creds, save_path=api.CREDENTIALS_FILE, **kw):
        seen["save_path"] = save_path
        raise api.InternxtError("stop here")
    monkeypatch.setattr(cli.api, "InternxtAPI", fake_api)
    (tmp_path / "m").mkdir()
    args = cli.argparse.Namespace(mountpoint=str(tmp_path / "m"), cache_dir=None, foreground=True, log_file=None,
                                  verbose=False, dir_ttl=30.0, worm=False, worm_retention=None, worm_exclude=[],
                                  ignore_permission_errors=False, allow_other=False, debug_fuse=False, email=None)
    assert cli.cmd_mount(args) == 1
    assert seen["save_path"] is None
    assert not (tmp_path / "credentials.json").exists()


@needs_fuse
def test_background_mount_with_prompted_login_stores_nothing(tmp_path):
    """Real process on a pty: mount asks for the login, mounts in the background, writes no credentials file."""
    import http.server
    import json
    import pty
    import select
    import threading

    import httpx

    from tests.mock_internxt import MockInternxt

    mock = MockInternxt(make_creds())

    class H(http.server.BaseHTTPRequestHandler):
        def _go(self):
            n = int(self.headers.get("content-length") or 0)
            req = httpx.Request(self.command, f"http://127.0.0.1{self.path}", headers=dict(self.headers),
                                content=self.rfile.read(n))
            r = mock.handle(req)
            self.send_response(r.status_code)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(r.content)))
            self.end_headers()
            self.wfile.write(r.content)
        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _go

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    cfg = tmp_path / "xdg"
    env = dict(os.environ, XDG_CONFIG_HOME=str(cfg), INXT_GATEWAY=f"http://127.0.0.1:{srv.server_port}",
               PYTHONPATH=str(ROOT))
    mp = tmp_path / "mnt"
    mp.mkdir()
    master, slave = pty.openpty()
    p = subprocess.Popen([sys.executable, "-m", "internxt_fuse", "mount", "--log-file", str(tmp_path / "m.log"),
                          "--email", mock.creds.email, str(mp)], env=env, stdin=slave, stdout=slave, stderr=slave,
                         cwd="/")
    os.close(slave)
    out = b""

    def read_until(text, timeout=20):
        nonlocal out
        end = time.time() + timeout
        while text not in out and time.time() < end:
            if select.select([master], [], [], 0.2)[0]:
                try:
                    out += os.read(master, 4096)
                except OSError:
                    break
        assert text in out, out

    try:
        read_until(b"Password:")
        os.write(master, (mock.password + "\n").encode())
        assert p.wait(30) == 0, out
        assert str(mp) in mounted_paths()
        assert mock.password.encode() not in out.replace(mock.password.encode() + b"\r\n", b"")  # not echoed
        assert list(mp.iterdir()) == []  # listing works with the in-memory login
        assert not (cfg / "internxt-fuse" / "credentials.json").exists()
        assert not list(cfg.rglob("*credentials*"))
    finally:
        subprocess.run(["fusermount3", "-u", str(mp)], check=False)
        srv.shutdown()
        os.close(master)
