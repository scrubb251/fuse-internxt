"""Command line: `internxt-fuse login` and `internxt-fuse mount MOUNTPOINT`."""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import sys

import pyfuse3
import trio

from . import api
from .fs import InternxtFS
from .permissions import DEFAULT_RETENTION, parse_duration


def _quiet_http_loggers() -> None:
    """httpx logs every request URL at INFO, including signed storage URLs: keep them out of the log."""
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)


def _duration(text: str) -> float:
    try:
        return parse_duration(text)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e))


def _prompt_login(email: str | None) -> api.Credentials:
    """Ask for email (unless given), password and, if enabled, the 2FA code on the terminal, then log in."""
    api.check_url(api.DRIVE_API)  # fail before asking for a password
    email = email or input("Email: ")
    password = getpass.getpass("Password: ")
    tfa = None
    if api.needs_2fa(email):
        tfa = input("2FA-Code: ").strip()
    return api.login(email, password, tfa)


def cmd_login(args) -> int:
    try:
        creds = _prompt_login(args.email)
    except api.InternxtError as e:
        print(f"Login failed: {e}", file=sys.stderr)
        return 1
    creds.save()
    print(f"Logged in as {creds.email}. Credentials saved to {api.CREDENTIALS_FILE}")
    print("Note: the token and the mnemonic (the master key for all your files) are stored UNENCRYPTED "
          "(file mode 0600). Without `login`, `mount` asks for the password each time and stores nothing.")
    return 0


def cmd_logout(args) -> int:
    api.CREDENTIALS_FILE.unlink(missing_ok=True)
    print("Credentials deleted.")
    return 0


def _daemonize() -> int:
    """Fork into the background. Returns a pipe fd in the child to report mount success.

    The parent blocks until the child reports, then exits with 0 (mounted) or 1 (failed),
    so `internxt-fuse mount` only returns once the filesystem is actually usable.
    """
    r, w = os.pipe()
    if os.fork():  # parent
        os.close(w)
        msg = b""
        while chunk := os.read(r, 4096):
            msg += chunk
        if msg.startswith(b"ok"):
            os._exit(0)
        print(msg[3:].decode(errors="replace") or "Mount failed.", file=sys.stderr)
        os._exit(1)
    os.close(r)
    os.setsid()
    if os.fork():  # second fork: never become a session leader again
        os._exit(0)
    return w


def _report(fd: int | None, ok: bool, text: str = "") -> None:
    if fd is None:
        if not ok:
            print(text, file=sys.stderr)
        return
    os.write(fd, (b"ok" if ok else b"er ") + text.encode())
    os.close(fd)


async def serve(fs: InternxtFS, ignore_permission_errors: bool, report) -> int:
    """Run the already initialised filesystem. `report(ok, text)` is called once the mount is usable.

    A permissions file that cannot be loaded aborts the mount (exit code 1) unless
    `ignore_permission_errors` is set; then the mount continues without saving permissions
    so that the existing file is never overwritten. A missing file is not an error.
    """
    code = 0
    async with trio.open_nursery() as nursery:
        nursery.start_soon(pyfuse3.main)
        await fs.wait_ready()
        if fs.startup_error is not None:
            report(False, f"Invalid option: {fs.startup_error}")
            code = 1
            pyfuse3.terminate()
        elif fs.perm_error is not None and not ignore_permission_errors:
            msg = (f"Could not load the permissions file: {fs.perm_error}. "
                   "Use --ignore-permission-errors to mount anyway (read-only).")
            report(False, msg)
            code = 1
            pyfuse3.terminate()
        else:
            if fs.perm_error is not None:
                logging.getLogger("internxt_fuse").warning(
                    "Permissions file not loadable, mounting anyway READ-ONLY (WORM state unknown)")
            report(True)
    return code


def cmd_mount(args) -> int:
    save_path = api.CREDENTIALS_FILE
    try:
        creds = api.Credentials.load()
    except FileNotFoundError:
        # No stored credentials: log in now, on the terminal and before forking, and keep everything
        # in memory only (also a refreshed token is never written to disk in this mode).
        if not sys.stdin.isatty():
            print("Not logged in and no terminal to ask for the password. Run `internxt-fuse mount` "
                  "from a terminal, or run `internxt-fuse login` first.", file=sys.stderr)
            return 1
        try:
            creds = _prompt_login(args.email)
        except api.InternxtError as e:
            print(f"Login failed: {e}", file=sys.stderr)
            return 1
        save_path = None
    # absolute paths: the daemon chdirs to /
    args.mountpoint = os.path.abspath(args.mountpoint)
    if args.cache_dir:
        args.cache_dir = os.path.abspath(args.cache_dir)
    if not os.path.isdir(args.mountpoint):
        print(f"Mountpoint {args.mountpoint} is not a directory.", file=sys.stderr)
        return 1

    status_fd = None
    if not args.foreground:
        log_path = os.path.abspath(args.log_file) if args.log_file else str(api.CONFIG_DIR / "mount.log")
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        sys.stdout.flush()
        sys.stderr.flush()
        status_fd = _daemonize()
        os.chdir("/")
        devnull = os.open(os.devnull, os.O_RDWR)
        log_fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.dup2(devnull, 0)
        os.dup2(log_fd, 1)
        os.dup2(log_fd, 2)
        logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, force=True,
                            format="%(asctime)s %(levelname)s %(name)s: %(message)s")
        _quiet_http_loggers()

    client = None
    try:
        client = api.InternxtAPI(creds, save_path=save_path)
        fs = InternxtFS(client, cache_dir=args.cache_dir, dir_ttl=args.dir_ttl, worm_retention=(args.worm_retention or parse_duration(DEFAULT_RETENTION)) if args.worm else 0,
                        worm_exclude=args.worm_exclude)
        opts = set(pyfuse3.default_options)
        opts.add("fsname=internxt")
        opts.update({"nosuid", "nodev"})  # never honour setuid bits/device nodes from the stored modes
        opts.add("default_permissions")  # kernel enforces the modes/owners kept by the filesystem
        if args.allow_other:
            opts.add("allow_other")
        if args.debug_fuse:
            opts.add("debug")
        pyfuse3.init(fs, args.mountpoint, opts)
    except api.InternxtError as e:  # expected, e.g. an insecure INXT_GATEWAY: message only, no traceback
        _report(status_fd, False, f"Mount failed: {e}")
        return 1
    except BaseException as e:
        _report(status_fd, False, f"Mount failed: {e}")
        raise
    code = 0
    try:
        code = trio.run(serve, fs, args.ignore_permission_errors, lambda ok, text="": _report(status_fd, ok, text))
        if code:
            print(f"Mount aborted (exit code {code}); see the log for details.", file=sys.stderr)
    except KeyboardInterrupt:
        pass
    finally:
        pyfuse3.close(unmount=True)
        trio.run(fs.flush_permissions)
        trio.run(client.aclose)
    return code


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="internxt-fuse", description="Mount Internxt Drive as a FUSE filesystem")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)
    lg = sub.add_parser("login", help="log in to Internxt")
    lg.add_argument("--email")
    lg.set_defaults(func=cmd_login)
    sub.add_parser("logout", help="delete the stored credentials").set_defaults(func=cmd_logout)
    m = sub.add_parser("mount", help="mount the Drive (then keeps running in the background; unmount with fusermount3 -u)")
    m.add_argument("-f", "--foreground", action="store_true", help="stay in the foreground (Ctrl+C unmounts)")
    m.add_argument("--log-file", help="log file when running in the background (default: ~/.config/internxt-fuse/mount.log)")
    m.add_argument("--email", help="email address for the login prompt (only if no credentials are stored)")
    m.add_argument("mountpoint")
    m.add_argument("--cache-dir", help="directory for local write caches")
    m.add_argument("--dir-ttl", type=float, default=30.0, help="seconds directory listings are cached")
    m.add_argument("--worm", action="store_true",
                   help="enable WORM: a file is locked for a fixed time as soon as nobody has write permission "
                        "any more (chmod a-w). Without this option no new locks are created; files that are "
                        "already locked stay locked until they expire.")
    m.add_argument("--worm-retention", default=None, type=_duration, metavar="DURATION",
                   help=f"only with --worm: how long a file stays locked. Number + s, min, h, d, w or y "
                        f"(y = 365 days), default {DEFAULT_RETENTION}. The end date is fixed when the file is locked.")
    m.add_argument("--worm-exclude", action="append", default=[], metavar="PATH",
                   help="only with --worm: Drive folder (e.g. /projects/git) in which no new WORM locks are "
                        "created; repeatable, includes subfolders, applies to this mount only. Files that are "
                        "already locked stay locked until they expire.")
    m.add_argument("--ignore-permission-errors", action="store_true",
                   help="mount even if the permissions file cannot be loaded (then read-only)")
    m.add_argument("--allow-other", action="store_true")
    m.add_argument("--debug-fuse", action="store_true")
    m.set_defaults(func=cmd_mount)
    args = p.parse_args(argv)
    if args.cmd == "mount" and not args.worm and (args.worm_retention is not None or args.worm_exclude):
        used = " and ".join(o for o, v in (("--worm-retention", args.worm_retention is not None),
                                            ("--worm-exclude", bool(args.worm_exclude))) if v)
        p.error(f"{used} only applies together with --worm (WORM is not active without it)")
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    _quiet_http_loggers()
    sys.exit(args.func(args))
