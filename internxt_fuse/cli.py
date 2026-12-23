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


def _duration(text: str) -> float:
    try:
        return parse_duration(text)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e))


def cmd_login(args) -> int:
    email = args.email or input("E-Mail: ")
    password = getpass.getpass("Passwort: ")
    tfa = None
    if api.needs_2fa(email):
        tfa = input("2FA-Code: ").strip()
    creds = api.login(email, password, tfa)
    creds.save()
    print(f"Angemeldet als {creds.email}. Zugangsdaten gespeichert in {api.CREDENTIALS_FILE}")
    return 0


def cmd_logout(args) -> int:
    api.CREDENTIALS_FILE.unlink(missing_ok=True)
    print("Zugangsdaten gelöscht.")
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
        print(msg[3:].decode(errors="replace") or "Mount fehlgeschlagen.", file=sys.stderr)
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
            report(False, f"Ungültige Option: {fs.startup_error}")
            code = 1
            pyfuse3.terminate()
        elif fs.perm_error is not None and not ignore_permission_errors:
            msg = (f"Rechte-Datei konnte nicht geladen werden: {fs.perm_error}. "
                   "Mit --ignore-permission-errors trotzdem mounten (dann nur lesend).")
            report(False, msg)
            code = 1
            pyfuse3.terminate()
        else:
            if fs.perm_error is not None:
                logging.getLogger("internxt_fuse").warning(
                    "Rechte-Datei nicht ladbar, mounte trotzdem NUR LESEND (WORM-Status unbekannt)")
            report(True)
    return code


def cmd_mount(args) -> int:
    try:
        creds = api.Credentials.load()
    except FileNotFoundError:
        print("Nicht angemeldet. Bitte zuerst `internxt-fuse login` ausführen.", file=sys.stderr)
        return 1
    # absolute paths: the daemon chdirs to /
    args.mountpoint = os.path.abspath(args.mountpoint)
    if args.cache_dir:
        args.cache_dir = os.path.abspath(args.cache_dir)
    if not os.path.isdir(args.mountpoint):
        print(f"Mountpoint {args.mountpoint} ist kein Verzeichnis.", file=sys.stderr)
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

    client = None
    try:
        client = api.InternxtAPI(creds)
        fs = InternxtFS(client, cache_dir=args.cache_dir, dir_ttl=args.dir_ttl, worm_retention=(args.worm_retention or parse_duration(DEFAULT_RETENTION)) if args.worm else 0,
                        worm_exclude=args.worm_exclude)
        opts = set(pyfuse3.default_options)
        opts.add("fsname=internxt")
        opts.add("default_permissions")  # kernel enforces the modes/owners kept by the filesystem
        if args.allow_other:
            opts.add("allow_other")
        if args.debug_fuse:
            opts.add("debug")
        pyfuse3.init(fs, args.mountpoint, opts)
    except BaseException as e:
        _report(status_fd, False, f"Mount fehlgeschlagen: {e}")
        raise
    code = 0
    try:
        code = trio.run(serve, fs, args.ignore_permission_errors, lambda ok, text="": _report(status_fd, ok, text))
        if code:
            print(f"Mount abgebrochen (Exit-Code {code}); Details im Log.", file=sys.stderr)
    except KeyboardInterrupt:
        pass
    finally:
        pyfuse3.close(unmount=True)
        trio.run(fs.flush_permissions)
        trio.run(client.aclose)
    return code


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="internxt-fuse", description="Internxt Drive als FUSE-Dateisystem einhängen")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)
    lg = sub.add_parser("login", help="bei Internxt anmelden")
    lg.add_argument("--email")
    lg.set_defaults(func=cmd_login)
    sub.add_parser("logout", help="gespeicherte Zugangsdaten löschen").set_defaults(func=cmd_logout)
    m = sub.add_parser("mount", help="Drive einhängen (läuft danach im Hintergrund; Aushängen mit fusermount3 -u)")
    m.add_argument("-f", "--foreground", action="store_true", help="im Vordergrund bleiben (Strg+C hängt aus)")
    m.add_argument("--log-file", help="Logdatei im Hintergrundbetrieb (Standard: ~/.config/internxt-fuse/mount.log)")
    m.add_argument("mountpoint")
    m.add_argument("--cache-dir", help="Verzeichnis für lokale Schreib-Caches")
    m.add_argument("--dir-ttl", type=float, default=30.0, help="Sekunden, die Ordnerlisten gecacht werden")
    m.add_argument("--worm", action="store_true",
                   help="WORM aktivieren: Eine Datei wird für eine feste Dauer gesperrt, sobald niemand mehr "
                        "Schreibrechte hat (chmod a-w). Ohne diese Option entstehen keine neuen Sperren; bereits "
                        "gesperrte Dateien bleiben bis zum Ablauf gesperrt.")
    m.add_argument("--worm-retention", default=None, type=_duration, metavar="DAUER",
                   help=f"nur mit --worm: Dauer der Sperre. Zahl + s, min, h, d, w oder y (y = 365 Tage), "
                        f"Standard {DEFAULT_RETENTION}. Das Ablaufdatum wird beim Sperren festgeschrieben.")
    m.add_argument("--worm-exclude", action="append", default=[], metavar="PFAD",
                   help="nur mit --worm: Drive-Ordner (z. B. /Projekte/git), in dem keine neuen WORM-Sperren entstehen; wiederholbar, "
                        "schließt Unterordner ein, gilt nur für diesen Mount. Bereits gesperrte Dateien bleiben bis zum "
                        "Ablauf gesperrt.")
    m.add_argument("--ignore-permission-errors", action="store_true",
                   help="auch mounten, wenn die Rechte-Datei nicht geladen werden kann (dann nur lesend)")
    m.add_argument("--allow-other", action="store_true")
    m.add_argument("--debug-fuse", action="store_true")
    m.set_defaults(func=cmd_mount)
    args = p.parse_args(argv)
    if args.cmd == "mount" and not args.worm and (args.worm_retention is not None or args.worm_exclude):
        used = " und ".join(o for o, v in (("--worm-retention", args.worm_retention is not None),
                                            ("--worm-exclude", bool(args.worm_exclude))) if v)
        p.error(f"{used} gilt nur zusammen mit --worm (WORM ist ohne diese Option nicht aktiv)")
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    sys.exit(args.func(args))
