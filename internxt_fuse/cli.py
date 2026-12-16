"""Command line: `internxt-fuse login` and `internxt-fuse mount MOUNTPOINT`."""

from __future__ import annotations

import argparse
import getpass
import logging
import sys

import pyfuse3
import trio

from . import api
from .fs import InternxtFS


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


def cmd_mount(args) -> int:
    try:
        creds = api.Credentials.load()
    except FileNotFoundError:
        print("Nicht angemeldet. Bitte zuerst `internxt-fuse login` ausführen.", file=sys.stderr)
        return 1
    client = api.InternxtAPI(creds)
    fs = InternxtFS(client, cache_dir=args.cache_dir, dir_ttl=args.dir_ttl)
    opts = set(pyfuse3.default_options)
    opts.add("fsname=internxt")
    opts.discard("default_permissions")
    if args.allow_other:
        opts.add("allow_other")
    if args.debug_fuse:
        opts.add("debug")
    pyfuse3.init(fs, args.mountpoint, opts)
    try:
        trio.run(pyfuse3.main)
    except KeyboardInterrupt:
        pass
    finally:
        pyfuse3.close(unmount=True)
        trio.run(client.aclose)
    return 0


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="internxt-fuse", description="Internxt Drive als FUSE-Dateisystem einhängen")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)
    lg = sub.add_parser("login", help="bei Internxt anmelden")
    lg.add_argument("--email")
    lg.set_defaults(func=cmd_login)
    sub.add_parser("logout", help="gespeicherte Zugangsdaten löschen").set_defaults(func=cmd_logout)
    m = sub.add_parser("mount", help="Drive einhängen (Vordergrund, Strg+C zum Aushängen)")
    m.add_argument("mountpoint")
    m.add_argument("--cache-dir", help="Verzeichnis für lokale Schreib-Caches")
    m.add_argument("--dir-ttl", type=float, default=30.0, help="Sekunden, die Ordnerlisten gecacht werden")
    m.add_argument("--allow-other", action="store_true")
    m.add_argument("--debug-fuse", action="store_true")
    m.set_defaults(func=cmd_mount)
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    sys.exit(args.func(args))
