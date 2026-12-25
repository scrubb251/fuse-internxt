# internxt-fuse

Internxt Drive as a FUSE filesystem on Linux (Python, **read and write**).
End-to-end encryption is preserved: files are encrypted and decrypted locally,
Internxt only ever sees ciphertext.

> **Status: prototype.** The crypto and the filesystem are tested (see below), but nothing has been
> run against a real Internxt account yet.

## Usage

```bash
sudo apt install fuse3 libfuse3-dev pkg-config   # Debian/Ubuntu
# optionally use a virtual environment
python -m venv .venv && source .venv/bin/activate
pip install .                                    # installs pyfuse3, trio, httpx, cryptography
mkdir ~/internxt && internxt-fuse mount ~/internxt   # asks for email, password, 2FA code if enabled; stores nothing
# optional, for automatic mounting without a prompt: internxt-fuse login (stores the credentials, see below)
# returns with exit code 0 once the mount is up; the mount keeps running in the background
# unmount: fusermount3 -u ~/internxt   (log: ~/.config/internxt-fuse/mount.log)
# stay in the foreground: internxt-fuse mount -f ~/internxt  (Ctrl+C unmounts)
```

Without stored credentials, `mount` asks for them on the terminal before it goes into the background. Token and
mnemonic then live only in the memory of the background process; nothing is written to disk, not even a refreshed
token. The password is not needed after the login and is not kept. `internxt-fuse login` instead stores the
credentials (JWT + decrypted mnemonic) **unencrypted** in `~/.config/internxt-fuse/credentials.json` (mode 0600), so
that `mount` needs no prompt (e.g. for automatic mounting); `internxt-fuse logout` deletes that file. If stored
credentials exist, `mount` uses them. Without them and without a terminal, `mount` aborts with a message.
Note: root can read the process memory, and the memory may end up in swap.

## Command reference

```
internxt-fuse [-v] <command> [options]
```

### Global option

| Option | Description |
|---|---|
| `-v`, `--verbose` | Debug logging. Must be placed **before** the command, e.g. `internxt-fuse -v mount ~/internxt`. |
| `-h`, `--help` | Show help; also available per command (`internxt-fuse mount --help`). |

### `login`

Logs in and stores the credentials unencrypted in `~/.config/internxt-fuse/credentials.json`. Optional: without it, `mount` asks for the login itself.

| Option | Description |
|---|---|
| `--email EMAIL` | Email address. If omitted, you are prompted for it. The password (and the 2FA code, if enabled) is always asked interactively. |

### `logout`

Deletes the stored credentials. Takes no options.

### `mount MOUNTPOINT`

Mounts the Drive. By default the process forks into the background and only returns (exit code 0) once the mount is usable; on failure it prints the reason and exits with 1.

| Option | Default | Description |
|---|---|---|
| `MOUNTPOINT` | (required) | Existing, empty directory to mount on. |
| `-f`, `--foreground` | off | Stay in the foreground; Ctrl+C unmounts. |
| `--email EMAIL` | prompt | Only if no credentials are stored: email for the login prompt (password and 2FA code are always asked). |
| `--log-file PATH` | `~/.config/internxt-fuse/mount.log` | Log file when running in the background. Ignored with `-f` (logs go to the terminal). |
| `--cache-dir DIR` | system default | Directory for the local write caches (files are cached whole before upload). |
| `--dir-ttl SECONDS` | `30` | How long directory listings are cached. Changes made by other clients become visible after this time. |
| `--worm` | off | Enable WORM: a file is locked for a fixed time as soon as nobody has write permission any more (`chmod a-w`). Without it no new locks are created; existing locks stay until they expire. See the WORM row below. |
| `--worm-retention DURATION` | `2y` | Only with `--worm`: how long a file stays locked. Number + `s`, `min`, `h`, `d`, `w` or `y` (y = 365 days), e.g. `90d`. |
| `--worm-exclude PATH` | none | Only with `--worm`: Drive folder (e.g. `/projects/git`) in which no new WORM locks are created. Repeatable, includes subfolders, applies to this mount only. |
| `--ignore-permission-errors` | off | Mount even if the permissions file cannot be loaded; the mount is then read-only and the existing file is never overwritten. |
| `--allow-other` | off | Allow other users to access the mount (needs `user_allow_other` in `/etc/fuse.conf` for non-root). |
| `--debug-fuse` | off | Enable libfuse debug output (very verbose; combine with `-f`). |

`--worm-retention` and `--worm-exclude` without `--worm` abort with an error.

### Environment

| Variable | Description |
|---|---|
| `INXT_GATEWAY` | API gateway, default `https://gateway.internxt.com`. Must be HTTPS (except localhost). |

## How it works

| Topic | Implementation |
|---|---|
| FUSE library | `pyfuse3` (async/trio, libfuse3, actively maintained; `fusepy` is unmaintained) |
| Login | `POST /drive/auth/login` → `sKey`; password hash = PBKDF2-SHA1 (10000 rounds) → AES-CBC (CryptoJS format, public app secret) → `POST /drive/auth/cli/login/access` (same as `@internxt/cli`) |
| Mnemonic | decrypted with the password (CryptoJS AES); all file keys are derived from it |
| File key | `sha512(sha512(bip39seed ‖ bucketId)[:32] ‖ index)[:32]`, IV = `index[:16]`, AES-256-CTR |
| Listing | `GET /drive/folders/v2/content/{uuid}/folders|files` (cursor pagination); names are plaintext (`plainName` + `type`) |
| Reading | shard URLs via `GET /network/buckets/{bucket}/files/{id}/info`, HTTP range + CTR at any offset → real streaming/seeking without downloading the whole file |
| Writing | the file is cached locally and uploaded encrypted on `flush`/`close` (`/v2/buckets/…/files/start` → PUT → `finish`, multipart with 15 MB parts above 100 MB), then the Drive entry is created (`POST /drive/files`) or replaced (`PUT /drive/files/{uuid}`) |
| mkdir/rename/move | `POST /folders`, `PUT …/meta`, `PATCH …/{uuid}` |
| Permissions | The kernel enforces permissions (`default_permissions`). Modes and owners are kept in the hidden file `.internxt-fuse-permissions.json` in the Drive root (keyed by UUID, so they survive rename/move; only deviations from 755/644 and from the mounting user are stored). Through the mount the file is read-only (0444); only this module writes it, delayed by about 2 s and on unmount. uid/gid are numeric and therefore only meaningful on machines with the same ids. |
| WORM | **Only with `mount --worm`** (without it no new locks are created; existing locks keep holding until they expire). It then applies to the whole Drive: a file is **locked for a fixed time** as soon as nobody has write permission any more (`chmod a-w`/`444`, or creating it with mode 0444 and closing it). `--worm-retention` sets the duration (default `2y`; number + `s`, `min`, `h`, `d`, `w` or `y`, where y = 365 days). `--worm-retention` and `--worm-exclude` without `--worm` abort the mount with an error message. A locked file cannot be written, truncated, deleted, renamed, replaced, or have its permissions/times changed through this module, not even by root and not with `chmod u+w`; folders that contain locked files cannot be renamed or moved. The lock and its end date (`locked`: `at`, `until`, UTC) are stored in the permissions file and saved before `chmod` reports success (otherwise `EIO` and no lock). The end date is fixed when the file is locked; mounting later with a different duration does not change existing locks. After expiry the file is an ordinary read-only file again (release it with `chmod`, or delete it). `--worm-exclude /folder` (repeatable, includes subfolders, this mount only) prevents **new** locks there, e.g. for Git repositories (Git creates read-only objects); files that are already locked stay locked until they expire. Files that were already read-only before are not locked retroactively, only on the next `chmod`. **Limits:** the protection only applies inside this module; files and the permissions file can still be changed through the Internxt web app or other clients. The end date is checked against the client's clock. **WORM is therefore protection against accidental changes through the mount, not a tamper-proof or compliance-grade (e.g. SEC 17a-4) retention lock:** anyone with access to the account can delete files or the permissions file (a missing file means "no locks"), and a mount with a wrong system clock treats locks as expired and then saves that state. If several mounts of the same Drive save the permissions file, locks written meanwhile by another mount are merged (union, later end date wins) instead of being overwritten; conflicting permission entries keep the value of the mount that saves. |
| Transport security | Every request must use **HTTPS**, enforced for all calls: the gateway (`INXT_GATEWAY`, default `https://gateway.internxt.com`), redirects, and the storage URLs for upload/download that the server hands out. A plain `http://` URL is refused with an error before anything is sent (so tokens and file names never go out in clear text); the only exception is `localhost`/loopback for the gateway (`INXT_GATEWAY`), e.g. for local test servers; storage URLs handed out by the server must always be HTTPS. TLS certificates are always verified. File contents are additionally encrypted on your machine before they leave it. Login does not follow redirects. |
| Deleting | moves to the trash (`POST /storage/trash/add`), not permanent |

## Tests

```bash
./run_tests.sh            # or: make test
```

One command runs all test files one after the other (pyfuse3 supports only one mount per process), creates `.venv`
on the first run, installs the dependencies, and prints a summary at the end; exit code 1 on failures. Single files:
`./run_tests.sh tests/test_worm.py`; extra pytest options via `PYTEST_ARGS="-x -k chmod"`.
The FUSE tests need `fuse3`, `libfuse3-dev` and `/dev/fuse` (they are skipped otherwise).

| File | Covers |
|---|---|
| `test_crypto.py` | known-answer tests of the crypto (values from the original JavaScript) |
| `test_crypto_crosscheck.py` | comparison with the original code from `internxt/cli`/`inxt-js` under Node.js (needs `node` + `npm`, installed automatically) |
| `test_login.py` | login, 2FA, wrong password, credentials file (0600), token refresh |
| `test_api.py` | upload/download (single, multipart, empty), range reads, hash check, folder/file entries |
| `test_mount.py` | real FUSE mount against the mock: write/read, mkdir, rename, move, truncate, statfs, Unicode |
| `test_permissions.py` | chmod/umask, persistence, read-only permissions file, kernel enforcement, load errors |
| `test_worm.py` | WORM: locking via chmod/create, enforcement even as root, expiry, fixed end date across remounts, excluded folders, duration parser |
| `test_security.py` | HTTPS enforcement (gateway, storage URLs, redirects, login), localhost exception, no certificate-check bypass, no leaked query strings |
| `test_cli.py` | real processes: background mount with exit code 0, abort with 1, unmount |
| `live/test_live.py` | **optional**, against a real account (`run_tests.sh` asks for e-mail, password and, if needed, a 2FA code on a terminal, nothing is stored; or set `INXT_TEST_EMAIL`, `INXT_TEST_PASSWORD`, `INXT_TEST_TFA`); passes against a real account (login, upload/download incl. a 5 MB file, rename, delete, forced token refresh) |

The mock API (`tests/mock_internxt.py`) checks bearer/basic auth, shard hashes and multipart ETags like the real server.

## Known gaps / next steps

- Legacy files (format v1, without `version`) are not read; they are refused with a clear error message. Deliberate limitation.

- Large files: writing is whole-file (the file is downloaded to the local cache first, so enough free space in `--cache-dir` is needed; if there is not, the open fails with `ENOSPC` and a message in the log), and a changed file is always re-uploaded completely. Multipart parts are uploaded in parallel (`UPLOAD_CONCURRENCY`, default 4) and failed parts are retried (4 tries). Local file I/O runs in worker threads. Interrupted uploads are not resumed.
- Conflict handling for concurrent changes from several clients (currently: 30 s directory cache, last writer wins).
- Not implemented workspaces/teams, shared folders, versioning, a systemd unit/`/etc/fstab` helper, a trash folder.
- Credentials at rest: if you use `internxt-fuse login`, token and mnemonic (the master key for all files) are stored unencrypted in `credentials.json` (mode 0600). An OS keyring is not used yet. Without `login`, `mount` asks for the login and stores nothing (credentials only in process memory).

## License

Copyright (c) 2026 scrubb251. Licensed under [Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International (CC BY-NC-SA 4.0)](https://creativecommons.org/licenses/by-nc-sa/4.0/); see [LICENSE](LICENSE). Commercial use is not permitted.
