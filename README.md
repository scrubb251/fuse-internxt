# internxt-fuse

Internxt Drive als FUSE-Dateisystem unter Linux (Python, lesen **und** schreiben).
Ende-zu-Ende-Verschlüsselung bleibt erhalten: Ver- und Entschlüsselung passieren lokal,
Internxt sieht nur Chiffretext.

> **Status: Prototyp.** Krypto und Dateisystem sind getestet (siehe unten), gegen einen
> echten Internxt-Account wurde noch nichts ausgeführt.

## Benutzung

```bash
sudo apt install fuse3 libfuse3-dev pkg-config   # Debian/Ubuntu
pip install .                                    # installiert pyfuse3, trio, httpx, cryptography
internxt-fuse login                              # E-Mail, Passwort, ggf. 2FA
mkdir ~/internxt && internxt-fuse mount ~/internxt
# kehrt nach erfolgreichem Mount mit Exit-Code 0 zurück, der Mount läuft im Hintergrund
# Aushängen: fusermount3 -u ~/internxt   (Log: ~/.config/internxt-fuse/mount.log)
# Im Vordergrund: internxt-fuse mount -f ~/internxt  (Strg+C hängt aus)
```

Zugangsdaten (JWT + entschlüsselte Mnemonic) liegen in `~/.config/internxt-fuse/credentials.json` (0600).
Das Passwort selbst wird nicht gespeichert.

## Wie es funktioniert

| Thema | Umsetzung |
|---|---|
| FUSE-Bibliothek | `pyfuse3` (async/trio, libfuse3, aktiv gepflegt; `fusepy` ist unmaintained) |
| Login | `POST /drive/auth/login` → `sKey`; Passwort-Hash = PBKDF2-SHA1(10000) → AES-CBC (CryptoJS-Format, öffentlicher App-Secret) → `POST /drive/auth/cli/login/access` (wie `@internxt/cli`) |
| Mnemonic | mit dem Passwort entschlüsselt (CryptoJS-AES), daraus alle Dateischlüssel |
| Dateischlüssel | `sha512(sha512(bip39seed ‖ bucketId)[:32] ‖ index)[:32]`, IV = `index[:16]`, AES-256-CTR |
| Listing | `GET /drive/folders/v2/content/{uuid}/folders|files` (Cursor-Paginierung), Namen kommen im Klartext (`plainName` + `type`) |
| Lesen | Shard-URLs via `GET /network/buckets/{bucket}/files/{id}/info`, HTTP-Range + CTR an beliebigem Offset → echtes Streaming/Seeking ohne Komplett-Download |
| Schreiben | Datei wird lokal zwischengespeichert, bei `flush`/`close` verschlüsselt hochgeladen (`/v2/buckets/…/files/start` → PUT → `finish`, ab 100 MB multipart à 15 MB), dann Drive-Eintrag `POST /drive/files` bzw. `PUT /drive/files/{uuid}` |
| mkdir/rename/move | `POST /folders`, `PUT …/meta`, `PATCH …/{uuid}` |
| Rechte | Der Kernel prüft Rechte (`default_permissions`). Modi/Besitzer liegen in der versteckten Datei `.internxt-fuse-permissions.json` im Drive-Wurzelordner (Schlüssel = UUID, übersteht Umbenennen/Verschieben; nur Abweichungen von 755/644 und vom mountenden Nutzer werden gespeichert). Im Mount ist die Datei schreibgeschützt (0444); nur das Modul schreibt sie, verzögert (~2 s) und beim Aushängen. uid/gid sind numerisch und gelten daher nur auf Rechnern mit gleichen IDs. |
| WORM | Mit `mount --worm-dir /Archiv` (wiederholbar) wird ein Ordner samt Unterordnern zum WORM-Ordner. Dort wird eine Datei **endgültig gesperrt**, sobald niemand mehr Schreibrechte hat (`chmod a-w`, `chmod 444`, Anlegen mit Modus 0444 und Schließen, oder Verschieben einer schreibgeschützten Datei hinein). Gesperrte Dateien lassen sich über das Modul nicht mehr schreiben, kürzen, löschen, umbenennen, ersetzen oder in Rechten/Zeiten ändern, auch nicht als root. Die Sperre wird samt Zeitpunkt (`locked`) in der Rechte-Datei gespeichert, bevor `chmod` Erfolg meldet; schlägt das Speichern fehl, gibt es `EIO` und keine Sperre. Die WORM-Ordner (`worm_dirs`) stehen ebenfalls dort, gelten ohne die Option weiter und lassen sich über das Modul nicht entfernen, umbenennen oder verschieben. Ordner mit gesperrten Dateien lassen sich nicht umbenennen oder verschieben. Eine Frist, nach der die Sperre abläuft, gibt es noch nicht. **Grenze:** der Schutz gilt nur in diesem Modul; über die Internxt-Web-App oder andere Clients lassen sich Dateien und Rechte-Datei weiter ändern. |
| Löschen | verschiebt in den Papierkorb (`POST /storage/trash/add`), nicht endgültig |

## Getestet

* `tests/test_crypto.py` + Gegenprobe mit Node.js und dem Originalcode aus `internxt/cli`/`inxt-js`:
  CryptoJS-AES, Dateischlüssel, AES-CTR (inkl. Offsets und Zähler-Überlauf), Shard-Hash, PBKDF2 → identisch.
* `tests/test_worm.py`: Sperre per chmod/Anlegen/Verschieben, Durchsetzung auch als root, Persistenz über Remount, Ordnerregeln, Rollback bei Speicherfehler.
* `tests/test_permissions.py`: chmod/Umask/Persistenz/Remount, Rechte folgen Rename/Move, Rechte-Datei schreibgeschützt, Kernel-Durchsetzung für einen anderen Nutzer.
* `tests/test_mount.py`: echter Kernel-FUSE-Mount gegen ein In-Memory-Mock der Internxt-API
  (prüft Bearer-/Basic-Auth, Shard-Hash, Paginierung): Schreiben/Lesen, mkdir/rmdir, rename, move,
  Append/Truncate/Überschreiben, leere Dateien, Unicode, Random-Access-Reads, statfs.

## Bekannte Lücken / nächste Schritte

1. **Test gegen echten Account** (Login, Upload, Download) – wichtigster offener Punkt. Die API
   ist nicht öffentlich dokumentiert und der Client sendet `internxt-client: internxt-fuse`; Internxt
   kann unbekannte Clients ablehnen oder Header (z. B. `x-internxt-desktop-header`) verlangen.
2. Legacy-Dateien (Format v1, ohne `version`) werden nicht gelesen.
3. Große Dateien: Schreiben ist Whole-File (lokaler Cache nötig), Multipart-Upload ist bisher sequenziell.
4. Token-Refresh ist implementiert (`/users/cli/refresh`), aber ungetestet; bei abgelaufenem Token ist `login` nötig.
5. Konfliktbehandlung bei parallelen Änderungen von mehreren Clients (aktuell: Verzeichnis-Cache 30 s, letzter Schreiber gewinnt).
6. Rechte: ACLs/xattrs fehlen. Lässt sich die Rechte-Datei beim Mount nicht laden (Netzwerk, kaputtes JSON, unbekannte Version), bricht `mount` mit Exit-Code 1 ab; eine fehlende Datei ist kein Fehler. Mit `--ignore-permission-errors` wird trotzdem gemountet, aber **nur lesend** (der WORM-Status ist unbekannt), und die vorhandene Datei wird nie überschrieben.
7. Workspaces/Teams, geteilte Ordner, Versionierung, systemd-Unit/`/etc/fstab`-Helper, Papierkorb-Ordner.
