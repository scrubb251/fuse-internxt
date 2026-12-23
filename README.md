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
| WORM | **Nur mit `mount --worm`** (ohne die Option entstehen keine neuen Sperren; bestehende gelten bis zu ihrem Ablauf weiter). Dann gilt es im ganzen Drive: Eine Datei wird **für eine feste Dauer gesperrt**, sobald niemand mehr Schreibrechte hat (`chmod a-w`/`444`, oder Anlegen mit Modus 0444 und Schließen). Die Dauer gibt `--worm-retention` an (`2y` Standard; Zahl + `s`, `min`, `h`, `d`, `w`, `y` mit y = 365 Tage). `--worm-retention` und `--worm-exclude` ohne `--worm` brechen den Mount mit einer Fehlermeldung ab. Gesperrte Dateien lassen sich über das Modul nicht schreiben, kürzen, löschen, umbenennen, ersetzen oder in Rechten/Zeiten ändern, auch nicht als root und nicht mit `chmod u+w`; Ordner mit gesperrten Dateien lassen sich nicht umbenennen oder verschieben. Sperre und Ablaufdatum (`locked`: `at`, `until`, UTC) stehen in der Rechte-Datei und werden gespeichert, bevor `chmod` Erfolg meldet (sonst `EIO`, keine Sperre). Das Ablaufdatum steht beim Sperren fest; eine andere Dauer bei einem späteren Mount ändert bestehende Sperren nicht. Nach Ablauf ist die Datei eine normale schreibgeschützte Datei (freigeben mit `chmod`, löschbar). `--worm-exclude /Ordner` (wiederholbar, inkl. Unterordner, nur für diesen Mount) verhindert **neue** Sperren dort, z. B. für Git-Repositories (Git legt schreibgeschützte Objekte an); bereits gesperrte Dateien bleiben bis zum Ablauf gesperrt. Schon vorher schreibgeschützte Dateien werden nicht rückwirkend gesperrt, sondern erst bei erneutem `chmod`. **Grenzen:** Der Schutz gilt nur in diesem Modul; über die Internxt-Web-App oder andere Clients lassen sich Dateien und Rechte-Datei weiter ändern. Das Ablaufdatum wird mit der Uhr des Clients geprüft. |
| Löschen | verschiebt in den Papierkorb (`POST /storage/trash/add`), nicht endgültig |

## Tests

```bash
./run_tests.sh            # oder: make test
```

Ein Kommando startet alle Testdateien nacheinander (pyfuse3 unterstützt nur einen Mount pro Prozess), legt beim
ersten Lauf `.venv` an, installiert Abhängigkeiten und gibt am Ende eine Zusammenfassung aus; Exit-Code 1 bei
Fehlern. Einzelne Dateien: `./run_tests.sh tests/test_worm.py`, zusätzliche pytest-Optionen über `PYTEST_ARGS="-x -k chmod"`.
Voraussetzung für die FUSE-Tests: `fuse3`, `libfuse3-dev`, `/dev/fuse` (sonst werden sie übersprungen).

| Datei | Prüft |
|---|---|
| `test_crypto.py` | Known-Answer-Tests der Krypto (Werte aus dem Original-JavaScript) |
| `test_crypto_crosscheck.py` | Vergleich mit dem Originalcode aus `internxt/cli`/`inxt-js` unter Node.js (braucht `node`+`npm`, wird automatisch installiert) |
| `test_login.py` | Login, 2FA, falsches Passwort, Zugangsdatei (0600), Token-Refresh |
| `test_api.py` | Upload/Download (einfach, multipart, leer), Range-Reads, Hash-Prüfung, Ordner-/Dateieinträge |
| `test_mount.py` | echter FUSE-Mount gegen Mock: Schreiben/Lesen, mkdir, rename, move, Truncate, statfs, Unicode |
| `test_permissions.py` | chmod/umask, Persistenz, schreibgeschützte Rechte-Datei, Kernel-Durchsetzung, Ladefehler |
| `test_worm.py` | WORM: Sperre per chmod/Anlegen, Durchsetzung auch als root, Ablauf, feste Frist über Remounts, Ausnahmeordner, Dauer-Parser |
| `test_cli.py` | echte Prozesse: Hintergrund-Mount mit Exit-Code 0, Abbruch mit 1, Aushängen |
| `live/test_live.py` | **optional** gegen einen echten Account (`INXT_TEST_EMAIL`, `INXT_TEST_PASSWORD`, `INXT_TEST_TFA`); bisher nicht gegen einen echten Account gelaufen |

Die Mock-API (`tests/mock_internxt.py`) prüft wie der echte Server Bearer-/Basic-Auth, Shard-Hashes und Multipart-ETags.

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
