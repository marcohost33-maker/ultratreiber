# UDX W32 – Stromausfall-Zustände des Receipt-Journals (Crash-State-Exploration)

Datum: 2026-12-05 | Autor: Coworker Research | Status: **RESEARCH / KEIN RELEASE / KEINE SICHERHEITSFREIGABE**

## Ausgangslage

W31 belegte das Receipt-Journal nur gegen **Prozessabstürze** (SIGKILL; seit W31.1 an jeder
SQL-Anweisung). Für den **Stromausfall** stützte sich die Aussage auf die SQLite-Dokumentation
(WAL + `synchronous=FULL` ist dauerhaft), nicht auf einen eigenen Versuch. Roadmap W31,
Punkt (4), nennt dafür eine VM mit Hard-Reset oder `dm-flakey`/`dm-log-writes`. Die
Cross-Family-Prüfung von #13 (GPT-6.2, Sammelreview 43d5f0b3, 2026-12-03: A2 UNVERIFIED, P2)
verlangt „Crash-Tests vor/nach Commit und ACK“ und eine native Linux-Prüfung mit strace.

Diese Umgebung hat weder Device-Mapper noch eine VM. FUSE ist vorhanden, LazyFS wäre aber ein
fremdes C++-Werkzeug mit eigener Build-Kette. W32 wählt deshalb die Methode, die ohne
Kernel-Eingriff auskommt und in CI läuft: **Aufzeichnen und Nachspielen der System-Calls**.

## Methode

ALICE (Pillai u. a., OSDI '14) zeichnet die System-Calls eines Workloads auf, baut daraus jeden
Plattenzustand, den ein Absturz hinterlassen kann, und prüft ihn mit einem Prüfskript. W32
übernimmt das für genau einen Prozess, den echten Server:

1. **Workload** (`tools/w32_crash_states.py --serve`): `ReceiptJournal(exclusive_owner=True)`
   wie in der Produktion (`serve_forever`), dazu die echte `linux_ipc.serve_connection_acked`,
   in einem Thread. Zwei Phasen in einem Trace. Phase 1 hat 7 Verbindungen: 3 × DELIVERED, eine
   vom Broker abgewiesene Anfrage, REJECTED, Abbruch ohne ACK, falscher Digest und eine Anfrage
   ohne ID. Danach schließt der Server das Journal (Checkpoint, WAL-`unlink`), öffnet es neu und
   ruft `recover()` auf. Phase 2 hat 3 Verbindungen: Replay der ersten ID, eine neue Anfrage und
   einen Abbruch.
2. **Aufzeichnung:** `strace -yy -xx -s 1048576` nur für die relevanten Calls (open, pwrite64,
   ftruncate, fsync/fdatasync, unlink/rename, sendto, mmap, dup …). `-xx` kodiert jedes Byte, auch
   in Pfaden, sodass der Parser keine Anführungszeichen-Heuristik braucht.
3. **Persistenzmodell (strikt POSIX, wie LazyFS „drop unsynced“):**
   - Dateidaten und -größe gelten erst nach `fsync`/`fdatasync` **dieser** Datei als dauerhaft.
   - Ein Verzeichniseintrag (Anlegen, `unlink`, `rename`) gilt erst nach `fsync` des
     **Verzeichnisses** als dauerhaft. Das ist strenger als ext4, das neue Einträge oft mitschreibt.
   - Für ungesyncte Writes gibt es je Absturzpunkt mehrere Varianten: alles verloren
     (`lazyfs_drop_unsynced`), geordnetes Präfix (`ordered_prefix`), 8 geseedete zufällige
     Teilmengen (`reordered_subset`, Reordering) und ein letzter Write, der an einer
     512-Byte-Sektorgrenze abgerissen ist (`torn_write`).
   - Für Verzeichnisänderungen gibt es die Varianten dauerhaft, Präfix und flüchtig. „Alle Writes
     und alle Einträge“ ist der **Anwendungsabsturz** (`application_crash`) und wird getrennt
     gezählt.
4. **Orakel (nur aus dem Trace, nie aus dem Workload-Skript):**
   - Ein gesendeter Antwort-Frame mit Code `OK`/`OBJECT_ACCESS_DENIED` verspricht eine Zeile mit
     **genau diesem** Antwort-Digest (write-ahead).
   - Ein Quittungs-Frame verspricht **genau diesen** Zustand.
   - `REPLAY_REJECTED` verspricht, dass die ID bekannt bleibt.
   - Jeder Zustand muss `PRAGMA integrity_check = ok` bestehen, als Journal öffnen
     (`exclusive_owner=True`, Schema- und Versionsprüfung) und `recover()` überstehen.
   - Eine Zusage gilt ab dem Call, mit dem das letzte Byte ihres Frames gesendet wurde.
5. **Fail-closed:** Folgende Fälle brechen die Analyse ab (`TraceError`), statt als bestanden zu
   zählen: ein nicht unterstützter Call auf einer Journal-Datei (`mmap`, `writev`, `dup`,
   `sendmsg`), ein fehlgeschlagener Journal-Write, ein abgeschnittener strace-String, eine
   unvollständige Zeile, eine nicht zerlegbare Zeile, ein unklassifizierter Antwortcode, ein
   relativer Pfad ohne Basis.

Gleiche Zustände werden über einen Inhalts-Hash nur einmal materialisiert. Das Paar
(Zustand, Zusagen) wird je Absturzpunkt einmal geprüft.

## Ergebnisse (lokal, `evidence/W32_CRASH_STATES.json`)

Linux 6.18, strace 6.8, SQLite 3.45.1 (`/usr/bin/python3.13`), 2026-12-05. Die Zahlen sind über
drei unabhängige Läufe identisch, die Exploration ist deterministisch (Seed 32).

| Lauf | Syscall-Ereignisse | Zustände (eindeutig) | geprüfte Paare | Zusagen | Verletzungen Stromausfall | Verletzungen Anwendungsabsturz |
|---|---:|---:|---:|---:|---:|---:|
| **`synchronous=FULL` (Produktion)** | 204 | 585 | 599 | 14 | **0** | **0** |
| Kontrolle `NORMAL` | 178 | 1318 | 2305 | 14 | 18 360 | 0 |
| Kontrolle `OFF` | 172 | 1880 | 3844 | 14 | 46 853 | 0 |
| Kontrolle Modell ohne `fsync` (FULL-Trace) | 204 | 1858 | 3178 | 14 | 55 097 | 0 |
| Kontrolle Modell ohne Verzeichnis-`fsync` (FULL-Trace) | 204 | 667 | 727 | 14 | 6432 | 0 |

Die Verletzungen zählen jedes Vorkommen über alle Strategien und Absturzpunkte; das Urteil
wird je Paar (Zustand, Zusagen) einmal berechnet und dann in jeder Strategie gezählt, die das
Paar erzeugt. Bis zum Codex-Review von PR #13 zählte nur das erste Vorkommen. Damit konnte die
Anwendungsabsturz-Zeile leer bei 0 stehen, obwohl ihr Zustand verletzend war (Befund reproduziert:
korrupte Bytes ergaben 0). Korrigiert und neu gemessen: Die Anwendungsabsturz-Zeile enthält 205
(FULL), 179 (NORMAL) und 173 (OFF) Zustände, alle ohne Verletzung.

Die erste Verletzung unter `NORMAL`/`OFF` ist jeweils `LOST_RESPONDING` direkt nach dem
gesendeten Antwort-Frame. Die Antwort war beim Client, ihr Receipt aber noch nicht auf der Platte,
also genau der Fall, den write-ahead mit `FULL` ausschließt.

**Bestätigte Vorhersage aus der SQLite-Dokumentation:** Unter einem Anwendungsabsturz sind auch
`OFF` und `NORMAL` dauerhaft (0 Verletzungen), unter einem Stromausfall nicht. Die
`FULL`-Konfiguration hält beides. Der Test prüft, dass die Anwendungsabsturz-Zeile tatsächlich
Zustände enthält (sonst wäre die 0 leer, siehe DK14).

**Was der Trace über die Produktion zeigt (ohne Codeänderung):**
- Jeder Commit endet mit `fdatasync` des WAL. Die Antwort und die Quittung werden erst danach
  gesendet.
- Beim Anlegen von `-journal` und `-wal` synct SQLite das Verzeichnis (`fdatasync` auf das
  Verzeichnis). Das deckt auch den Eintrag der DB-Datei, die `_secure_store` ohne
  Verzeichnis-Sync anlegt. Ohne diesen Verzeichnis-Sync gäbe es Verletzungen (Kontrolle oben):
  Er ist tragend.
- Beim Schließen läuft erst der Checkpoint mit `fdatasync` der DB, dann der `unlink` des WAL
  **ohne** Verzeichnis-Sync. Das WAL kann nach einem Stromausfall also wieder auftauchen. Diese
  Zustände sind im Modell enthalten und verletzen nichts: SQLite spielt die bereits
  übernommenen Frames erneut ein.

## Diskriminierung (`evidence/w32_dk_spec.json`, 18/18)

Jede tragende Regel des Werkzeugs wird gezielt gebrochen, und ein benannter Test muss rot werden:

- **Persistenzmodell:** `fsync` wirkungslos, Verzeichnis-`fsync` wirkungslos, neue Datei sofort
  dauerhaft (ext4- statt POSIX-Annahme), `unlink` sofort dauerhaft, `lazyfs` ohne Verlust, keine
  Torn Writes.
- **Orakel:** Quittung verspricht nichts, Digest-Abweichung nicht gemeldet, `integrity_check`
  ignoriert, unklassifizierter Code still übergangen.
- **Fail-closed:** `mmap` einer Journal-Datei akzeptiert, Teil-Write voll angewendet,
  abgeschnittener String akzeptiert.
- **Anwendungsabsturz:** nicht getrennt gezählt.

Der letzte Fall (DK14) **überlebte zuerst**. Ohne die Trennung blieb die
Anwendungsabsturz-Zählung trivial 0, und der Test prüfte nicht, dass sie befüllt ist. Der Test
ist verschärft, DK14 ist jetzt getötet. DK14 läuft den echten strace-Pfad und braucht deshalb
den CI-Job mit strace.

DK15–DK18 stammen aus dem Codex-Review von PR #13 (drei P2-Befunde, alle reproduziert, alle
behoben, jeweils mit einem Test, der am alten Stand rot ist):
- pfadbasiertes `truncate`, `link` und `linkat` (auch das Ziel) auf eine Journal-Datei wurde
  still verworfen, jetzt fail-closed;
- die Zählung je Strategie bei geteilten Zuständen (siehe oben);
- `tools/bench_w31_ack.py` erntete einen schon gestarteten Server nicht, wenn der zweite Start
  scheiterte, und auch keinen, dessen Socket nie erschien.

## Tests und CI

- `tests/test_w32_crash_states.py`: 24 Tests. Die portablen Einheitstests decken Parser
  (Socket-Pfeil `->` und Geräte-Annotation `<char M:m>` in `-yy`, Abweisungen), Normalisierung
  (relative Pfade, Teil-Writes, fail-closed), Modell, Orakel und ein Journal auf echten Bytes ab.
  `TracedLane` braucht Linux mit strace: Produktion 0/0, `OFF` rot nur unter Stromausfall,
  Modellkontrollen rot.
- CI-Job `power-loss-crash-states` (ubuntu-latest): installiert strace, führt die Tests aus,
  dazu den Produktionslauf mit Kontrollen (muss sauber sein), den `OFF`-Lauf (Exit 1 und
  Prüfung der Zählungen) und die W32-DK-Spec. Die drei JSON-Berichte werden als Artefakt
  hochgeladen.

## Was W32 NICHT belegt

- **Echte Hardware.** Ein Laufwerk, dessen flüchtiger Schreibcache Flushes ignoriert oder
  umordnet, verletzt jede Software-Annahme. Das Modell setzt voraus, dass `fsync` hält, was
  POSIX verspricht. Kein Power-Cut-Rig, kein `dm-log-writes` auf Blockebene, keine VM mit
  Hard-Reset.
- **Andere Dateisysteme und Optionen.** Das Modell ist strenger als ext4 (es nimmt weniger
  Dauerhaftigkeit an). Ein Zustand, den es erlaubt, muss daher nicht real vorkommen; umgekehrt
  bleibt kein realer Zustand außerhalb, solange `fsync` korrekt ist. Nicht modelliert: Inhalte
  jenseits der Dateigröße nach einem Abriss (das Modell füllt mit Nullen), Metadaten wie Rechte
  und Zeitstempel, `-shm` und `mmap` (die Produktion nutzt keine, ein `mmap` würde abbrechen).
- **Nur ein Workload.** Zehn Verbindungen und ein Neustart. Kapazitätsgrenze, `prune()`,
  Uhrfehler und Latch-Pfade unter Stromausfall sind nicht Teil des Traces (fehlgeschlagene
  Journal-I/O bricht die Analyse ab, statt sie zu bewerten).
- **Wirkung außerhalb des Journals.** Das Journal bleibt dauerhaft, aber eine Wirkung am Ziel
  ist nicht Teil seiner Transaktion (GPT-6.2 A2: „Wirkung und Receipt trennen“). Die UDX-Lane ist
  read-only, daher gibt es keine solche Wirkung. Für schreibende Aktionen bräuchte es einen
  idempotenten Sink.
- **Windows, C++, Same-UID-Fälschung des ACK, Anwendungsverarbeitung:** unverändert wie in W31.
- Unabhängige Prüfung: Die Zahlen sind E2 (lokal, Original-Repo). Der CI-Lauf auf
  ubuntu-latest folgt mit dem PR.

## Quellen

- T. S. Pillai u. a., *All File Systems Are Not Created Equal: On the Complexity of Crafting
  Crash-Consistent Applications*, OSDI 2014: https://research.cs.wisc.edu/adsl/Publications/alice-osdi14.html
- M. Ramos u. a., *LazyFS: A FUSE file system with an internal dedicated page cache, for
  exposing durability bugs*, PVLDB 17 (2024): https://www.vldb.org/pvldb/vol17/p3017-ramos.pdf
- Jepsen, NATS 2.12.1 (LazyFS zum Simulieren von Stromausfällen): https://jepsen.io/analyses/nats-2.12.1
- SQLite, Write-Ahead Logging und PRAGMA synchronous: https://www.sqlite.org/wal.html,
  https://www.sqlite.org/pragma.html#pragma_synchronous
- POSIX fsync (Daten und Metadaten der Datei; Verzeichniseinträge brauchen das Verzeichnis):
  https://pubs.opengroup.org/onlinepubs/9799919799/functions/fsync.html
