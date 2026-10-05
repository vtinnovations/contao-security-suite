# Lizenzierung (Free / Pro)

<p><strong>Deutsch (primär)</strong> · <a href="Lizenzierung.en.md">English version</a> · <a href="../README.md">← README</a></p>

Die Contao Security Suite gibt es in zwei Editionen, **Free** und **Pro** — und **für jede Edition ist
eine gültige signierte Lizenz erforderlich**. *Keine* Lizenz ist nicht dasselbe wie eine Free-Lizenz:
Eine nicht lizenzierte Installation führt nichts Neues aus (kein Audit-Scan, keine Behebung, kein
Pro-Bereich), bis eine gültige Free- oder Pro-Lizenz eingetragen ist. Alles bereits Aufgezeichnete
bleibt erhalten. Dieses Dokument beschreibt die Editionen, die Lizenzzustände und den
Aktivierungsablauf auf Administratorebene.

## Wo die Lizenz eingetragen wird

Die Lizenz wird **nicht** im Einstellungen-Bereich der Security Suite eingetragen, sondern im
normalen Contao-Backend:

**Einstellungen → Abschnitt „V‑T.ONE Licence management"**

Dieser Abschnitt ist die gemeinsame Lizenzverwaltung aller V‑T.ONE-Produkte. Ist ein weiteres
V‑T.ONE-Paket installiert (z. B. File Inspector), erscheinen dessen Lizenzfeld und das der
Security Suite im selben Fieldset. Die Security Suite fügt ihr Feld hinzu, ohne die Felder
anderer Pakete zu verschieben, umzubenennen oder zu überschreiben – unabhängig von der
Installationsreihenfolge.

Der Security-Suite-eigene Einstellungen-Bereich bleibt für die betrieblichen Pro-Einstellungen
zuständig; er enthält kein Lizenzfeld. Ein Free-Benutzer kann daher jederzeit über die normalen
Contao-Einstellungen eine Pro-Lizenz eintragen.

## Editionen

### Nicht lizenziert (keine gültige signierte Lizenz)

Es ist keine Lizenz gespeichert, oder die gespeicherte ist ungültig, widerrufen, ohne Free-Anspruch
abgelaufen, an eine andere Domain gebunden oder nicht verifizierbar. Das Dashboard öffnet sich und
weist darauf hin, dass eine Lizenz erforderlich ist; die Schaltfläche „Audit-Scan ausführen“ ist
gesperrt, und der Scan wird auch serverseitig abgewiesen (Dashboard-POST, der Befehl
`security-suite:scan` mit Exit-Code 5, geplante Scans). Nichts früher Aufgezeichnetes wird gelöscht.

### Free

Aktiv mit einer **gültigen signierten Free-Lizenz** (oder einer abgelaufenen Pro-Lizenz, deren
signierter Datensatz den Free-Funktionsumfang erhält).

**Verfügbar:**

- Das Security-Dashboard mit dem vollständigen Sicherheitsscore und seiner Aufschlüsselung.
- Die gesamte Analyse dahinter: Audit-Scan, Findings, Ereignisaufzeichnung, Login-Auswertung.
- Die Findings- und Schweregrad-Zusammenfassungen sowie die Login-Aktivität auf dem Dashboard.
- Der Kommandozeilenbefehl `security-suite:scan` und die Aufbewahrungs-Crons.

**Nicht verfügbar:**

- Alle Bereiche außer dem Dashboard (Sicherheitsprobleme, Ereignisse, Login-Sicherheit, CSP,
  HTTP-Header, Benutzer & Zugriff, Dateien, Erweiterungen, System, Berichte, Einstellungen).
- Jede Behebung: Einzel-Fix, Bereichs-„Alle beheben", Dashboard-„Alle beheben", Rollback.
- Berichts-Exporte.

Die gesperrten Registerkarten bleiben sichtbar und beschriftet, damit erkennbar ist, was Pro
enthält; ein Klick öffnet einen wiederverwendbaren Hinweis „Pro erforderlich" statt des
geschützten Moduls.

### Pro

Aktiv bei einem gültigen, signierten Pro-Datensatz (oder einem noch nicht abgelaufenen Trial),
der an eine hier konfigurierte Domain gebunden ist.

Alle Bereiche, alle Detailansichten und die gesamte Behebung sind freigeschaltet. Die
Pro-Lizenz ist eine Einmallizenz.

## Berechtigungsmatrix (administratorsichtbar)

| Fähigkeit | Nicht lizenziert | Free | Pro |
| --------- | ---------------- | ---- | --- |
| Dashboard öffnet sich (zeigt „Lizenz erforderlich“) | ✔ | ✔ | ✔ |
| Audit-Scan (Dashboard-Schaltfläche, Scan-POST, `security-suite:scan`, geplanter Scan) | – | ✔ | ✔ |
| Score und Feststellungs-Zusammenfassung aufgezeichneter Scans | ✔ | ✔ | ✔ |
| Aufbewahrungs-Crons (Datenpflege) | ✔ | ✔ | ✔ |
| Bereich „Sicherheitsprobleme" (Detailliste, Verlauf) | – | – | ✔ |
| Bereiche Ereignisse, Login-Sicherheit | – | – | ✔ |
| Bereiche CSP, HTTP-Header (Konfiguration) | – | – | ✔ |
| Bereiche Benutzer & Zugriff, Dateien, Erweiterungen, System | – | – | ✔ |
| Bereich Berichte und CSV-/Druck-Export | – | – | ✔ |
| Bereich Einstellungen (Security Suite) und Speichern | – | – | ✔ |
| Einzel-Fix, Bereichs- und Dashboard-„Alle beheben" | – | – | ✔ |
| Rollback einer Suite-eigenen Änderung | – | – | ✔ |

Jede dieser Grenzen wird serverseitig durchgesetzt. Ein von Hand zusammengesetzter Aufruf oder
eine direkte `do=`-URL umgeht die Lizenzierung nicht.

## Lizenzzustände

Der Abschnitt „V‑T.ONE Licence management" zeigt einen kurzen Statustext. Die möglichen Zustände:

| Zustand | Bedeutung | Effektive Edition |
| ------- | --------- | ----------------- |
| Keine aktive Lizenz | Es ist kein Lizenzschlüssel eingetragen. | Nicht lizenziert — kein Scan, kein Pro |
| Kostenlose Lizenz aktiv | Eine signierte Free-Lizenz ist eingetragen. | Free |
| Trial aktiv | Ein Trial-Datensatz ist gültig und noch nicht abgelaufen. | Pro |
| Pro-Lizenz aktiv | Ein gültiger Pro-Datensatz ist an eine hier konfigurierte Domain gebunden. | Pro |
| Pro-Lizenz abgelaufen — kostenlose Funktionen aktiv | Der Pro-Zeitraum ist verstrichen; der Datensatz erlaubt ausdrücklich den weiteren Betrieb des Free-Funktionsumfangs. | Free |
| Aktualisierung erforderlich | Der gespeicherte Datensatz ist veraltet. „Lizenz aktualisieren" wählen. | Nicht lizenziert (bis zur Aktualisierung) — kein Scan, kein Pro |
| Pro-Lizenz für diese Installation zurückgezogen | Der Anbieter hat einen signierten Widerruf ausgeliefert (meist, weil die Lizenz auf eine andere Domain umgezogen wurde). | Nicht lizenziert — lässt sich durch Wiederherstellen einer älteren Lizenzdatei nicht rückgängig machen — kein Scan, kein Pro |
| Lizenz muss erneut geprüft werden | Die Prüffrist ist abgelaufen und der Anbieter war nicht erreichbar. „Lizenz aktualisieren" wählen. | Nicht lizenziert (bis zur erneuten Prüfung) — kein Scan, kein Pro |
| Lizenz abgelaufen | Der Pro-Zeitraum ist verstrichen und es gibt keinen Free-Rückfall. | Nicht lizenziert — kein Scan, kein Pro |
| Noch nicht gültig | Der Startzeitpunkt der Lizenz liegt in der Zukunft. | Nicht lizenziert (bis zum Startzeitpunkt) — kein Scan, kein Pro |
| Nicht an eine hier konfigurierte Domain gebunden | Der Datensatz ist echt, aber keiner seiner gebundenen Hosts ist hier konfiguriert. | Nicht lizenziert — kein Scan, kein Pro |
| Für diese Installation ist keine Domain konfiguriert | Auf keiner Startseite ist eine Domain hinterlegt, sodass keine Lizenz zugeordnet werden kann. | Nicht lizenziert — kein Scan, kein Pro |
| Dieser Build kann Lizenzen nicht prüfen | Das Paket wurde nicht aus einem offiziellen Release installiert. Bitte neu installieren. | Nicht lizenziert — kein Scan, kein Pro |
| Keine gültige Lizenz | Der eingetragene Datensatz konnte nicht verifiziert werden. | Nicht lizenziert — kein Scan, kein Pro |

## Aktivierung, Aktualisierung, Entfernung

Im Abschnitt „V‑T.ONE Licence management":

1. **Aktivieren** – den Lizenzschlüssel eingeben und **„Lizenz prüfen und aktivieren"** wählen.
   Die Suite prüft den Schlüssel und lädt den zugehörigen signierten Datensatz. Erfolgt die
   Prüfung erfolgreich, wird Pro sofort freigeschaltet: Die Registerkarten öffnen sich, die
   Behebung wird verfügbar, und alle vorhandenen Analysen, Verläufe und Daten bleiben erhalten.
2. **Aktualisieren** – **„Lizenz aktualisieren"** wählen, um den gespeicherten Datensatz vom
   Anbieter neu abzurufen (z. B. nach einer Verlängerung oder einer Domain-Änderung). War der
   Dienst nicht erreichbar, bleibt die installierte Lizenz aktiv.
3. **Entfernen** – **„Lizenz entfernen"** wählen. Nach einer Bestätigung wird der Datensatz von
   der Installation entfernt; die Suite sperrt ihre Pro-Funktionen. **Es werden keine Findings,
   Ereignisse, Scans, Baselines oder Konfigurationen gelöscht.**

### Voraussetzung: konfigurierte Domain

Eine Lizenz kann nur aktiviert werden, wenn auf mindestens einer Startseite in der
Seitenstruktur eine Domain eingetragen ist. Ohne konfigurierte Domain meldet der Abschnitt dies
und die Aktivierung ist nicht möglich.

## Lizenzprüfung, Datenhaltung und Kommunikation

- Die reguläre Prüfung, ob eine Fähigkeit erlaubt ist, erfolgt **lokal und ohne Netzwerkaufruf**.
- Die Lizenzdaten werden **außerhalb des öffentlichen Web-Roots** im privaten Laufzeitverzeichnis
  der Suite unter `var/` abgelegt. Dieses Verzeichnis muss beschreibbar sein.
- Vertrauenswürdige HTTPS-Dienste des Anbieters werden **nur** bei den definierten
  Lizenzoperationen kontaktiert: Aktivierung, „Lizenz aktualisieren" und die anbieter-initiierte
  Zustellung eines aktualisierten Datensatzes.
- Ausgetauschte Lizenzdaten werden authentifiziert und integritätsgeschützt übertragen. Ein Paket, das
  für diese Installation nicht verifiziert werden kann, wird verworfen; die installierte Lizenz
  bleibt unverändert.
- Der Lizenzschlüssel wird nie an den Browser zurückgegeben – es werden nur seine letzten Zeichen
  angezeigt, damit ein Administrator erkennen kann, welcher Schlüssel installiert ist.
- Schlägt die Prüfung fehl, gilt die Installation als nicht lizenziert (kein Scan, keine
  Pro-Funktionen) – nie stillschweigend als Free. Der Betrieb von Contao wird durch ein Lizenzproblem nie unterbrochen.
- Ein abgelaufener Pro-Zeitraum fällt **nur dann** auf den Free-Funktionsumfang zurück, wenn der
  effektive Datensatz dieses Verhalten ausdrücklich erlaubt.

## Widerruf und Domainübertragung

Der Anbieter kann die Pro-Berechtigung einer Installation zurückziehen, ohne darum gebeten zu
werden. Das geschieht über denselben authentifizierten Kanal wie eine normale Aktualisierung — nie über
einen unauthentifizierten „Deaktivieren"-Befehl.

- Wird eine Lizenz von Domain A auf Domain B umgezogen, wird eine neue Lizenzversion ausgegeben: A
  erhält einen Widerruf, B seinen gültigen Datensatz. A sperrt beim nächsten Request, B
  schaltet frei.
- Die höchste hier akzeptierte Lizenzversion — Erteilung **oder** Widerruf — wird dauerhaft
  gespeichert. Das Wiederherstellen einer älteren, früher gültigen Lizenzdatei aus einem Backup
  bringt Pro nach einem Widerruf **nicht** zurück.
- Kann die Zustellung nicht erfolgen (Installation offline oder eingehende Requests blockiert),
  enthält die Lizenz eine Prüffrist: Die Berechtigung muss innerhalb dieser Frist erneut beim
  Anbieter geprüft werden. Danach ist die Installation ohne erfolgreiche Prüfung nicht lizenziert,
  bis ein neuerer gültiger Datensatz geladen wird. Eine Lizenz ohne Prüffrist wird durch einen
  nicht erreichbaren Anbieter nie abgeschaltet.
- Der Hintergrund-Runner `contao:cron` versucht die erneute Prüfung automatisch, sobald die letzte
  Prüfung veraltet ist; „Lizenz aktualisieren" tut es auf Anforderung.

## Übergänge

| Von | Nach | Verhalten |
| --- | ---- | --------- |
| Free | Pro | Registerkarten und Behebung werden freigeschaltet; alle Analysen, Verläufe und Daten bleiben erhalten. |
| Pro | Free (eine Free-Lizenz gilt) | Dashboard bleibt nutzbar; Pro-Registerkarten und -Aktionen werden gesperrt; Findings, Ereignisse, Scans, Baselines, Konfiguration und Verlauf bleiben gespeichert. |
| Free / Pro | Nicht lizenziert (entfernt, abgelaufen, widerrufen, Frist verstrichen, ungültig) | Das Dashboard öffnet sich und sagt, dass eine Lizenz erforderlich ist; Audit-Scans stoppen; Pro-Registerkarten und -Aktionen werden gesperrt; Findings, Ereignisse, Scans, Baselines, Konfiguration und Verlauf bleiben gespeichert. |
| Nicht lizenziert | Free / Pro | Das Scannen (und bei Pro alles andere) funktioniert wieder. |

Es werden nie Security-Suite-Daten aufgrund des Lizenzzustands gelöscht.
