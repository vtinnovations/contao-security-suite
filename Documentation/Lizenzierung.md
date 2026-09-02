# Lizenzierung (Free / Pro)

<p><strong>Deutsch (primär)</strong> · <a href="Lizenzierung.en.md">English version</a> · <a href="../README.md">← README</a></p>

Die Contao Security Suite gibt es in zwei Editionen: **Free** und **Pro**. Dieses Dokument
beschreibt die Editionen, die Lizenzzustände und den Aktivierungsablauf auf Administratorebene.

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

### Free

Aktiv, wenn keine gültige Pro-Lizenz vorliegt (oder eine signierte Free-Lizenz).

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

| Fähigkeit | Free | Pro |
| --------- | ---- | --- |
| Security-Dashboard und Analyse-Engine | ✔ | ✔ |
| Sicherheitsscore und Findings-Zusammenfassung | ✔ | ✔ |
| `security-suite:scan`, Aufbewahrungs-Crons | ✔ | ✔ |
| Bereich „Sicherheitsprobleme" (Detailliste, Verlauf) | – | ✔ |
| Bereiche Ereignisse, Login-Sicherheit | – | ✔ |
| Bereiche CSP, HTTP-Header (Konfiguration) | – | ✔ |
| Bereiche Benutzer & Zugriff, Dateien, Erweiterungen, System | – | ✔ |
| Bereich Berichte und CSV-/Druck-Export | – | ✔ |
| Bereich Einstellungen (Security Suite) und Speichern | – | ✔ |
| Einzel-Fix, Bereichs- und Dashboard-„Alle beheben" | – | ✔ |
| Rollback einer Suite-eigenen Änderung | – | ✔ |

Jede dieser Grenzen wird serverseitig durchgesetzt. Ein von Hand zusammengesetzter Aufruf oder
eine direkte `do=`-URL umgeht die Lizenzierung nicht.

## Lizenzzustände

Der Abschnitt „V‑T.ONE Licence management" zeigt einen kurzen Statustext. Die möglichen Zustände:

| Zustand | Bedeutung | Effektive Edition |
| ------- | --------- | ----------------- |
| Keine aktive Lizenz | Es ist kein Lizenzschlüssel eingetragen. | Free |
| Kostenlose Lizenz aktiv | Eine signierte Free-Lizenz ist eingetragen. | Free |
| Trial aktiv | Ein Trial-Datensatz ist gültig und noch nicht abgelaufen. | Pro |
| Pro-Lizenz aktiv | Ein gültiger Pro-Datensatz ist an eine hier konfigurierte Domain gebunden. | Pro |
| Pro-Lizenz abgelaufen — kostenlose Funktionen aktiv | Der Pro-Zeitraum ist verstrichen; der Datensatz erlaubt ausdrücklich den weiteren Betrieb des Free-Funktionsumfangs. | Free |
| Aktualisierung erforderlich | Der Datensatz ist echt, stammt aber aus einer Zeit vor den Mehr-Domain-Feldern. „Lizenz aktualisieren" wählen. | Free (bis zur Aktualisierung) |
| Lizenz abgelaufen | Der Pro-Zeitraum ist verstrichen und es gibt keinen Free-Rückfall. | Free |
| Noch nicht gültig | Der Startzeitpunkt der Lizenz liegt in der Zukunft. | Free (bis zum Startzeitpunkt) |
| Nicht an eine hier konfigurierte Domain gebunden | Der Datensatz ist echt, aber keiner seiner gebundenen Hosts ist hier konfiguriert. | Free |
| Für diese Installation ist keine Domain konfiguriert | Auf keiner Startseite ist eine Domain hinterlegt, sodass keine Lizenz zugeordnet werden kann. | Free |
| Dieser Build kann Lizenzen nicht prüfen | Das Paket wurde nicht aus einem offiziellen Release installiert. Bitte neu installieren. | Free |
| Keine gültige Lizenz | Der eingetragene Datensatz konnte nicht verifiziert werden. | Free |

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
- Der Lizenzdatensatz wird **außerhalb des öffentlichen Web-Roots** unter
  `var/contao_security_suite/` abgelegt. Dieses Verzeichnis muss beschreibbar sein.
- Vertrauenswürdige HTTPS-Dienste des Anbieters werden **nur** bei den definierten
  Lizenzoperationen kontaktiert: Aktivierung, „Lizenz aktualisieren" und die anbieter-initiierte
  Zustellung eines aktualisierten Datensatzes.
- Ausgetauschte Lizenzdaten werden signiert und integritätsgeschützt übertragen. Ein Paket, das
  für diese Installation nicht verifiziert werden kann, wird verworfen; die installierte Lizenz
  bleibt unverändert.
- Der Lizenzschlüssel wird nie an den Browser zurückgegeben – es werden nur seine letzten Zeichen
  angezeigt, damit ein Administrator erkennen kann, welcher Schlüssel installiert ist.
- Schlägt die Prüfung fehl, wird der eingeschränkte Funktionsumfang deaktiviert (Rückfall auf
  Free). Der Betrieb von Contao wird durch ein Lizenzproblem nie unterbrochen.
- Ein abgelaufener Pro-Zeitraum fällt **nur dann** auf den Free-Funktionsumfang zurück, wenn der
  effektive Datensatz dieses Verhalten ausdrücklich erlaubt.

## Übergänge

| Von | Nach | Verhalten |
| --- | ---- | --------- |
| Free | Pro | Registerkarten und Behebung werden freigeschaltet; alle Analysen, Verläufe und Daten bleiben erhalten. |
| Pro | Free (entfernt oder abgelaufen) | Dashboard bleibt nutzbar; Pro-Registerkarten und -Aktionen werden gesperrt; Findings, Ereignisse, Scans, Baselines, Konfiguration und Verlauf bleiben gespeichert. |

Es werden nie Security-Suite-Daten aufgrund des Lizenzzustands gelöscht.
