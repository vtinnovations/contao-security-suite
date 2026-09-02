<p align="center">
  <img src="logo.svg" alt="Contao Security Suite" width="96" height="96">
</p>

<h1 align="center">Contao Security Suite</h1>

<p align="center">Contao-native Sicherheitsüberwachung, ‑Audit und ‑Härtung mit einer modernen Backend-Sicherheitskonsole.</p>

<p align="center">
  <img src="https://img.shields.io/badge/PHP-%5E8.1-777BB4?logo=php&logoColor=white" alt="PHP ^8.1">
  <img src="https://img.shields.io/badge/Contao-%5E5.3-F47C00?logo=contao&logoColor=white" alt="Contao ^5.3">
  <img src="https://img.shields.io/badge/Lizenz-proprietär-blue" alt="Proprietäre Lizenz">
</p>

<p align="center"><strong>Deutsch (primär)</strong> · <a href="README.en.md">English version</a></p>

---

## Projektübersicht

Die Contao Security Suite ist ein Contao-Bundle, das eine Backend-Sicherheitskonsole für eine
Contao-Installation bereitstellt. Sie beantwortet zwei Fragen gleichzeitig:

1. **Sicherheitslage** – ist diese Installation sicher konfiguriert?
2. **Sicherheitsaktivität** – ist etwas Auffälliges geschehen?

Dazu führt sie einen Satz lokaler Sicherheitsprüfungen aus, berechnet daraus einen
Sicherheitsscore, verwaltet Feststellungen („Findings") über ihren gesamten Lebenszyklus,
zeichnet Sicherheitsereignisse auf, wertet die Backend-Anmeldeaktivität aus und bietet – in der
Pro-Edition – eine geführte Ein-Klick-Behebung für die Probleme, die sich sicher automatisch
korrigieren lassen.

| Eigenschaft | Wert |
| ----------- | ---- |
| Paket | `vtinnovations/contao-security-suite` |
| Typ | `contao-bundle` |
| Namespace | `Vtinnovations\ContaoSecuritySuite` |
| Lizenzmodell | proprietär, Free / Pro (V‑T.ONE) |
| Website | <https://www.v-t.one> |

## Aktueller Implementierungsstatus

Alle zwölf Bereiche der Suite sind als echte, funktionsfähige Module umgesetzt. Der
Sicherheitsscore, die Findings, die Ereignisse, die Login-Auswertung und die Dashboard-Kacheln
stammen aus tatsächlich erhobenen Daten – nicht aus Beispieldaten. Die Analyse-Engine ist in der
Free- **und** in der Pro-Edition aktiv; die Lizenzierung schaltet den Zugriff auf die Bereiche
außer dem Dashboard sowie sämtliche verändernden Aktionen frei, nicht die Analyse selbst.

Das Repository trägt die Version `dev-main` und ist nicht getaggt. Es wird als Git- bzw.
Pfad-Repository oder über den Contao Manager aus dem V‑T.ONE-Paketkanal installiert.

## Unterstützte Versionen

| Komponente | Anforderung |
| ---------- | ----------- |
| PHP | `^8.1` |
| Contao | `^5.3` (`contao/core-bundle`) |
| Symfony | `^6.4 \|\| ^7.0` (durch Contao vorgegeben) |
| Doctrine DBAL | `^3.6 \|\| ^4.0` |
| Zwei-Faktor-Authentifizierung | `scheb/2fa-bundle` `^6 \|\| ^7 \|\| ^8` |
| Datenbank | die von Contao verwendete MySQL-/MariaDB-Verbindung |

## Systemvoraussetzungen

- Eine lauffähige Contao-5.3-Installation mit Datenbankzugriff.
- Composer für die Installation und Aktualisierung des Bundles.
- Schreibrechte auf das Contao-Projektverzeichnis `var/` – insbesondere
  `var/contao_security_suite/`, wo der signierte Lizenzdatensatz außerhalb des öffentlichen
  Web-Roots abgelegt wird.
- Für geplante Scans: ein eingerichteter Contao-Cron (`contao:cron`, per System-Cron oder Weblauf).
- Für die Schwachstellenprüfung der Erweiterungen: das PHP-Kommando `composer` muss auf dem
  Server ausführbar sein (die Suite ruft `composer audit` über einen Unterprozess auf).
- Optional ein Symfony-HTTP-Client. Fehlt er, funktioniert die Suite weiter; Lizenz-Operationen,
  die den Anbieter kontaktieren, melden dann „Dienst nicht erreichbar", ohne den gespeicherten
  Zustand zu verändern.

## Installation

```bash
composer require vtinnovations/contao-security-suite
```

Anschließend die Datenbank aktualisieren und den Cache leeren:

```bash
vendor/bin/contao-console contao:migrate
vendor/bin/contao-console cache:clear
```

Über den **Contao Manager** wird das Paket wie jedes andere Bundle hinzugefügt; der Manager führt
Migration und Cache-Leerung selbst aus. Die Backend-Assets (CSS/JS) werden bei der
Paketinstallation nach `public/bundles/vtinnovationscontaosecuritysuite/` kopiert.

Es sind keine Einträge in `config/config.yaml`, keine manuelle Bundle-Registrierung und keine
Änderungen an `.htaccess` oder an der Server-Konfiguration erforderlich. Die Bundle- und
Routen-Registrierung übernimmt das mitgelieferte Contao-Manager-Plugin.

## Backend-Zugriff und Berechtigungen

Die Suite wird über einen **einzigen Einstiegspunkt** erreicht: **Einstellungen → Security Suite**
in der linken Backend-Navigation (Contao-Kerngruppe „System"). Dieser Eintrag öffnet das
Security-Dashboard. Alle weiteren Bereiche werden über die horizontale Registerkartenleiste
innerhalb jeder Seite angesteuert; sie sind aus der linken Navigation ausgeblendet, aber
einzeln als Backend-Module registriert und werden von Contao einzeln rechtlich geprüft.

- **Administratoren** haben Zugriff auf alle Bereiche.
- **Nicht-Administratoren** benötigen die jeweiligen Backend-Modulrechte
  (`security_suite_dashboard`, `security_suite_issues`, …), die in der Benutzergruppe freigegeben
  werden. Zusätzlich entscheidet die Edition (siehe unten), ob ein Pro-Bereich überhaupt
  geöffnet werden kann.
- Jede verändernde Aktion ist ausschließlich per `POST` erreichbar, im Backend-Scope, mit
  Prüfung des Contao-Request-Tokens und einer erneuten serverseitigen Rechteprüfung.

## Editionen: Free und Pro

Die Lizenz wird **nicht** im Einstellungen-Bereich der Suite eingetragen, sondern im normalen
Contao-Backend unter **Einstellungen → „V‑T.ONE Licence management"**. Dieser Abschnitt ist die
gemeinsame Lizenzverwaltung aller V‑T.ONE-Produkte; die Contao Security Suite fügt dort ihr
eigenes Feld hinzu, ohne die Felder anderer V‑T.ONE-Pakete zu verändern.

| Edition | Voraussetzung | Verfügbar |
| ------- | ------------- | --------- |
| **Free** | keine gültige Pro-Lizenz (oder eine signierte Free-Lizenz) | Security-Dashboard und die vollständige Analyse dahinter: Audit-Scan, Score, Findings-Zusammenfassung, Ereignis- und Login-Übersicht auf dem Dashboard, `security-suite:scan` und die Aufbewahrungs-Crons. |
| **Pro** | gültiger, signierter Pro-Datensatz (oder unbefristeter Trial), an eine hier konfigurierte Domain gebunden | Alle Bereiche, alle Detailansichten, Ereignisse, Login-Sicherheit, CSP, HTTP-Header, Benutzer & Zugriff, Dateien, Erweiterungen, System, Berichte, Einstellungen sowie die gesamte Behebung (Einzel-Fix, Bereichs-„Alle beheben", Dashboard-„Alle beheben", Rollback). |

Die Lizenzprüfung erfolgt lokal und ohne Netzwerkaufruf. Schlägt die Auswertung aus irgendeinem
Grund fehl, ist das Ergebnis **Free** – ein Lizenzproblem nimmt einem Administrator nie die
Sicht auf die Sicherheitslage und führt nie zu einem defekten Backend. Beim Entfernen oder
Ablaufen der Lizenz bleiben alle gespeicherten Findings, Ereignisse, Scans, Baselines,
Konfigurationen und Verläufe erhalten.

Details – Lizenzzustände, Aktivierung, Aktualisierung, Entfernung und die vollständige
Berechtigungsmatrix – stehen in [`Documentation/Lizenzierung.md`](Documentation/Lizenzierung.md).

## Navigationsbereiche

Reihenfolge wie in der Registerkartenleiste der Suite:

| # | Bereich | Zweck | Edition |
| - | ------- | ----- | ------- |
| 1 | **Dashboard** | Sicherheitsscore mit Aufschlüsselung je Domain, Kennzahlen, Aktivitätsdiagramm, Findings-nach-Schweregrad, priorisierte Probleme, Login-/Angriffsauswertung, kombinierte Zeitleiste, Status der Sicherheitskontrollen, CSP-Vorschau, Scan-Status, 30-Tage-Score-Trend. | Free und Pro |
| 2 | **Sicherheitsprobleme** | Priorisierte Findings-Liste mit vollständigem Lebenszyklus (offen, behoben, Behebung ausstehend, ignoriert, Risiko akzeptiert), Verlauf, Filter, Suche, Einzelbehebung und „Alle beheben". | Nur Pro |
| 3 | **Ereignisse** | Aufgezeichnete Sicherheitsereignis-Telemetrie (Backend-Anmeldeaktivität, Scan-Lebenszyklus, Finding-Übergänge) mit Blättern und CSV-Export der gefilterten Ansicht. | Nur Pro |
| 4 | **Login-Sicherheit** | Auswertung der Backend-Authentifizierung: erfolgreiche und auffällige Anmeldungen, gezielt angegriffene Konten, Quell-IP-Adressen, Trend. Ausschließlich beobachtend. | Nur Pro |
| 5 | **CSP** | Bedienbare Konfigurationsschicht über der nativen Content-Security-Policy je Contao-Website-Root. | Nur Pro |
| 6 | **HTTP-Header** | Konfiguration der anwendungsseitigen Sicherheits-Header je Website-Root, Live-Prüfung der tatsächlichen Antwort, Konfliktanalyse, HSTS-Status. | Nur Pro |
| 7 | **Benutzer & Zugriff** | Read-only-Audit der Backend-Konten, Gruppen, Rechte und 2FA-Abdeckung. | Nur Pro |
| 8 | **Dateien** | Begrenzter Dateisystem-Scan, Datei-Integritäts-Baseline, Prüfung auf öffentlich erreichbare sensible Dateien, auffällige Dateien und Dateisystemrechte. | Nur Pro |
| 9 | **Erweiterungen** | Composer-Inventar, `composer audit`, bekannte Schwachstellen, aufgegebene Pakete, Composer-Integrität. | Nur Pro |
| 10 | **System** | Read-only-Audit von Contao-, Server- und Umgebungs-Sicherheitskonfiguration (PHP-Laufzeit, Session-Cookies, vertrauenswürdige Proxys, Debug-Modus, PHP-Version, Contao-Version). | Nur Pro |
| 11 | **Berichte** | Fünf Berichtstypen aus persistierten Daten, Export als CSV (formelinjektionssicher) und als druckfreundliche HTML-Seite. | Nur Pro |
| 12 | **Einstellungen** | Zentraler typisierter Konfigurationsspeicher der Suite mit Prüfschema und Änderungsprotokoll. | Nur Pro |

### Verifizierte Modulfunktionen

- **Dashboard** – rendert ausschließlich aus persistierten Scan-, Finding- und Ereignisdaten;
  Diagramme werden als Inline-SVG aus in PHP berechneter Geometrie erzeugt (keine
  Diagrammbibliothek, kein CDN, kein Frontend-Framework). Der Sichtbereich („24 h / 7 Tage /
  30 Tage") und die Website-Auswahl bei mehreren Roots werden serverseitig ausgewertet.
- **Sicherheitsprobleme** – jede offene Feststellung erhält je nach Behebungsklasse eine
  Aktion: `Problem beheben` (automatisch), `2FA einrichten` (Verweis auf die
  Contao-Benutzerverwaltung) oder einen geführten Hinweis mit Direktlink. Manuelle
  Entscheidungen (ignorieren, Risiko akzeptieren, wieder öffnen) sind reine
  Statusübergänge und ersetzen nie eine echte Behebung.
- **Ereignisse** – wiederholte identische Fehlversuchssignaturen (gleicher Typ, Ausgang,
  Benutzername, IP) innerhalb eines rollierenden Ein-Stunden-Fensters erhöhen einen Zähler auf
  einer Zeile, statt neue Zeilen anzulegen; das begrenzt das Zeilenwachstum unter Dauerlast.
- **Login-Sicherheit** – die Erkennungsschwellen (Zeitfenster, Mindestversuche je Benutzername
  und je IP, verteilte Angriffe, Password-Spraying, Erfolg nach Fehlversuchen) sind in den
  Einstellungen konfigurierbar.
- **CSP** – die vom Administrator gewählten Presets und Eigenregeln werden zu einer Policy
  kompiliert, gegen Contaos eigenen CSP-Parser validiert und in das native Feld `tl_page.csp`
  geschrieben (erzwungen; `cspReportOnly` und `cspReportLog` bleiben aus). Vor jeder Änderung
  wird der vorherige native Zustand in `tl_secsuite_csp_backup` gesichert. Nonces für Inline-
  Skripte bleiben vollständig Contao-nativ.
- **HTTP-Header** – die konfigurierten Header werden über einen `kernel.response`-Listener
  (niemals über `.htaccess`) und nur dann gesetzt, wenn sie nicht bereits auf der Antwort
  vorhanden sind – ein von Webserver, Proxy oder anderem Bundle gesetzter Header bleibt
  unangetastet. HSTS bleibt bewusst bei Contaos eigenen `contao.security.hsts`-Einstellungen.
- **Benutzer & Zugriff** – ändert nie ein Konto oder die Contao-Authentifizierung; jeder
  Aktionslink zeigt auf Contaos eigene Benutzer- bzw. Gruppenverwaltung.
- **Dateien** – der Scan-Bereich ist begrenzt (`public/`, `config/`, `templates/`, die
  Projekt-Manifestdateien und die Bundle-Quelle) und in den Einstellungen erweiterbar bzw.
  einschränkbar. Die Integritäts-Baseline (`tl_secsuite_file_baseline`) speichert SHA-256-Hash,
  Größe und Änderungszeit – **nie Dateiinhalte**. Das Anlegen oder Aktualisieren der Baseline
  ist eine bewusste, bestätigte Backend-Aktion und wird als Ereignis protokolliert; ein Scan
  überschreibt die Baseline nie von selbst.
- **Erweiterungen** – „Advisory-Daten nicht verfügbar" wird deutlich von „keine Schwachstellen"
  unterschieden. Die Netzwerknutzung von `composer audit` und die Einbeziehung transitiver
  Abhängigkeiten sind in den Einstellungen abschaltbar.
- **System** – ausschließlich lesend. Für Werte, die sich aus der Anwendung heraus nicht ändern
  lassen (z. B. `expose_php`, eine `PHP_INI_SYSTEM`-Einstellung), nennt der Bereich die
  konkrete Server-seitige Änderung und behauptet keinen Erfolg, bis die Laufzeit die Änderung
  beim nächsten Scan bestätigt.
- **Berichte** – jeder Export wird als Sicherheitsereignis protokolliert; CSV-Ausgaben sind
  gegen Formelinjektion abgesichert; die Druckansicht enthält keine Geheimnisse.
- **Einstellungen** – alle Schlüssel sind zentral in einem Schema deklariert und typisiert; ein
  Wert außerhalb seiner Grenzen wird abgewiesen. Sicherheitsrelevante Änderungen werden in
  `tl_secsuite_setting_log` protokolliert (Werte als kurze Zeichenketten, nie Geheimnisse). Ein
  fehlender Schlüssel bedeutet „codierter Standardwert", sodass eine frische Installation sich
  wie zuvor verhält.

## Sicherheitsprüfungen und Score

Die Suite registriert **26 unabhängige Sicherheitsprüfungen** in neun Sicherheitsdomänen. Jede
Prüfung wertet ausschließlich lokalen Contao-/Anwendungszustand aus, läuft isoliert (eine
fehlschlagende Prüfung stoppt die übrigen nicht) und liefert ein einzelnes Ergebnis. Der
Score wird je Domäne aggregiert und daraus ein Gesamtwert von 0–100 gebildet, der ausdrücklich
nur die bisher implementierten Prüfungen widerspiegelt.

| Domäne | Prüfungen |
| ------ | --------- |
| Contao-Kern | 1 |
| Erweiterungen | 3 |
| Authentifizierung | 2 |
| HTTP-Header | 4 |
| CSP | 3 |
| Server-Konfiguration | 5 |
| Dateisicherheit | 4 |
| Benutzersicherheit | 3 |
| Überwachung | 1 |

Die vollständige Referenz aller 26 Prüfungen – erkannter Zustand, Sicherheitsdomäne,
Behebungsklasse, Verifikation und Rollback – steht in
[`Documentation/Sicherheitspruefungen.md`](Documentation/Sicherheitspruefungen.md).

### Einen Scan auslösen

| Weg | Beschreibung |
| --- | ------------ |
| Backend | Schaltfläche **„Audit-Scan ausführen"** auf dem Dashboard (`POST`, Request-Token, erneute Rechteprüfung). |
| Kommandozeile | `vendor/bin/contao-console security-suite:scan` |
| Cron | Contao-Cron-Job, wenn geplante Scans in den Einstellungen aktiviert sind und die konfigurierte Frequenz zum ausgelösten Intervall passt. |

Ein Scan **liest nur** Konfiguration und zeichnet Findings auf. Er ändert nichts an der Website.

## Behebung von Sicherheitsproblemen (Pro)

Jede Behebungsklasse und ihr Weg:

| Klasse | Bedeutung | Bestätigung |
| ------ | --------- | ----------- |
| `AutoSafe` | folgenlose Korrektur (z. B. Härtung der Suite-Einstellungen) | keine |
| `AutoConfirm` | automatische Korrektur mit möglicher Verhaltensänderung (Sicherheits-Header, CSP-Baseline, CSP-Reporting) | ein bestätigender Dialog |
| `Assisted` | geführt: Direktlink in den zuständigen Contao-Bereich plus exakte Schritte | – |
| `Manual` | präzise Anleitung; die Umgebung erlaubt keine Automatisierung | – |
| `None` | keine Fehfeststellung im eigentlichen Sinne (rein informativ) | – |

Aktuell automatisch behebbar: `suite.hardening`, `headers.security_headers`, `csp.configuration`
und `csp.policy_quality`. Alle anderen sind bewusst geführt oder manuell – aus Sicherheitsgründen
(keine blinden Änderungen an Webserver-Konfiguration, kein Löschen unbekannter Dateien, kein
unbeschränktes `composer update`).

- **Einzel-Fix** – eine Schaltfläche je offener Feststellung.
- **Bereichs-„Alle beheben"** – oben in jedem Bereich, der Findings besitzt: „N offene Probleme /
  M behebbar / [Alle beheben]".
- **„Alle beheben" auf der Seite „Sicherheitsprobleme"** – nutzt denselben Dialog und Endpunkt.
- **Globales „Alle beheben" auf dem Dashboard** – führt alle verfügbaren Behebungen der gesamten
  Suite aus.
- Vor jeder Sammelbehebung erscheint ein **eigener, gestalteter Bestätigungsdialog** (ein
  natives `<dialog>`-Element mit Fokusfalle, ESC-Schließen und Fokus-Rückgabe). Der
  browser-eigene `confirm()`-Dialog wird nicht verwendet.
- **2FA ist die ausdrückliche Ausnahme.** Die Suite legt kein 2FA-Geheimnis an, verändert kein
  Konto und markiert nichts als behoben. Sie bietet den Link `2FA einrichten` in Contaos
  Benutzerkonfiguration; die Feststellung löst sich beim nächsten Scan von selbst auf, sobald
  Contao 2FA als aktiv meldet. Das globale „Alle beheben" überspringt 2FA und weist es als
  „manuelle Aktion erforderlich" aus.
- Jede Behebung durchläuft **Vorschau → Anwenden → Verifizieren → erneuter Scan → Auflösen**.
  Eine Feststellung gilt erst als behoben, wenn ihre Prüfung nicht mehr anschlägt. Ein
  Fehlschlag in einer Sammelbehebung stoppt die übrigen nicht.
- **Rollback** ist möglich, wo die Suite die Konfigurationsänderung besitzt (CSP, Suite-eigene
  Header, Suite-Einstellungen). Der Verlauf steht in `tl_secsuite_remediation`; der
  `payload`-Schnappschuss enthält den vorherigen Zustand und nie Geheimnisse.
- Der Score wird nach der Behebung aus den tatsächlichen Prüfergebnissen neu berechnet, nicht
  direkt hochgezählt.

## Kommandozeilenbefehle

```bash
# Audit-Prüfungen ausführen und das Ergebnis aufzeichnen (nur lesend)
vendor/bin/contao-console security-suite:scan
#   Exit-Code 0 = sauber, 1 = mittlere Findings oder Prüffehler,
#   2 = hohe Findings, 3 = kritische Findings, 4 = Scan selbst fehlgeschlagen

# Die konfigurierten Aufbewahrungsfenster auf Ereignisse, Scans und
# aufgelöste Findings anwenden
vendor/bin/contao-console security-suite:purge-events
vendor/bin/contao-console security-suite:purge-events --days 30
vendor/bin/contao-console security-suite:purge-events --dry-run
```

Beide Befehle sind in der Free- und in der Pro-Edition verfügbar, da sie die Analyse bzw. die
Datenpflege für das Free-Dashboard bedienen. Verändernde Aktionen (Behebung, Konfiguration,
Export) gibt es nicht als CLI-Pfad.

## Geplante Aufgaben (Cron)

| Cron-Job | Intervall | Wirkung |
| -------- | --------- | ------- |
| Aufbewahrung | täglich | Wendet die konfigurierten Aufbewahrungsfenster an; entfernt nur Zeilen, die älter als die (begrenzten) Fenster sind. |
| Geplanter Scan | jedes von Contao unterstützte Intervall | Führt nur dann einen Scan aus, wenn die Einstellungen geplante Scans aktivieren **und** die konfigurierte Frequenz zum ausgelösten Intervall passt. |

Beide setzen einen laufenden Contao-Cron voraus (`contao:cron`). Wird der Cron auf dem Server
nicht ausgelöst, geschieht nichts – und der Einstellungen-Bereich sagt das offen und verweist
auf den direkten Befehl `security-suite:scan`.

## Laufzeitverzeichnisse

| Pfad | Inhalt |
| ---- | ------ |
| `var/contao_security_suite/` | Der signierte Lizenzdatensatz und die zugehörigen Notizen. Liegt außerhalb des öffentlichen Web-Roots. Muss beschreibbar sein. |
| `public/bundles/vtinnovationscontaosecuritysuite/` | Bei der Paketinstallation kopierte Backend-Assets (CSS/JS). |
| Datenbank | 12 Tabellen mit dem Präfix `tl_secsuite_` plus ein Feld in `tl_settings`. Das Schema wird von `contao:migrate` verwaltet. |

### Datenbanktabellen

`tl_secsuite_scan`, `tl_secsuite_finding`, `tl_secsuite_finding_history`, `tl_secsuite_event`,
`tl_secsuite_remediation`, `tl_secsuite_snapshot`, `tl_secsuite_csp_config`,
`tl_secsuite_csp_backup`, `tl_secsuite_header_config`, `tl_secsuite_file_baseline`,
`tl_secsuite_setting`, `tl_secsuite_setting_log`. Alle sind reine Speicher-Tabellen (keine
BE_MOD-Tabellen, keine Bearbeitung von Hand).

## Externe Kommunikation

Die Analyse-Engine selbst ruft keine fremden Dienste auf. Externe Kommunikation findet nur in
diesen klar abgegrenzten Fällen statt:

- **Lizenzaktivierung und „Lizenz aktualisieren"** – definierte Operationen, ausgelöst durch
  einen Administrator im Contao-Einstellungen-Bereich, gerichtet an den vertrauenswürdigen
  V‑T.ONE-HTTPS-Dienst. Der Browser kommuniziert nie direkt mit dem Anbieter.
- **Anbieter-initiierte Lizenzzustellung** – ein einziger nicht im Backend liegender Endpunkt,
  über den der Anbieter ein vollständiges, signiertes Lizenzpaket zustellt. Der Endpunkt ist
  anonym erreichbar (Server-zu-Server) und ausschließlich kryptografisch authentifiziert.
- **`composer audit`** – wird bei der Schwachstellenprüfung der Erweiterungen als Unterprozess
  aufgerufen und kann dabei den Composer-Advisory-Dienst kontaktieren. In den Einstellungen
  abschaltbar (`advisory_network_enabled`).
- **Live-Prüfungen** (effektive HTTP-Header, öffentliche Erreichbarkeit sensibler Dateien) –
  senden HTTP-Anfragen an die **eigene** Website dieser Installation, nur während eines Scans
  oder einer manuellen Aktion. Die Ergebnisse werden in `tl_secsuite_snapshot` zwischengespeichert.

## Protokollierung

Die Suite protokolliert über den eigenen Monolog-Kanal `contao_security_suite` (sofern Monolog
verfügbar ist). In Ereignissen, im Behebungsverlauf und in Protokollen stehen keine Geheimnisse:
Der Lizenzschlüssel wird nie zurückgegeben (nur seine letzten Zeichen werden angezeigt),
Header-/CSP-Snapshots enthalten Konfigurationswerte, aber keine Zugangsdaten, und
Einstellungswerte werden als kurze Zeichenketten geführt. IP-Adressen können über die
Einstellung `privacy_mask_ips` maskiert werden; Berichte können Benutzernamen maskieren und
IP-Adressen ausschließen.

## Sicherheitsmodell

Verifizierte Kontrollen:

- **Zugriffssteuerung** – jeder Bereich ist ein einzeln rechtlich geprüftes Contao-Backend-Modul.
- **Serverseitige Berechtigungsdurchsetzung** – jede Pro-Fähigkeit wird an ihrer eigenen Grenze
  geprüft (Backend-Modul, `POST`-Controller, Behebungskoordinator, CLI). Das Entfernen einer
  einzelnen Prüfung öffnet die übrigen nicht.
- **Authentifizierte Anfragen** – jede verändernde Aktion ist `POST`-only, im Backend-Scope, mit
  Contao-Request-Token; kein `GET`-Pfad verändert Zustand.
- **Fail-safe** – ein Lizenzproblem ergibt „Free", nie ein defektes Backend.
- **Private Ablage** – der Lizenzdatensatz liegt unter `var/`, außerhalb des Web-Roots.
- **Integritäts- und Authentizitätsprüfung** – ausgetauschte Lizenzdaten werden signiert und
  integritätsgeschützt übertragen; ein nicht verifizierbares Paket wird verworfen und der
  installierte Zustand bleibt unverändert.
- **Sicheres Fehlverhalten** – der CSP-Writer schreibt eine ungültige Policy nie; der
  `tl_page`-Schreibvorgang, das Backup und die Konfigurationsaktualisierung laufen in einer
  Transaktion; die Baseline wird von einem Scan nie überschrieben.
- **Geschwärzte Protokollierung** – siehe oben.

Unterscheiden Sie:

- **Garantiertes Verhalten** – durch Code festgelegt (z. B. „ein Scan ändert nichts",
  „`POST` + Token für jede Aktion", „ungültige CSP wird nie geschrieben").
- **Bedingtes Verhalten** – hängt von der Umgebung ab (z. B. geplante Scans brauchen einen
  laufenden Contao-Cron; `composer audit` braucht ein ausführbares `composer`).
- **Best-effort** – z. B. das Invalidieren des Seiten-Cache-Tags nach einer CSP-Änderung.
- **Bekannte Grenzen** – siehe unten.

Die Suite trifft **keine** Aussage darüber, dass ein Lizenz- oder Sicherheitssystem nicht
umgangen werden könne.

## Deployment und Cache

Nach jeder Aktualisierung des Bundles:

```bash
vendor/bin/contao-console contao:migrate
vendor/bin/contao-console cache:clear
```

Über den Contao Manager werden beide Schritte automatisch ausgeführt. Ein separater Build-Schritt
für die Backend-Assets ist nicht nötig; sie werden bei der Paketinstallation nach
`public/bundles/` kopiert.

## Tests

```bash
composer test           # Unit- und Integrationssuite
composer test:unit
composer test:integration
composer lint            # PHP-Syntax, Konfigurations- und Twig-Prüfungen
composer security        # composer validate --strict und composer audit
```

Die Testsuiten sind in `phpunit.xml.dist` definiert (`unit` und `integration`).

## Fehlerbehebung

| Symptom | Ursache und Abhilfe |
| ------- | ------------------- |
| „Security Suite" erscheint nicht in der Navigation | Migration ausführen und Cache leeren; sicherstellen, dass der Benutzer das Recht am Modul `security_suite_dashboard` hat. |
| Alle Bereiche außer Dashboard sind gesperrt | Die Installation läuft als Free. Eine Pro-Lizenz unter Einstellungen → „V‑T.ONE Licence management" aktivieren. |
| „Für diese Installation ist keine Domain konfiguriert" | Auf der Startseite (Root-Seite) in der Seitenstruktur eine Domain eintragen und die Lizenz erneut aktivieren. |
| Der Erweiterungen-Bereich meldet „Advisory-Daten nicht verfügbar" | `composer` ist auf dem Server nicht ausführbar oder der Aufruf konnte nicht abgeschlossen werden. Das ist ausdrücklich nicht dasselbe wie „keine Schwachstellen". |
| Geplante Scans laufen nicht | Es ist kein Contao-Cron eingerichtet. `contao:cron` per System-Cron einrichten oder `security-suite:scan` direkt aufrufen. |
| „Die Lizenz wurde verifiziert, konnte aber nicht gespeichert werden" | `var/contao_security_suite/` ist nicht beschreibbar. |
| Der CSP-/Header-Bereich zeigt keine Website-Roots | Es ist keine Root-Seite mit Domain konfiguriert. |

## Tatsächliche bekannte Einschränkungen

- Die SSL/TLS-Domäne im Score-Aufschlüsselung ist mit „—" gekennzeichnet, weil ihr noch keine
  eigene Prüfung zugeordnet ist; HSTS und der HTTPS-Kontext werden in der HTTP-Header-Domäne
  geführt.
- `contao.version` und `server.php_version` melden die installierten Versionen, vergleichen sie
  aber noch nicht gegen eine gepflegte Advisory-Quelle; die Zusammenfassung sagt das offen.
- `headers.https_context` wertet Konfiguration aus, führt aber noch keinen vollständigen
  Antwort-Scan durch.
- `expose_php` (`PHP_INI_SYSTEM`) lässt sich aus der Anwendung heraus nicht ändern; der
  System-Bereich nennt die serverseitige Änderung und behauptet keinen Erfolg ohne
  Laufzeitbestätigung.
- Die Behebung sensibler Dateien, verwundbarer und aufgegebener Pakete sowie von
  Header-Konflikten ist bewusst geführt (Direktlink plus exakte Schritte), nicht automatisiert.
- Die Login-Sicherheit ist ausschließlich beobachtend: Sie blockiert, sperrt oder erzwingt nichts.
- Geplante Scans hängen von einem laufenden Contao-Cron ab.

## Lizenz und Urheberrecht

Proprietär. © V&T Innovations Team. Siehe <https://www.v-t.one>.

Diese Software ist kein Open-Source-Produkt. Die Nutzung des Pro-Funktionsumfangs setzt eine
gültige, an die Installationsdomäne gebundene Lizenz voraus.

## Weiterführende Dokumentation

- [`README.en.md`](README.en.md) – englische Fassung dieses Dokuments.
- [`Documentation/Sicherheitspruefungen.md`](Documentation/Sicherheitspruefungen.md) –
  vollständige Referenz der 26 Sicherheitsprüfungen.
- [`Documentation/Lizenzierung.md`](Documentation/Lizenzierung.md) – Editionen, Lizenzzustände,
  Aktivierung und Berechtigungsmatrix.
- [`Documentation/Konfiguration.md`](Documentation/Konfiguration.md) – alle Einstellungen,
  Aufbewahrung, geplante Scans, CSP- und Header-Arbeitsablauf.
