# Konfiguration

<p><strong>Deutsch (primär)</strong> · <a href="Konfiguration.en.md">English version</a> · <a href="../README.md">← README</a></p>

Dieses Dokument beschreibt den Einstellungen-Bereich der Contao Security Suite (nur Pro), die
Datenaufbewahrung, die geplanten Scans sowie den Arbeitsablauf für CSP und HTTP-Header.

## Der Einstellungen-Bereich

Alle Einstellungen der Suite liegen in einem zentralen, typisierten Speicher (`tl_secsuite_setting`).
Jeder Schlüssel ist in einem Prüfschema deklariert; ein Wert außerhalb seiner Grenzen wird
abgewiesen. Ein **fehlender** Schlüssel bedeutet „codierter Standardwert" – eine frische
Installation verhält sich exakt wie vor dem Anlegen der Tabelle.

Sicherheitsrelevante Änderungen (in der Tabelle unten mit **‡** markiert) werden in
`tl_secsuite_setting_log` protokolliert: welcher Schlüssel, welche Kategorie, von welchem auf
welchen Wert, wann. Werte werden als kurze Zeichenketten geführt und sind nie Geheimnisse.

Das Speichern erfolgt per `POST` mit Contao-Request-Token und erneuter serverseitiger
Rechteprüfung.

### Allgemein

| Schlüssel | Typ | Standard | Wirkung |
| --------- | --- | -------- | ------- |
| `enabled` ‡ | bool | an | Hauptschalter der Suite. Deaktiviert bedeutet nicht „0 Probleme". |
| `default_dashboard_range` | 24h / 7d / 30d | `7d` | Voreingestellter Zeitraum des Aktivitätsdiagramms. |
| `show_informational_findings` | bool | an | Ob rein informative Findings in den Listen erscheinen. |

### Überwachung

| Schlüssel | Typ | Standard | Wirkung |
| --------- | --- | -------- | ------- |
| `monitoring_enabled` ‡ | bool | an | Ob Sicherheitsereignisse aufgezeichnet werden. |
| `record_login_events` ‡ | bool | an | Ob Backend-Anmeldeaktivität aufgezeichnet wird (Grundlage der Login-Auswertung). |

### Scans

| Schlüssel | Typ | Standard | Wirkung |
| --------- | --- | -------- | ------- |
| `scheduled_scans_enabled` ‡ | bool | aus | Ob der geplante-Scan-Cron aktiv ist. |
| `scan_frequency` | hourly / daily / weekly | `daily` | Zielfrequenz der geplanten Scans. |
| `scheduled_scan_includes_file_scan` | bool | aus | Ob der geplante Scan den Dateisystem-Scan einschließt. |
| `scheduled_scan_includes_advisory` | bool | an | Ob der geplante Scan die Schwachstellenprüfung einschließt. |
| `file_scan_enabled` ‡ | bool | an | Ob der Dateisystem-Scan überhaupt läuft. |

### Aufbewahrung

| Schlüssel | Typ | Standard | Grenzen | Wirkung |
| --------- | --- | -------- | ------- | ------- |
| `event_retention_days` ‡ | int | 90 | 7–3650 | Aufbewahrung der Sicherheitsereignisse in Tagen. |
| `scan_history_retention_days` ‡ | int | 365 | 30–3650 | Aufbewahrung der Scan-Historie. |
| `finding_history_retention_days` ‡ | int | 365 | 30–3650 | Aufbewahrung der Finding-Verlaufszeilen. |

Diese Werte steuern sowohl den Aufbewahrungs-Cron als auch den Befehl `security-suite:purge-events`.
Es werden nur Zeilen entfernt, die älter als das jeweilige Fenster sind; die Untergrenzen sind
bewusst so gesetzt, dass die Beweiskette für einen langsamen Angriff nicht vorzeitig verschwindet
(siehe die Prüfung `suite.hardening`).

### Login-Erkennung

| Schlüssel | Typ | Standard | Grenzen | Wirkung |
| --------- | --- | -------- | ------- | ------- |
| `login_window_days` | int | 3 | 1–30 | Rollierendes Auswertungsfenster. |
| `login_min_attempts_username` | int | 10 | 3–100000 | Fehlversuche je Benutzername, ab denen ein gezielter Angriff gemeldet wird. |
| `login_min_attempts_ip` | int | 15 | 3–100000 | Fehlversuche je IP-Adresse. |
| `login_distributed_ip_threshold` | int | 3 | 2–1000 | Anzahl unterschiedlicher IPs für einen verteilten Angriff. |
| `login_min_usernames_spraying` | int | 5 | 2–10000 | Anzahl unterschiedlicher Benutzernamen für Password-Spraying. |
| `login_success_after_failures` | int | 10 | 1–100000 | Fehlversuche vor einem Erfolg, die einen Erfolg als auffällig markieren. |
| `login_success_correlation_hours` | int | 24 | 1–168 | Zeitfenster für diese Korrelation. |

### Findings

| Schlüssel | Typ | Standard | Grenzen | Wirkung |
| --------- | --- | -------- | ------- | ------- |
| `risk_acceptance_default_expiry_days` | int | 90 | 0–3650 | Voreingestellte Ablauffrist beim „Risiko akzeptieren" (0 = ohne Ablauf). |

### Dateien

| Schlüssel | Typ | Standard | Grenzen | Wirkung |
| --------- | --- | -------- | ------- | ------- |
| `file_integrity_enabled` ‡ | bool | an | Ob die Integritäts-Baseline-Prüfung läuft. |
| `file_extra_paths` | Pfadliste | leer | – | Zusätzliche projekt-relative Pfade im Scan-Bereich. |
| `file_excluded_paths` | Pfadliste | leer | – | Vom Scan ausgeschlossene projekt-relative Pfade. |
| `file_max_inspection_bytes` | int | 8 MiB | 64 KiB – 64 MiB | Maximale Byte-Zahl, die je Datei inhaltlich geprüft wird. |
| `file_deep_scan` | bool | aus | – | Ausführlichere Inhaltsprüfung (langsamer). |

Der Scan-Standardbereich umfasst `public/`, `config/`, `templates/`, die Projekt-Manifestdateien
und die Bundle-Quelle. Pfadeingaben werden bereinigt; ein Pfad außerhalb des Projektverzeichnisses
wird nicht übernommen.

### Erweiterungen

| Schlüssel | Typ | Standard | Wirkung |
| --------- | --- | -------- | ------- |
| `advisory_checks_enabled` ‡ | bool | an | Ob die Schwachstellenprüfung der Abhängigkeiten läuft. |
| `advisory_network_enabled` ‡ | bool | an | Ob `composer audit` den Advisory-Dienst kontaktieren darf. |
| `include_transitive_dependencies` | bool | an | Ob transitive Abhängigkeiten einbezogen werden. |
| `report_abandoned_packages` | bool | an | Ob aufgegebene Pakete als Finding gemeldet werden. |

### Berichte

| Schlüssel | Typ | Standard | Wirkung |
| --------- | --- | -------- | ------- |
| `report_default_range` | today / 24h / 7d / 30d / 90d | `30d` | Voreingestellter Berichtszeitraum. |
| `report_organisation_label` | Text | leer | Organisationsname in der Kopfzeile eines Berichts. |
| `report_include_ips` | bool | an | Ob IP-Adressen in Berichten erscheinen. |
| `report_mask_usernames` | bool | aus | Ob Benutzernamen in Berichten maskiert werden. |
| `report_include_informational` | bool | aus | Ob informative Findings in Berichte aufgenommen werden. |

### Datenschutz

| Schlüssel | Typ | Standard | Wirkung |
| --------- | --- | -------- | ------- |
| `privacy_mask_ips` ‡ | bool | aus | Ob IP-Adressen in der gesamten Suite maskiert dargestellt werden. |

### Erweitert

| Schlüssel | Typ | Standard | Wirkung |
| --------- | --- | -------- | ------- |
| `hide_php_version_header` ‡ | bool | aus | Entfernt den PHP-Header `X-Powered-By` aus jeder Antwort. Wird von der System-Behebung gesetzt (`expose_php` selbst ist eine serverseitige Direktive und lässt sich aus einer Projektdatei nicht ändern). |

## Berichtstypen

Der Berichte-Bereich erstellt fünf Berichtstypen aus persistierten Daten:

| Typ | Inhalt |
| --- | ------ |
| Aktuelle Sicherheit | Momentaufnahme aus Score, offenen Findings und Kontrollstatus. |
| Scan | Verlauf und Ergebnis der Audit-Scans im Zeitraum. |
| Findings | Findings mit Lebenszyklus und Verlauf im Zeitraum. |
| Ereignisse | Sicherheitsereignisse im Zeitraum. |
| Login-Sicherheit | Anmeldeaktivität und Angriffsauswertung im Zeitraum. |

Export als CSV (formelinjektionssicher) oder als druckfreundliche HTML-Seite. Jeder Export wird
als Sicherheitsereignis protokolliert.

## CSP-Arbeitsablauf

Der CSP-Bereich ist eine Konfigurationsschicht über Contaos nativer, per-Website-Root
gepflegter Content Security Policy. Pro Root:

1. **Presets und Eigenregeln wählen** – Presets mit ihren Optionswerten, erweiterte Eigenregeln,
   der Baseline-Schalter und die ausdrücklichen `unsafe-inline`-Ausnahmen.
2. **Entwurf speichern** (`save`) – die Eingaben werden in `tl_secsuite_csp_config` abgelegt und
   eine Vorschau kompiliert. `tl_page` wird dabei nicht verändert.
3. **Anwenden** (`apply`) – die kompilierte Policy wird gegen Contaos eigenen CSP-Parser
   validiert und in `tl_page.csp` geschrieben: `enableCsp = 1`, `cspReportOnly = 0`,
   `cspReportLog = 0`. Vor dem Schreiben wird der vorherige native Zustand in
   `tl_secsuite_csp_backup` gesichert. Nur der gewählte Root wird berührt. Der `tl_page`-Schreib­
   vorgang, das Backup und die Konfigurationsaktualisierung laufen in einer Transaktion.
4. **Deaktivieren** (`disable`) – `enableCsp = 0` für diesen Root (der Policy-Text bleibt
   erhalten), die Konfiguration wird als „nicht verwaltet" markiert.
5. **Wiederherstellen** (`restore`) – der früheste aufgezeichnete native Zustand vor der ersten
   Suite-Änderung wird zurückgeschrieben.

Nonces für Inline-Skripte bleiben vollständig Contao-nativ. Eine ungültige Policy wird nie
geschrieben.

## HTTP-Header-Arbeitsablauf

Der HTTP-Header-Bereich verwaltet anwendungsseitige Sicherheits-Header pro Website-Root über
einen `kernel.response`-Listener – **nie** über `.htaccess` oder Server-Konfiguration. Pro Root:

1. **Header konfigurieren** – einzelne Spalten sind „nicht konfiguriert" (der Wert des Servers
   bleibt) oder ein ausdrücklicher Wert.
2. **Speichern** (`save`) – Ablage in `tl_secsuite_header_config`.
3. **Anwenden** (`apply`) – der Listener wird für diesen Root aktiv (`managed = 1`) und setzt die
   konfigurierten Header, **nur wenn sie nicht bereits auf der Antwort vorhanden sind**. Ein von
   Webserver, Proxy oder anderem Bundle gesetzter Header bleibt unangetastet.
4. **Deaktivieren** (`disable`) – der Listener ist für diesen Root nicht mehr aktiv.

HSTS wird hier **nicht** verwaltet: Es bleibt bei Contaos eigenen `contao.security.hsts`-Einstellungen.

Die Live-Prüfung („effektive Header") sendet eine HTTP-Anfrage an die eigene Website und
speichert das Ergebnis in `tl_secsuite_snapshot`, damit das Öffnen des Bereichs keine
Netzwerkanfrage auslöst.

## Datei-Integritäts-Baseline

Im Dateien-Bereich:

- **Baseline anlegen** (`establish`) – erfasst für jede Datei im Scan-Bereich SHA-256-Hash,
  Größe und Änderungszeit. Keine Dateiinhalte.
- **Baseline aktualisieren** (`update`) – übernimmt den aktuellen Dateisystemzustand als neue
  Baseline.

Beides sind bewusste, per `POST` und Request-Token bestätigte Aktionen und werden als
Sicherheitsereignis protokolliert. Ein Scan überschreibt die Baseline nie von selbst.
