# Release-Bereitschaft

<p><strong>Deutsch (primär)</strong> · <a href="Release-Readiness.en.md">English version</a> · <a href="../README.md">← README</a></p>

Dies ist die Bundle-Prüfung des aktuellen Checkouts. Sie ersetzt keine manuelle QA auf einer eigenen Contao-Staging-Installation.

## Abnahmematrix

| Bereich | Status | Nachweis / Grenze |
| --- | --- | --- |
| Paketmetadaten und Autoloading | PASS | `composer validate`, PHP-Lint, Release-Material-Prüfung |
| Service-Container und Routen | PASS | YAML-/Konfigurationsprüfung, Container- und Routen-Architekturtests |
| DCA-/Schema-Inventar | PASS | 20 `tl_secsuite_*`-Tabellen deklariert; SQLite-Fixture gleicht Repository-Spalten ab |
| Simulation einer Neuinstallation | TEILWEISE | Services, DCA, Übersetzungen, Templates und Migrationen sind auf Bundle-Ebene geprüft; vollständige Contao-App fehlte |
| Upgrade-Sicherheit | TEILWEISE | Additives Contao-Migrationsmodell, keine destruktiven Migrationen; echte Altinstallation muss noch in Staging geprüft werden |
| Deinstallation/Datenpolitik | PASS | Kein automatisches Löschen von Tabellen; Contao-Migration lässt Sicherheitsverlauf bestehen, sofern er nicht ausdrücklich entfernt wird |
| Berechtigungen | PASS | Scan, Behebung, aktiver Schutz, Exporte und externe Provider besitzen serverseitige Gates; V&T.ONE-Lizenzinternas wurden nicht geändert |
| Einstellungen | PASS | Sichtbare Einstellungen sind schema-basiert und werden verwendet; die ungenutzte Einstellung `verbose_logging` wurde entfernt |
| Behebungen | PASS | 27 Prüfungen mit expliziter Klassifizierung: 1 AutoSafe, 14 AutoConfirm, 7 Assisted, 4 Manual, 1 None |
| Schutz-Hotpaths | PASS | Nur lokale begrenzte/indizierte Operationen; externe Provider, Intelligence und TLS laufen nicht im Request-/Dashboard-Hotpath |
| Externe Durchsetzung | PASS | Null-Provider ist ausfallsicher; Cloudflare verändert nur Suite-eigene Regeln; automatische Eskalation ist standardmäßig aus |
| Threat Intelligence | PASS | Optionale gecachte Anreicherung; lokales Scoring bleibt maßgeblich; Providerfehler sind nicht kritisch |
| TLS-Gesundheit | PASS | Begrenzte Prüfung von Zertifikat, Ablauf und Hostname; kein vollständiger Cipher-Scanner |
| CSP und Header | PASS | Native Contao-Speicherung, Konfiguration-vs.-Live-Unterscheidung und Rollback bleiben getestet |
| Files/Benutzer/Extensions/System | PASS | Begrenzte Scans, sichere Dateipfade, Konto-Härtung und Composer-Fehlersemantik erhalten |
| Reports/Vorfallnachweis | PASS | Begrenzte, berechtigte, geheimnisfreie CSV-/JSON-/HTML-Ausgabe mit CSV-Formelschutz |
| UI und Übersetzungen | PASS | Twig-Renderprüfungen und EN/DE-Parität erfolgreich; kein neuer Top-Level-Tab |
| Echter Contao-Request-Lifecycle | NICHT LIVE GETESTET | Keine eigene lokale/testbare Contao-Installation, Datenbank, Webserver oder Browser verfügbar |
| Echtes Cloudflare/AbuseIPDB/SMTP/TLS | NICHT LIVE GETESTET | Keine externen Zugangsdaten oder Staging-Endpunkte verwendet |

## Lizenzmatrix

Der wirksame Zustand ergibt sich nur aus der Lizenz; „keine Lizenz“ verhält sich nie wie Free. Nachweis: die automatisierten Edition- und Lizenztests.

| Funktion | Nicht lizenziert | Free | Pro | Status |
| --- | --- | --- | --- | --- |
| Dashboard-Rahmen / Lizenzhinweis | ja | ja | ja | PASS |
| Dashboard-Analyse, Audit-Scan, `security-suite:scan` | verweigert (Exit 5) | ja | ja | PASS |
| Behebung (einzeln, gesammelt, Rollback), Dateiaktionen | verweigert | verweigert | ja | PASS |
| Pro-Bereiche, CSP-/Header-/Einstellungs-Schreibzugriffe, Berichte | verweigert | verweigert | ja | PASS |
| Aktiver Schutz (Sperren, Angriffsmodus, Lockdown, Sitzungsbeendigung, Challenge, Benachrichtigungen) | aus | aus | an | PASS |
| Externe Durchsetzung, Threat Intelligence, Vorfallexport | verweigert | verweigert | ja | PASS |
| Security-Header-/X-Powered-By-Listener | aus | aus | an | PASS |
| Übergänge nicht lizenziert → Free → Pro → Free → ungültig erhalten Sicherheitsdaten | – | – | – | PASS |
| Manipulierte / abgeschnittene / ungültige / domainfremde Lizenzdaten | nicht lizenziert | – | – | PASS |
| Anbieter-initiierte Lizenzzustellung: Authentizität, Replay- und Fremdziel-Abweisung | – | – | – | PASS |
| Echte V&T.ONE-Verifikation / Push-Zustellung gegen Live-Endpunkte | – | – | – | NICHT LIVE GETESTET |
| Echtes Lizenzpanel im Contao-Backend im Browser | – | – | – | NICHT LIVE GETESTET |

## Bekannte Grenzen

- PHP kann eine statische sensible Datei nicht abfangen, die Apache/nginx vor der Anwendung ausliefert; dafür dienen Server-Hinweise und der Files-Scanner.
- Cloudflare und Threat Intelligence benötigen ausdrückliche Konfiguration und Netzwerkzugriff. Sie ergänzen den lokalen Schutz und ersetzen keine Firewall.
- Die TLS-Prüfung ist kein Cipher-Scanner und keine Compliance-Zertifizierung.
- 2FA, Benutzerumbenennung, Rechteänderungen, Zertifikate, Serverkonfiguration und Kontodeaktivierung bleiben menschliche Entscheidungen.
- Vor dem Produktiveinsatz bleibt eine vollständige Contao-Migrations-, Browser-, Mailer-, Provider- und Request-Lifecycle-Prüfung erforderlich.

