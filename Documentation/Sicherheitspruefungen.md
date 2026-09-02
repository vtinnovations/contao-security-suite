# Sicherheitsprüfungen

<p><strong>Deutsch (primär)</strong> · <a href="Sicherheitspruefungen.en.md">English version</a> · <a href="../README.md">← README</a></p>

Dieses Dokument beschreibt die 26 Sicherheitsprüfungen der Contao Security Suite: was jede Prüfung
erkennt, zu welcher Sicherheitsdomäne sie zählt, wie das Ergebnis in den Score einfließt und über
welchen Weg das Problem behoben werden kann.

## Grundprinzipien

- Jede Prüfung wertet **ausschließlich lokalen** Contao- und Anwendungszustand aus. Die Ausnahme
  sind ausdrücklich benannte Live-Prüfungen (effektive HTTP-Header, öffentliche Erreichbarkeit
  sensibler Dateien), die HTTP-Anfragen an die **eigene** Website dieser Installation senden.
- Jede Prüfung läuft isoliert. Wirft eine Prüfung eine Ausnahme, wird das als „Prüfung konnte
  nicht ausgeführt werden" aufgezeichnet – **nie** als „sicher" oder „unsicher" gewertet.
- „Daten nicht verfügbar" (z. B. `composer audit` konnte den Advisory-Dienst nicht erreichen)
  wird immer von „keine Probleme gefunden" unterschieden. Ein positives Ergebnis wird nur
  gemeldet, wenn die zugrunde liegende Erhebung tatsächlich gelaufen ist.
- Der stabile Prüfschlüssel (`checkKey`) ist gleichzeitig der Finding-Schlüssel und ändert sich
  nach der Auslieferung nie.

## Sicherheitsscore

Der Score wird je Domäne aus den Ergebnissen der implementierten Prüfungen aggregiert und zu
einem Gesamtwert von 0–100 zusammengeführt. Er spiegelt ausdrücklich nur die bisher
implementierten Prüfungen wider, nicht eine vollständige Abdeckung. Domänen ohne eigene Prüfung
(aktuell **SSL/TLS**) erscheinen in der Aufschlüsselung mit „—".

| Domäne | Bezeichnung im Dashboard | Prüfungen | Verknüpfter Bereich |
| ------ | ------------------------ | --------- | ------------------- |
| `contao_core` | Contao-Kern | 1 | System |
| `extensions` | Erweiterungen | 3 | Erweiterungen |
| `authentication` | Authentifizierung | 2 | Login-Sicherheit |
| `http_headers` | HTTP-Header | 4 | HTTP-Header |
| `csp` | CSP | 3 | CSP |
| `server_configuration` | Server-Konfiguration | 5 | System |
| `file_security` | Dateisicherheit | 4 | Dateien |
| `user_security` | Benutzersicherheit | 3 | Benutzer & Zugriff |
| `ssl_tls` | SSL/TLS | 0 | HTTP-Header |
| `monitoring` | Überwachung | 1 | Ereignisse |

## Behebungsklassen

| Klasse | Bedeutung | Automatisch im Sammel-Fix? |
| ------ | --------- | -------------------------- |
| `AutoSafe` | folgenlose Korrektur, keine Bestätigung | ja |
| `AutoConfirm` | automatische Korrektur mit möglicher Verhaltensänderung, ein Bestätigungsdialog | ja |
| `Assisted` | geführt: Direktlink in den zuständigen Contao-Bereich plus exakte Schritte | nein |
| `Manual` | präzise Anleitung; die Umgebung erlaubt keine Automatisierung | nein |
| `None` | rein informativ, keine Fehlfeststellung | nein |

## Prüfungsreferenz

### Contao-Kern

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `contao.version` | Meldet die installierte Contao-Version. Informativ – noch kein Abgleich gegen eine Advisory-Quelle. | informativ | Manual (Anleitung) |

### Erweiterungen

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `extensions.known_vulnerabilities` | Bekannte Schwachstellen in installierten Abhängigkeiten über `composer audit` (Packagist/FriendsOfPHP/GitHub-Advisory-Daten). Kein „gesund", wenn der Audit nicht laufen konnte. | bis hoch | Assisted → Erweiterungen-Bereich, exakter `composer require`-Befehl |
| `extensions.abandoned` | Installierte Pakete, die Composer als aufgegeben markiert, mit vorgeschlagenem Ersatz sofern vorhanden. | niedrig / informativ | Assisted → Erweiterungen-Bereich; kein automatisches `composer update` |
| `extensions.composer_integrity` | Konsistenz der lokalen Composer-Metadaten: `composer.json` gültig, `composer.lock` vorhanden, installierte Metadaten vorhanden, Lock mit Installation synchron. Nur lesend. | bis mittel | Assisted (Anleitung) |

### Authentifizierung

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `authentication.backend_2fa` | 2FA-Abdeckung aktiver Backend-Benutzer aus `tl_user` plus Contaos globaler Backend-Erzwingung. Aktiver Administrator ohne 2FA → hoch; nur Nicht-Admins ohne 2FA → mittel. | bis hoch | **Assisted (Ausnahme)** → `2FA einrichten` in der Contao-Benutzerverwaltung; nie im Sammel-Fix, löst sich beim nächsten Scan von selbst auf |
| `authentication.request_token` | Prüft, dass Contaos Request-Token-(CSRF-)Schutz eingebunden ist und ein Token ausgeben kann. Regressionswächter. | bis hoch | Manual (Anleitung) |

### HTTP-Header

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `headers.security_headers` | Empfohlene Sicherheits-Header (`X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`) gegen die Live-Antwort jedes Website-Roots. Nicht erreichbarer Host → „nicht beobachtet", nie Fehlschlag. | bis mittel | **AutoConfirm** → `kernel.response`-Listener je Root, Verifikation per Live-Probe, Rollback vorhanden |
| `headers.conflicts` | Doppelte oder widersprüchliche Sicherheits-Header auf der Live-Antwort (zweiter CSP-/HSTS-Header, überschriebenes `X-Frame-Options`, permissive CORS-Kombination, veralteter `X-XSS-Protection`-Filter). Quelle meist Webserver/Proxy/CDN. | bis mittel | Assisted → HTTP-Header-Bereich; keine blinden Webserver-Änderungen |
| `headers.hsts` | HSTS-Status aus Contaos eigener Konfiguration (`contao.security.hsts`). Nur Meldung; HSTS wird hier nie verändert. | bis mittel | Assisted → HTTP-Header-Bereich |
| `headers.https_context` | HTTPS-Lage aus zwei lokalen Signalen: Schema des aktuellen Backend-Requests und `useSSL` je Website-Root. Kein Verbindungsaufbau, keine Zertifikatsprüfung. | bis mittel | Manual (Anleitung) |

### CSP

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `csp.configuration` | CSP-Zustand je Website-Root aus den nativen `tl_page`-Feldern: ob CSP auf jedem Root aktiviert und erzwungen ist. | bis mittel | **AutoConfirm** → sichere CSP-Baseline über die bestehende Suite-Architektur; erzwungen, Reporting/Logging aus; Backup/Rollback vorhanden; bei bestehender Fremd-Policy → geführt |
| `csp.policy_quality` | Inhalt der Policy jedes aktiven Roots: ungültige Syntax, blanker Wildcard-Quelltext, `'unsafe-eval'`, nicht absichtliches `'unsafe-inline'`, zu weite `frame-src`/`script-src`, Reporting-/Logging-Zustand auf einem Suite-verwalteten Root. | bis mittel | **AutoConfirm** → Reporting/Logging aus, Policy gestrafft; Rollback über CSP-Backup |
| `csp.inline_styles` | Umgang jedes Suite-verwalteten Roots mit Inline-Styles (granulares `style-src-attr` vs. breites `style-src 'unsafe-inline'`). Score-Abzug proportional und erklärbar. | informativ bis mittel | Assisted → CSP-Bereich |

### Server-Konfiguration

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `server.app_debug` | Anwendungsumgebung und Debug-Modus: Produktion + Debug an → hoch (Stacktraces, Pfade, Konfiguration werden preisgegeben). Nicht-Produktion → informativ als Dev-/Staging-Kopie. | bis hoch | Manual → `.env.local` |
| `server.php_version` | Meldet die laufende PHP-Version. Informativ; kennzeichnet nur eine Version unterhalb des Minimums von Bundle und Contao. | informativ bis mittel | Manual (Anleitung) |
| `system.php_runtime` | PHP-Laufzeit mit realer Sicherheitswirkung: `allow_url_include` an → hoch (RFI); Produktion + `display_errors` an → hoch; `expose_php` an → niedrig (Versionspreisgabe). | bis hoch | Manual – `expose_php` ist `PHP_INI_SYSTEM` und aus der Anwendung nicht änderbar; der Bereich nennt die serverseitige Änderung |
| `system.session_cookies` | Session-Cookie-Härtung aus der Live-`php.ini`: `cookie_httponly` aus → mittel; `cookie_secure` aus bei HTTPS → mittel; `cookie_samesite` none/unset → niedrig. Kein HTTPS-Request → „secure" wird als Kontext gemeldet. | bis mittel | Manual → `framework.yaml` |
| `system.trusted_proxies` | Trusted-Proxy-Konfiguration. Ein Auffangbereich (`0.0.0.0/0`, `::/0`, `*`) lässt jeden Client Quell-IP und Schema über `X-Forwarded-*` fälschen. Formulierung: „Prüfung empfohlen". | bis mittel | Manual (Anleitung) |

### Dateisicherheit

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `files.sensitive_exposure` | Sensible Dateien unterhalb des Document-Roots (Umgebungsdateien, private Schlüssel, Datenbank-Dumps, Backups, VCS-Metadaten, Composer-Manifest). Wo erreichbar, wird auch geprüft, ob die Datei tatsächlich über HTTP herunterladbar ist – ein bestätigt erreichbares Geheimnis ist kritisch. | bis kritisch | Manual → Dateien-Bereich; **löscht nie** unbekannte Dateien, geführte Schritte (verschieben / öffentlichen Zugriff sperren) |
| `files.suspicious` | Auffällige Dateien in beschreibbaren Upload-/Inhaltsbereichen: serverausführbare Skripte, doppelte Endungen (`bild.jpg.php`), unerwartete `.htaccess`, versteckte Ausführbare, Bilddateien mit PHP in den ersten Bytes. Vorsichtige Formulierung („auffällig", nie „Schadsoftware"). | bis hoch | Manual → Dateien-Bereich (Anleitung) |
| `files.permissions` | Weltweit beschreibbare Dateien im Scan-Bereich – am kritischsten bei Anwendungscode oder Konfiguration. Hosting-bewusst: eine mehrdeutige Berechtigung wird als „Prüfung empfohlen" gemeldet. | bis hoch | Assisted → Dateien-Bereich (Anleitung) |
| `files.integrity` | Vergleicht die aktuellen Anwendungsdateien mit der aufgezeichneten Integritäts-Baseline. Informativ, bis eine Baseline im Dateien-Bereich angelegt wurde; danach ist jede hinzugefügte / geänderte / entfernte Anwendungsdatei ein Finding. Faktische Formulierung, keine Zuschreibung. | bis hoch | Manual → Dateien-Bereich (prüfen / neu einlesen) |

### Benutzersicherheit

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `users.admin_hygiene` | Administrator-Konten-Hygiene aus echten `tl_user`-Daten: zu viele Administratoren, monatelang nicht gesehene Administratoren, deaktivierte Konten mit Administratorstatus, wiederholt per Fehlanmeldung angegriffene Administrator-Benutzernamen. Überschneidet sich nie mit dem 2FA-Verdikt. | bis mittel | Assisted → Contao-Benutzerverwaltung (`do=user`) |
| `users.privileged_groups` | Backend-Gruppen mit breitem administrativem Zugriff (Kontoverwaltung, Systemeinstellungen, Template-/Theme-Bearbeitung), die Mitglieder haben. Formulierung: „Prüfung empfohlen". | bis mittel | Assisted → Contao-Gruppenverwaltung (`do=user_group`) |
| `users.inventory` | Meldet das Backend-Benutzerinventar: gesamt, aktiv, deaktiviert, Administratoren. Rein informativ. | informativ | None |

### Überwachung

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `suite.hardening` | Die Aufbewahrung der Sicherheitsereignisse muss lang genug sein, um einen Vorfall im Nachhinein zu untersuchen. Ein zu kurzes Fenster bedeutet, dass die Spur eines langsamen Angriffs verschwunden ist, bevor jemand hinsieht. | mittel | **AutoSafe** → hebt die Suite-eigene Aufbewahrungs-Einstellung an; folgenlos und vollständig umkehrbar |

## Verifikation und Rollback

- Jede Behebung durchläuft **Vorschau → Anwenden → Verifizieren → erneuter Scan → Auflösen**. Die
  Verifikation führt genau die betroffene Prüfung erneut aus. Eine Feststellung gilt erst als
  behoben, wenn ihre Prüfung nicht mehr anschlägt.
- **Rollback** ist möglich für die Änderungen, die die Suite besitzt:
  - CSP – vorheriger nativer `tl_page`-Zustand aus `tl_secsuite_csp_backup`.
  - Suite-eigene HTTP-Header – vorherige Header-Konfiguration.
  - Suite-Einstellungen – vorheriger Einstellungswert.
- Für geführte und manuelle Behebungen gibt es kein Rollback durch die Suite, da die Änderung
  außerhalb ihres Besitzes liegt.
- Der `payload`-Schnappschuss im Behebungsverlauf (`tl_secsuite_remediation`) enthält den
  vorherigen Zustand und **nie** Geheimnisse.
