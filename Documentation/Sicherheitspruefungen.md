# Sicherheitsprüfungen

<p><strong>Deutsch (primär)</strong> · <a href="Sicherheitspruefungen.en.md">English version</a> · <a href="../README.md">← README</a></p>

Dieses Dokument beschreibt die 27 Sicherheitsprüfungen der Contao Security Suite: was jede Prüfung
erkennt, zu welcher Sicherheitsdomäne sie zählt, wie das Ergebnis in den Score einfließt und über
welchen Weg das Problem behoben werden kann.

## Grundprinzipien

- Jede Prüfung wertet **ausschließlich lokalen** Contao- und Anwendungszustand aus. Die Ausnahme
  sind ausdrücklich benannte Live-Prüfungen (effektive HTTP-Header, öffentliche Erreichbarkeit
  sensibler Dateien und die begrenzte HTTPS-/Zertifikatsprüfung), die die **eigene** Website
  dieser Installation kontaktieren.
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
ohne eigene Prüfung erscheinen in der Aufschlüsselung als „Noch nicht überwacht“ und bleiben aus
dem Score ausgenommen, nie als eigener Score. SSL/TLS besitzt jetzt eine begrenzte
Zertifikatsprüfung; dies ist kein vollständiger Cipher-Suite- oder SSL-Labs-Scanner.

| Domäne | Bezeichnung im Dashboard | Prüfungen | Verknüpfter Bereich |
| ------ | ------------------------ | --------- | ------------------- |
| `contao_core` | Contao-Kern | 1 | System |
| `extensions` | Erweiterungen | 3 | Erweiterungen |
| `authentication` | Authentifizierung | 2 | Login-Sicherheit |
| `http_headers` | HTTP-Header | 4 | HTTP-Header |
| `csp` | CSP | 3 | CSP |
| `server_configuration` | Server-Konfiguration | 6 | System |
| `file_security` | Dateisicherheit | 4 | Dateien |
| `user_security` | Benutzersicherheit | 3 | Benutzer & Zugriff |
| `ssl_tls` | SSL/TLS | 1 | HTTP-Header |
| `monitoring` | Überwachung | 1 | Ereignisse |

## Behebungsklassen

| Klasse | Bedeutung | Automatisch im Sammel-Fix? |
| ------ | --------- | -------------------------- |
| `AutoSafe` | folgenlose Korrektur, keine Bestätigung | ja |
| `AutoConfirm` | die Suite führt die Änderung selbst aus, sie hat aber Folgen: Vorschau, dann eine Bestätigung | ja, nach der einen Bestätigung |
| `Assisted` | geführt: Direktlink in den zuständigen Contao-Bereich plus exakte Schritte | nein |
| `Manual` | präzise Anleitung; die Umgebung erlaubt keine Automatisierung | nein |
| `None` | rein informativ, keine Fehlfeststellung | nein |

## Prüfungsreferenz

### Contao-Kern

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `contao.version` | Meldet die installierte Contao-Version. Informativ – noch kein Abgleich gegen eine Advisory-Quelle. | informativ | Manual – das Upgrade der Plattform ist eine Entscheidung eines Menschen; die genauen Schritte werden gezeigt |

### Erweiterungen

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `extensions.known_vulnerabilities` | Bekannte Schwachstellen in installierten Abhängigkeiten über `composer audit` (Packagist/FriendsOfPHP/GitHub-Advisory-Daten). Kein „gesund", wenn der Audit nicht laufen konnte. | bis hoch | **AutoConfirm** → eingegrenztes `composer update <verwundbare Pakete>` (`--no-scripts --no-plugins`, zuerst Probelauf, gesichert); verifiziert durch ein frisches `composer audit`; angeleitet, wenn Composer fehlt oder eine Einschränkung die Behebung blockiert |
| `extensions.abandoned` | Installierte Pakete, die Composer als aufgegeben markiert, mit vorgeschlagenem Ersatz sofern vorhanden. | niedrig / informativ | Assisted → Erweiterungen-Bereich; der von Composer genannte Ersatz und die genauen Befehle (ein Ersatz ist eine Kompatibilitätsentscheidung) |
| `extensions.composer_integrity` | Konsistenz der lokalen Composer-Metadaten: `composer.json` gültig, `composer.lock` vorhanden, installierte Metadaten vorhanden, Lock mit Installation synchron. Nur lesend. | bis mittel | **AutoConfirm** → `composer install` aus der Lock-Datei (ermittelt nie neue Versionen); eine fehlende Lock-Datei oder ungültige `composer.json` bleibt angeleitet |

### Authentifizierung

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `authentication.backend_2fa` | 2FA-Abdeckung aktiver Backend-Benutzer aus `tl_user` plus Contaos globaler Backend-Erzwingung. Aktiver Administrator ohne 2FA → hoch; nur Nicht-Admins ohne 2FA → mittel. | bis hoch | **Assisted (immer)** → nennt jedes betroffene Konto mit Direktlink zu seinem Contao-Datensatz; die Suite richtet nie jemanden ein; von jedem „Alle beheben“ ausgenommen; löst sich selbst, sobald Contao 2FA als aktiv meldet |
| `authentication.request_token` | Prüft, dass Contaos Request-Token-(CSRF-)Schutz eingebunden ist und ein Token ausgeben kann. Regressionswächter. | bis hoch | Manual – ein fehlender Token-Manager ist ein Bundle- / Infrastrukturproblem; die genaue Prüfung wird gezeigt |

### HTTP-Header

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `headers.security_headers` | Empfohlene Sicherheits-Header (`X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`) gegen die Live-Antwort jedes Website-Roots. Nicht erreichbarer Host → „nicht beobachtet", nie Fehlschlag. | bis mittel | **AutoConfirm** → `kernel.response`-Listener je Root; verifiziert durch eine Live-Prüfung; Rollback möglich |
| `headers.conflicts` | Doppelte oder widersprüchliche Sicherheits-Header auf der Live-Antwort (zweiter CSP-/HSTS-Header, überschriebenes `X-Frame-Options`, permissive CORS-Kombination, veralteter `X-XSS-Protection`-Filter). Quelle meist Webserver/Proxy/CDN. | bis mittel | Assisted → je Konflikt Header, beobachtete Werte, Sollwert, wahrscheinliche Quelle (CDN / Webserver) und genaue Maßnahme; eine andere Schicht besitzt den Wert |
| `headers.hsts` | HSTS-Status aus Contaos eigener Konfiguration (`contao.security.hsts`). Nur Meldung; HSTS wird hier nie verändert. | bis mittel | **AutoConfirm** → ein zurückhaltendes `Strict-Transport-Security` (`max-age=15552000`, kein `includeSubDomains`, kein `preload`), von der Suite gesendet, nur mit Nachweis, dass HTTPS funktioniert; gegen die Live-Antwort verifiziert; Rollback möglich |
| `headers.https_context` | HTTPS-Lage aus zwei lokalen Signalen: Schema des aktuellen Backend-Requests und `useSSL` je Website-Root. Kein Verbindungsaufbau, keine Zertifikatsprüfung. | bis mittel | **AutoConfirm** → „SSL verwenden“ für die Website-Roots, nur mit Nachweis, dass `https://` funktioniert, und nie aus einem Klartext-HTTP-Backend; Zertifikate / Weiterleitungen / Webserver-TLS bleiben angeleitet |

### CSP

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `csp.configuration` | CSP-Zustand je Website-Root aus den nativen `tl_page`-Feldern: ob CSP auf jedem Root aktiviert und erzwungen ist. | bis mittel | **AutoConfirm** → sichere CSP-Basis über die bestehende Architektur der Suite; erzwungen, Reporting/Protokollierung aus; Backup/Rollback möglich; angeleitet, wo bereits eine Richtlinie anderer Herkunft existiert |
| `csp.policy_quality` | Inhalt der Policy jedes aktiven Roots: ungültige Syntax, blanker Wildcard-Quelltext, `'unsafe-eval'`, nicht absichtliches `'unsafe-inline'`, zu weite `frame-src`/`script-src`, Reporting-/Logging-Zustand auf einem Suite-verwalteten Root. | bis mittel | **AutoConfirm** → wendet die eigene kompilierte Richtlinie einer verwalteten Wurzel erneut an, wenn die gespeicherte abgewichen ist (listet die Quellen, die verschwinden); genauer vorheriger Zustand wiederherstellbar; eine Schwäche in der Konfiguration selbst oder eine nicht verwaltete Richtlinie bleibt angeleitet |
| `csp.inline_styles` | Umgang jedes Suite-verwalteten Roots mit Inline-Styles (granulares `style-src-attr` vs. breites `style-src 'unsafe-inline'`). Score-Abzug proportional und erklärbar. | informativ bis mittel | **AutoConfirm** → alte pauschale Option `style-src 'unsafe-inline'` → eingegrenztes `style-src-attr`, nur wo das installierte Contao es unterstützt; `script-src` unangetastet; sonst angeleitet |

### Server-Konfiguration

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `server.app_debug` | Anwendungsumgebung und Debug-Modus: Produktion + Debug an → hoch (Stacktraces, Pfade, Konfiguration werden preisgegeben). Nicht-Produktion → informativ als Dev-/Staging-Kopie. | bis hoch | **AutoConfirm** → `APP_DEBUG=0` in `.env.local` (andere Zeilen bleiben erhalten); *ausstehend*, bis der nächste Start es beweist; Rollback möglich |
| `server.php_version` | Meldet die laufende PHP-Version. Informativ; kennzeichnet nur eine Version unterhalb des Minimums von Bundle und Contao. | informativ bis mittel | Manual – ein PHP-Upgrade ist eine Entscheidung eines Menschen; die genauen Schritte werden gezeigt |
| `system.php_runtime` | PHP-Laufzeit mit realer Sicherheitswirkung: `allow_url_include` an → hoch (RFI); Produktion + `display_errors` an → hoch; `expose_php` an → niedrig (Versionspreisgabe). | bis hoch | **AutoConfirm** → `display_errors` / `display_startup_errors` über die projektlokale `.user.ini` und Entfernen des `X-Powered-By`-Headers; *ausstehend* bis zum nächsten Scan (PHP liest die `.user.ini` nur alle `user_ini.cache_ttl` Sekunden neu); `allow_url_include` ist serverseitig und bleibt angeleitet; Rollback möglich |
| `system.session_cookies` | Session-Cookie-Härtung aus der Live-`php.ini`: `cookie_httponly` aus → mittel; `cookie_secure` aus bei HTTPS → mittel; `cookie_samesite` none/unset → niedrig. Kein HTTPS-Request → „secure" wird als Kontext gemeldet. | bis mittel | **AutoConfirm** → Session-Cookie-Flags über die projektlokale `.user.ini` (`Secure` nur bei HTTPS); *ausstehend* bis zum nächsten Scan; Rollback möglich |
| `system.trusted_proxies` | Trusted-Proxy-Konfiguration. Ein Auffangbereich (`0.0.0.0/0`, `::/0`, `*`) lässt jeden Client Quell-IP und Schema über `X-Forwarded-*` fälschen. Formulierung: „Prüfung empfohlen". | bis mittel | Assisted → die genauen derzeit vertrauenswürdigen Bereiche und ein Beispiel; welchen Adressen vertraut wird, hängt vom Netzwerk vor der Website ab |

### Dateisicherheit

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `files.sensitive_exposure` | Sensible Dateien unterhalb des Document-Roots (Umgebungsdateien, private Schlüssel, Datenbank-Dumps, Backups, VCS-Metadaten, Composer-Manifest). Wo erreichbar, wird auch geprüft, ob die Datei tatsächlich über HTTP herunterladbar ist – ein bestätigt erreichbares Geheimnis ist kritisch. | bis kritisch | **AutoConfirm** → verschiebt exponierte Dateien in den nicht öffentlichen Quarantänebereich (umkehrbar); Löschen ist eine eigene, ausdrücklich bestätigte Aktion je Datei und nie Teil von „Alle beheben“ |
| `files.suspicious` | Auffällige Dateien in beschreibbaren Upload-/Inhaltsbereichen: serverausführbare Skripte, doppelte Endungen (`bild.jpg.php`), unerwartete `.htaccess`, versteckte Ausführbare, Bilddateien mit PHP in den ersten Bytes. Vorsichtige Formulierung („auffällig", nie „Schadsoftware"). | bis hoch | **AutoConfirm** → verschiebt verdächtige / getarnte Uploads in die Quarantäne, ohne sie zu öffnen oder auszuführen (umkehrbar); Löschen ist eine eigene ausdrückliche Aktion |
| `files.permissions` | Weltweit beschreibbare Dateien im Scan-Bereich – am kritischsten bei Anwendungscode oder Konfiguration. Hosting-bewusst: eine mehrdeutige Berechtigung wird als „Prüfung empfohlen" gemeldet. | bis hoch | **AutoConfirm** → entfernt nur das Schreibrecht für alle bei genau den genannten Dateien (nie einen Baum); vorherige Modi wiederherstellbar |
| `files.integrity` | Vergleicht die aktuellen Anwendungsdateien mit der aufgezeichneten Integritäts-Baseline. Informativ, bis eine Baseline im Dateien-Bereich angelegt wurde; danach ist jede hinzugefügte / geänderte / entfernte Anwendungsdatei ein Finding. Faktische Formulierung, keine Zuschreibung. | bis hoch | **Assisted** → was sich geändert hat, eine *hinzugekommene* Datei in Quarantäne verschieben, Baseline-Aktualisierung als eigene Entscheidung; nie eine „Behebung“ (es gibt keine vertrauenswürdige Kopie, Akzeptieren würde einen Einbruch verbergen) |

### Benutzersicherheit

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `users.admin_hygiene` | Administrator-Konten-Hygiene aus echten `tl_user`-Daten: zu viele Administratoren, monatelang nicht gesehene Administratoren, deaktivierte Konten mit Administratorstatus, wiederholt per Fehlanmeldung angegriffene Administrator-Benutzernamen. Überschneidet sich nie mit dem 2FA-Verdikt. | bis mittel | Assisted → Direktlink zu jedem markierten Konto in Contao (`do=user`); es wird nie ein Privileg für Sie geändert |
| `users.privileged_groups` | Backend-Gruppen mit breitem administrativem Zugriff (Kontoverwaltung, Systemeinstellungen, Template-/Theme-Bearbeitung), die Mitglieder haben. Formulierung: „Prüfung empfohlen". | bis mittel | Assisted → Direktlink zu jeder markierten Gruppe in Contao (`do=user_group`); es wird nie eine Berechtigung für Sie entfernt |
| `users.inventory` | Meldet das Backend-Benutzerinventar: gesamt, aktiv, deaktiviert, Administratoren. Rein informativ. | informativ | None |

### Überwachung

| Prüfschlüssel | Erkennt | Schweregrad | Behebung |
| ------------- | ------- | ----------- | -------- |
| `suite.hardening` | Die eigene Basis der Suite: Aufbewahrung der Sicherheitsereignisse von mindestens 30 Tagen (ein kürzeres Fenster verliert die Spur eines langsamen Angriffs) und eingeschaltete Überwachung, Erfassung von Anmeldeereignissen, Dateiscan, Dateiintegrität und Advisory-Prüfungen (ein ausgeschaltetes Feature ist „deaktiviert“, nicht „sauber“). Der Aktive Schutz gehört bewusst nicht dazu. | niedrig | **AutoSafe** → stellt die Suite-Basis über den zentralen Einstellungsdienst wieder her; folgenlos und vollständig umkehrbar; fasst den Aktiven Schutz nie an |

## Verifikation und Rollback

- Jede Behebung durchläuft **Vorschau → Anwenden → Verifizieren → erneuter Scan → Auflösen**. **Ein
  Schreibvorgang ist nie ein Beweis.** Ein Handler beweist die Behebung entweder selbst (Live-Antwort
  neu abrufen, Dateien zurücklesen, ein frisches `composer audit`) oder die Prüfung hinter der
  Feststellung wird wiederholt. Eine Feststellung gilt erst als behoben, wenn die Prüfung nicht mehr
  anschlägt.
- Wird eine Änderung korrekt geschrieben und zurückgelesen, wirkt aber erst später (die `.user.ini`
  wird alle `user_ini.cache_ttl` Sekunden neu gelesen; `.env.local` beim Start), wechselt die
  Feststellung auf **Behebung ausstehend** – nicht behoben. Der nächste Scan löst sie auf oder öffnet
  sie nach 24 Stunden wieder, falls die Wirkung nie eintrat.
- Eine fehlgeschlagene oder nicht verifizierte Behebung hält die Feststellung offen, behält einen
  kurzen Fehlerkontext und erzeugt ein Sicherheitsereignis; sie bricht die unabhängigen Behebungen
  eines Sammellaufs nie ab, und weder Stack-Trace noch Geheimnis erreichen die Oberfläche.
- **Rollback** wird nur angeboten, wo die Suite den vorherigen Zustand besitzt:
  - CSP – die genaue vorherige native `tl_page`-Richtlinie und Editor-Konfiguration; der ursprüngliche
    Zustand vor der Suite bleibt in `tl_secsuite_csp_backup`.
  - HTTP-Header – die vorherige Header-Konfiguration je Root.
  - Suite-Einstellungen – jeder vorherige Wert.
  - Projektlokale PHP-Konfiguration (`.user.ini`) und `.env.local` – der vorherige Inhalt (oder
    „existierte nicht“).
  - Quarantäne-Dateien – zurückverschoben; Dateimodi – die gespeicherten vorherigen Modi.
  - Composer – die gesicherten `composer.json` / `composer.lock` und ein `composer install`.
  - „SSL verwenden“ – das vorherige Flag je Root.
- Geführte und manuelle Behebungen haben keinen Rollback (die Änderung liegt außerhalb des Besitzes
  der Suite), und das `composer install` der Integritätsreparatur wird nicht als umkehrbar beworben.
- Der `payload`-Schnappschuss im Behebungsverlauf (`tl_secsuite_remediation`) enthält den vorherigen
  Zustand und **nie** Geheimnisse.
- Ignorieren, Risiko akzeptieren, Schweregrad ändern, eine Prüfung deaktivieren, die
  Integritäts-Baseline aktualisieren und von Hand als behoben markieren sind Statusentscheidungen,
  keine Behebung: Sie ändern nie den zugrunde liegenden Zustand und zählen nie als Behebung.

## Behebungsabdeckung

27 Prüfungen: 1 `AutoSafe`, 14 `AutoConfirm`, 7 `Assisted`, 4 `Manual`, 1 `None`. Ein Test zählt
jede registrierte Prüfung auf und schlägt fehl, wenn eine Prüfung ohne ausdrückliche
Behebungsentscheidung hinzukommt, wenn eine „automatische“ Klasse keinen unterstützenden Handler
hat oder wenn eine assistierte / manuelle Prüfung keine konkrete Anleitung hat.
