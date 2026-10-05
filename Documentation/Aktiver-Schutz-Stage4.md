# Aktiver Schutz – Stage 4

<p><strong>Deutsch (primär)</strong> · <a href="Active-Protection-Stage4.en.md">English version</a> · <a href="../README.md">← README</a></p>

Stage 4 erweitert den lokalen Anwendungsschutz optional nach außen. Ohne Anbieter bleibt die Suite im sicheren Modus „Nur Anwendung“; lokale Blockierungen und Ereignisse funktionieren weiterhin.

## Externe Durchsetzung

Pro kann Cloudflare über einen API-Token und eine Zonen-ID anbinden. Security Suite erstellt ausschließlich eigene, kommentierte Access Rules. Automatische Edge-Hochstufung ist standardmäßig aus, läuft nur für hohe lokale Reputationswerte über die Queue/Cron und bereinigt nach Ablauf nur eigene Regeln. Provider-Fehler schwächen den lokalen Schutz nicht.

PHP führt keine privilegierten Firewall-Befehle aus. Für Fail2ban schreibt die Suite sichere strukturierte Signale in den Suite-Logkanal (`SECURITY_SUITE_PROTECTION ...`). Die Einrichtung der Jail/Filter bleibt Aufgabe des Administrators; ein Signal ist kein Nachweis einer bereits erfolgten Firewall-Blockierung.

## Bedrohungsdaten

AbuseIPDB ist ein optionaler, gecachter Anreicherungsanbieter. Abfragen laufen nur aus der Queue nach relevanter Aktivität. ASN, Organisation, Land, Tor-Hinweis und Abuse-Score werden von lokalen Beobachtungen getrennt angezeigt und sind kein automatisches permanentes Urteil.

## Härtung und TLS

Bekannte sensible Pfade verwenden den zentralen Stage-2-Katalog und können bei PHP-Anfragen mit einem generischen 404 abgewiesen werden. Liefert Apache/nginx/CDN eine statische Datei vor PHP aus, kann die Anwendung das nicht abfangen. Die Einstellungen zeigen deshalb optionale, nicht automatisch angewendete Apache-/nginx-Snippets. Die Files-Prüfung bleibt die Quelle für tatsächlich exponierte Dateien.

`ssl_tls.certificate_health` prüft begrenzt HTTPS-Erreichbarkeit, Zertifikatsablauf und Hostname. Das ist kein Cipher-Scanner und ersetzt keine Zertifikate; nicht erreichbare Hosts bleiben ehrlich nicht prüfbar.

Eine Änderung des Contao-Backend-Pfads wird nicht durch brüchiges Core-Routing oder Rewrite-Logik simuliert. Für echte Zugangsbeschränkung sind vertrauensnetzbasierter Backend-Sperrmodus, lokale Blockierungen und optionaler Server-/CDN-Schutz zuständig.

## Kontohärtung und Nachweise

Vorhersehbare Administratornamen (`admin`, `administrator`, `root`, `contao`, `webmaster`) erzeugen eine Empfehlung, besonders bei fehlendem 2FA oder starker Zielung. Benutzer werden nie automatisch umbenannt. Vorfallnachweise können als CSV, JSON oder druckbares HTML exportiert werden; Passwörter, Cookies, Tokens, Session-IDs und Request Bodies sind ausgeschlossen.

Stage 4 ersetzt keine Server-/Netzwerk-Firewall, CDN-Regeln, TLS-Administration oder Fail2ban.
