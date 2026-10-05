# Aktiver Schutz — Stage 3

<p><strong>Deutsch (primär)</strong> · <a href="Active-Protection-Stage3.en.md">English version</a> · <a href="../README.md">← README</a></p>

Stage 3 ergänzt den Aktiven Schutz um eine kleine Authentifizierungs- und
Incident-Response-Schicht. Er bleibt Anwendungsschutz und ersetzt keinen Reverse Proxy, keine
Netzwerk-Firewall und keine Webserver-Regeln.

## Adaptive Challenge

Der eingebaute Provider verwendet eine lokale Rechenaufgabe. Sie erscheint nur bei einer Pro-
Backend-Anmeldung mit erhöhtem Risiko: gealterte Reputation über dem Schwellwert, aktuelle
Fehlanmeldungen, Sondierungen oder Password-Spraying, Rückkehr eines Wiederholungstäters oder
verschärfter Angriffsmodus. Vertrauenswürdige Quellen werden übersprungen. Die Aufgabe ist einmalig,
an die aktuelle Symfony-Sitzung und die kanonische Quelle gebunden und kurz gültig. Eine richtige
Antwort erteilt nur einen kurzlebigen Pass für den Zweck Backend-Anmeldung. Fehlversuche werden
aggregiert als Reputation und Sicherheitsereignis erfasst und können in die bestehende temporäre
Sperreskalierung einfließen.

Die Provider-Abstraktion lässt einen externen Provider zu. Diese Version liefert bewusst nur den
lokalen Provider; Turnstile-Zugangsdaten und externe Validierung sind standardmäßig nicht aktiv.

## Backend-Sitzungssicherheit

Nach erfolgreicher Backend-Authentifizierung speichert die Suite einen begrenzten Datensatz in
`tl_secsuite_session`: Backend-Benutzer, kanonische Quell-IP, Zeitpunkte, einen schlüsselgebundenen
Hash der Sitzungskennung, einen schlüsselgebundenen Hash des User-Agents, Challenge-Merkmale und
einen erklärbaren Risikowert. Sitzungsinhalte, Cookies, Passwörter, Request-Tokens, 2FA-Geheimnisse
und Reset-Tokens werden nie gespeichert. Inaktive Datensätze entfernt der normale Aufbewahrungsjob.

Die Seite Aktiver Schutz zeigt aktive Sitzungen ohne rohe Sitzungskennungen. Ein alleiniger
Quellwechsel ist informativ. Ein Quellwechsel zusammen mit Fingerprint-Wechsel, hoher Reputation,
Angriffsmodus oder ungewöhnlicher Überlappung erhöht das Sitzungsrisiko und erzeugt ein aggregiertes
Anomalieereignis. Andere Sitzungen können beendet werden, sofern der Contao-Sitzungsspeicher dies
unterstützt. Die aktuelle Sitzung wird durch „Andere Sitzungen beenden“ nie beendet.

## Backend-Sperrmodus

Der Backend-Sperrmodus ist vom Angriffsmodus getrennt:

- Der Angriffsmodus verschärft adaptive Schwellwerte und Eskalationen.
- Der Backend-Sperrmodus erlaubt neue Backend-Anmeldungen nur von ausdrücklich vertrauenswürdigen
  IPs/CIDRs.

Bestehende authentifizierte Sitzungen bleiben standardmäßig aktiv; das öffentliche Frontend bleibt
unberührt. Die Aktivierung wird verweigert, wenn die aktuelle Quelle nicht vertrauenswürdig ist,
damit sich ein Administrator nicht versehentlich aussperrt. Die Sperre kann nach 30 Minuten, einer
Stunde, vier Stunden oder manuell ablaufen. Aktivierung und Deaktivierung sind POST-only,
Pro-geschützt, autorisiert und werden als Ereignisse protokolliert.

„Backend jetzt sichern“ ist eine kontrollierte Aktion: Attack Mode, temporärer Sperrmodus und/oder
die Sperrung aktuell risikoreicher Quellen werden ausdrücklich ausgewählt, zusammengefasst und
einmal bestätigt. Benutzer, Passwörter, Rechte und eine Server-Firewall werden dabei nicht verändert.

## Lizenzierung und Grenzen

Adaptive Challenge, Sitzungsverwaltung und Backend-Sperrmodus sind Pro-Funktionen. Free behält
Analyse und Dashboard-Sichtbarkeit, kann diese Kontrollen aber nicht erzwingen. Unlizenzierte
Installationen führen keinen aktiven Schutz aus. Statische Dateien, die nginx oder Apache vor PHP
ausliefert, kann die Suite auf Anwendungsebene nicht abfangen; dafür bleibt der Files-Scanner zuständig.

Die Suite behauptet bei einem Sitzungsmerkmal keine Kontokompromittierung. Sitzungsanomalien sind
deterministische Hinweise für die administrative Prüfung.
