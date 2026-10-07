# Aktiver Schutz — Stage 2

<p><strong>Deutsch (primär)</strong> · <a href="Aktiver-Schutz-Stage2.en.md">English version</a> · <a href="../README.md">← README</a></p>

Stage 2 erweitert den bestehenden Backend-Anmeldeschutz auf ausgewählte Anwendungspunkte.

Eine ausdrückliche manuelle Quellensperre wird vor dem automatischen Stage-2-Schalter geprüft und weist
jede Contao-/PHP-Anfrage der passenden IPv4-/IPv6-Adresse oder des CIDR-Bereichs mit einer allgemeinen
HTTP-403-Antwort ab. Das ist eine Sperre auf Anwendungsebene: Apache/nginx kann eine direkt angeforderte
statische Datei weiterhin vor PHP ausliefern. Automatische stehende Sperren behalten ihren bisherigen
Stage-2-Geltungsbereich und ihre Vertrauenslogik; manuelle Sperren haben immer Vorrang.

## Laufzeitmodell

`StageTwoRequestProtection` bewertet eine Anfrage deterministisch anhand von IP, Pfad, Methode,
Contao-Scope, aktuellem Block, Vertrauensliste, Reputation, Attack Mode und Pro-Entitlement. Das
Ergebnis ist `allow`, `observe`, `throttle` oder `reject` mit Grund, Score und Metadaten. Die
vorhandene `ProtectionGate` bleibt die einzige Stelle, die automatische Blockdauer und Eskalation
bestimmt.

## Reputation und Datenbanklast

`tl_secsuite_source` enthält höchstens ein aggregiertes Profil pro kanonischer IP. Gewichtete
Signale sind Backend-Fehlversuch (1), Pfadsondierung (3), Frontend-Missbrauch (4), Password-Spraying
(12), automatische Blockierung (10) und gefährlicher Upload (30). Der gespeicherte Score wird mit
einer 24-Stunden-Halbwertszeit gealtert und auf 0–100 begrenzt. Benutzernamen und Pfadsignaturen
werden nur begrenzt und nicht als Passwörter oder Formulardaten gespeichert.

`tl_secsuite_request_window` hält je Quelle, Aktion und kurzem Fenster einen Zähler. Security Events
verwenden weiterhin die vorhandene Stundenaggregation. Dadurch erzeugt ein großer Angriff keine
Zeile je Request.

## Abdeckung und Grenzen

Erkannt werden unter anderem `.env`, `.git`, WordPress-/phpMyAdmin-Pfade, Dump-/Backup-Archive,
Shell-Namen, Composer-Dateien und Editor-Backups. Ein isolierter normaler 404 bleibt harmlos.
Password-Reset, Frontend-Login, Registrierung und `auto_*`-Contao-Formulare werden separat begrenzt.
Uploads werden aus der temporären Symfony-Datei geprüft, bevor Contao sie speichert. Wenn nginx oder
Apache eine statische Datei direkt ausliefert, erreicht die Anfrage PHP nicht; dafür ist weiterhin
der Files-Scanner zuständig. Stage 2 ersetzt keine Server- oder Netzwerk-Firewall.

## Benachrichtigungen

Die Settings-Gruppe „Benachrichtigungen“ nutzt Contao's konfigurierte Mailer-Instanz. Eine Meldung
wird je Ereignistyp und Quelle mit Cooldown dedupliziert; `notification_sent` und
`notification_suppressed` werden selbst aggregiert aufgezeichnet. SMTP wird nicht in der Suite
konfiguriert.

## Editionen

Unlicensed führt keine neuen Analyse-Scans aus. Free darf die vorhandene Analyse und Ereignisauf-
zeichnung nutzen, erzwingt aber keine Stage-2-Blockierung, Quellenverwaltung oder Benachrichtigungen.
Pro erzwingt alle obigen Funktionen serverseitig. Vertrauensquellen bleiben von automatischer
Reputation und automatischer Sperrung ausgenommen; manuelle Sperren bleiben maßgeblich.
