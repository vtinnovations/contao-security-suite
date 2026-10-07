# Aktiver Schutz — Sicherheitsabnahme im Staging

<p><strong>Deutsch (primär)</strong> · <a href="Active-Protection-Acceptance.en.md">English version</a> · <a href="../README.md">← README</a></p>

Datum: 2026-10-05

## Umgebung

Dieses Checkout ist das Bundle-Entwicklungsrepository, keine vollständige Contao-Anwendung. Es enthält
Bundle, Composer-Vendor-Baum und Test-Fixtures, aber keine `public/index.php`, kein
`vendor/bin/contao-console`, keine Contao-Projektkonfiguration, Datenbank, Docker-Umgebung oder lokalen
Webserver. Die installierte Contao-Core-Bundle-Version im Vendor-Baum ist 5.7.12.

Es wurden keine Produktions-, Kunden- oder fremden öffentlichen Systeme kontaktiert. Composer-
Installation, Contao-Migrationen, Cache-Löschung, Browser-Konsolenprüfung und echter SMTP-Versand
konnten mangels lokaler Staging-Installation nicht durchgeführt werden.

## Laufzeitnaher Abnahmetest

`tests/Integration/StageTwoRequestLifecycleTest.php` prüft das echte Paar aus
`StageTwoRequestProtection` und `StageTwoRequestListener` mit Symfony-`RequestEvent`, Contaos echtem
`ScopeMatcher`, SQLite-gestützten Stage-2-Tabellen, einer Pro-lizenzierten Test-Fixture und temporären
Upload-Dateien. Der Test ist begrenzt und führt keinen schädlichen Code aus.

Im Harness bestanden:

- fünf unterschiedliche Hochrisiko-Pfade werden beobachtet, in einem Quellenprofil und einer
  Ereignisgruppe aggregiert, bei hoher Sicherheit mit allgemeinem 404 beantwortet, automatisch
  blockiert und der nächste gewöhnliche Request mit 429 abgewiesen;
- ein zufälliger gewöhnlicher 404 erzeugt weder ein Reputationsprofil noch eine schwere Aktion;
- ein normales JPEG bleibt erlaubt;
- eine `.jpg.php`-Fixture wird mit sicherem 400 abgewiesen, bevor sie in die Anwendungsspeicherung
  gelangt;
- die Free-Entitlement erzwingt Stage 2 nicht;
- eine ausdrückliche manuelle IPv4-/IPv6-/CIDR-Sperre normale Frontend-Anfragen mit allgemeinem 403
  abweist, auch wenn die automatische Erkennung aus ist; unbeteiligte Quellen bleiben erlaubt;
- überlappende exakte und Netzwerk-Sperren wirksam bleiben, bis jeder abdeckende Datensatz aufgehoben ist;
- Ereignis- und Quellenpersistenz bleiben aggregiert statt eine Zeile je Request zu erzeugen.

## Ohne Contao-Anwendung nicht möglich

Folgende Prüfungen benötigen eine echte lokale Contao-Installation und werden daher nicht als Live-
Ergebnis behauptet: Backend-Login GET/POST durch die echte Firewall, echte Migrationen/Cache-Boot,
Frontend-Mitglieder-, Passwort-Reset-, Registrierungs- und Formularrouten, Contao-Dateimanager-
Persistenz, Upload-Kontext eines authentifizierten Backend-Administrators, echter Mailtransport bzw.
Mail-Spool, CSP-Header auf einem Website-Root, Browser-JavaScript-Konsole, Sidebar-Navigation sowie
Live-Dashboard/Login-Security-Ansichten aus einer datenbankgestützten Backend-Sitzung.

Die bestehenden automatisierten Tests decken weiterhin Stage-1-Sperren, vertrauenswürdige IPv4-/IPv6-
und CIDR-Quellen, Attack-Mode-Schwellen, CSP-Anwendung/Wiederherstellung, Lizenz-Gates,
Navigationsisolation, Twig-Rendering, Übersetzungsparität und Benachrichtigungs-Cooldown ab. Sie
ersetzen die nicht mögliche Live-Contao-Prüfung nicht.

## Behobener Laufzeitfehler

Der bisherige Pfad für manuelle Sperren schützte nur den Backend-Listener; außerdem kehrte der Stage-2-
Listener bei ausgeschalteter automatischer Erkennung vor der Prüfung stehender Sperren zurück. Eine
manuell gesperrte Quelle konnte dadurch weiterhin einen normalen Frontend-Controller erreichen. Stage 2
delegiert die Prüfung nun vor dem automatischen Schalter an den bestehenden `ProtectionGate`: Eine
ausdrückliche manuelle Sperre erzeugt für Contao-/PHP-Anfragen ein allgemeines 403, während automatische
Sperren ihr bestehendes 429-Verhalten und ihre Vertrauenslogik behalten. Der Backend-Listener weist
Backend-Login-GET/POST weiterhin vor dem Authenticator ab.

## Sicherheitsbeobachtungen

Der Harness verwendet ausschließlich harmlose Dateinamen und kurze Byte-Fixtures. Er führt keine
PHP-ähnlichen Upload-Inhalte aus, überflutet keinen Server, sendet keine echten Reset-Anfragen und
verschickt keine E-Mails. Die Grenze des Anwendungsschutzes bleibt bestehen: Eine statische Datei,
die nginx/Apache vor PHP ausliefert, kann das Bundle nicht abfangen; dafür bleibt der Files-Scanner
zuständig.
