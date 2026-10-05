# Aktiver Schutz Stage 4 — Entwicklungs-Abnahmeprotokoll

<p><strong>Deutsch (primär)</strong> · <a href="Active-Protection-Stage4-Acceptance.en.md">English version</a></p>

## Umfang

Dieses Protokoll beschreibt die Stage-4-Validierung des Bundles im Security-Suite-Repository. Es ist ein Entwicklungs-Abnahmeprotokoll und kein Nachweis, dass eine Kunden- oder Produktionsinstallation getestet wurde.

## Umgebung

- Bundle-Checkout: `vtinnovations/contao-security-suite`
- PHP 8.5.8
- PHPUnit 10.5.64
- Im Entwicklungs-Workspace stand keine lokale Contao-Anwendung mit lauffähigem `public/index.php`, `contao-console`, Datenbank oder Webserver zur Verfügung.

## Lokal abgeschlossen

- Unit- und Integrationstests einschließlich der Stage-4-Architekturabdeckung.
- PHP-Syntax-, YAML-/JSON-Konfigurations-, Twig-Render-, JavaScript-Syntax-, Release-Material- und Whitespace-Prüfungen.
- Validierung der Composer-Metadaten.
- Ausfallsichere Pfade mit dem Null-Provider für externe Durchsetzung und Threat Intelligence.
- Geheime Einstellungen werden bei vorhandenem Kernel-Secret verschlüsselt gespeichert und an der Twig-Präsentationsgrenze auf „konfiguriert / nicht konfiguriert“ reduziert.
- Schnipsel für sensible Pfade werden erzeugt, ohne Apache/nginx zu bearbeiten oder neu zu laden.
- Vorfallnachweise sind begrenzt und enthalten keine rohen Sessions, Zugangsdaten, Cookies, Reset-Token oder Request-Bodies.

## Nicht durchgeführt

Es wurden kein echter Contao-Backend-/Frontend-Request-Lifecycle, keine Datenbankmigration, kein Cloudflare-API-Aufruf, kein AbuseIPDB-Aufruf, keine Fail2ban-Installation, keine SMTP-Zustellung, keine Zertifikatsprüfung gegen einen Staging-Host und keine echte Browser-Konsolenprüfung durchgeführt, da keine eigene lokale oder Test-Contao-Installation verfügbar war. Diese Prüfungen müssen in einer kontrollierten Staging-Umgebung erfolgen, bevor externe Durchsetzung aktiviert oder auf laufzeitspezifisches Integrationsverhalten vertraut wird.

## Sicherheitsfolgerungen

Die Integrationen für externe Provider und Threat Intelligence sind Opt-in, die lokale Durchsetzung bleibt unabhängig von der Provider-Verfügbarkeit, die automatische Eskalation am Rand ist standardmäßig aus, und erzeugte Serverkonfiguration ist nur Anleitung. Die Security Suite behauptet nicht, eine Server-Firewall zu besitzen oder verändert zu haben.
