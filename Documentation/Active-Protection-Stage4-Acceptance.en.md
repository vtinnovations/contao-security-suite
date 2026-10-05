# Active Protection Stage 4 — Development Acceptance Record

<p><a href="Aktiver-Schutz-Stage4-Abnahmetest.md">Deutsche Fassung (primär)</a> · <strong>English (alternate)</strong> · <a href="../README.en.md">← README</a></p>

## Scope

This record covers the Stage 4 bundle validation performed in the Security Suite repository. It is a development acceptance record, not evidence that a customer or production installation was tested.

## Environment

- Bundle checkout: `vtinnovations/contao-security-suite`
- PHP 8.5.8
- PHPUnit 10.5.64
- No local Contao application with a runnable `public/index.php`, `contao-console`, database, or web server was available in the development workspace.

## Completed locally

- Unit and integration suites, including Stage 4 architecture coverage.
- PHP syntax, YAML/JSON configuration, Twig rendering, JavaScript syntax, release-material, and whitespace checks.
- Composer metadata validation.
- Provider-safe paths using the null external-enforcement and null threat-intelligence providers.
- Secret settings are encrypted at rest when a kernel secret is available and are reduced to configured/not-configured flags at the Twig presentation boundary.
- Sensitive-path snippets are generated without editing or reloading Apache/nginx.
- Incident evidence is bounded and excludes raw sessions, credentials, cookies, reset tokens, and request bodies.

## Not performed

No live Contao backend/frontend request lifecycle, database migration, Cloudflare API call, AbuseIPDB call, Fail2ban installation, SMTP delivery, certificate probe against a staging hostname, or real browser-console check was performed because no owned local/test Contao installation was available. These checks must be completed in a controlled staging environment before enabling external enforcement or relying on runtime-specific integration behaviour.

## Safety conclusions

The external provider and threat-intelligence integrations are opt-in, local enforcement remains independent of provider availability, automatic edge escalation defaults to off, and generated server configuration is guidance only. Security Suite does not claim to own or have changed a server firewall.
