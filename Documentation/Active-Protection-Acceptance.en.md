# Active Protection — Staging Security Acceptance

<p><a href="Aktiver-Schutz-Abnahmetest.md">Deutsche Fassung (primär)</a> · <strong>English (alternate)</strong> · <a href="../README.en.md">← README</a></p>

Date: 2026-10-05

## Environment

This checkout is the bundle development repository, not a complete Contao application. It contains
the bundle, Composer vendor tree and test fixtures, but no `public/index.php`, `vendor/bin/contao-console`,
Contao project configuration, database, Docker stack or local web server. The installed Contao Core
Bundle version in the vendor tree is 5.7.12.

No production, customer or unrelated public system was contacted. Composer installation, Contao
migrations, cache clearing, browser-console checks and real SMTP delivery could not be performed because
there is no local staging installation in this workflow.

## Runtime-like acceptance harness

`tests/Integration/StageTwoRequestLifecycleTest.php` exercises the real
`StageTwoRequestProtection` and `StageTwoRequestListener` with Symfony `RequestEvent`, Contao's real
`ScopeMatcher`, SQLite-backed Stage-2 tables, a Pro-licensed test fixture, and temporary upload
files. It is bounded and does not execute hostile code.

Passed in the harness:

- five distinct high-risk probe paths are observed, aggregate into one source profile and event group,
  return a generic 404 at high confidence, create one automatic block, and reject the next ordinary
  request with 429;
- an ordinary random 404 creates no reputation row and no severe action;
- a normal JPEG upload remains allowed;
- a `.jpg.php` fixture is rejected with a safe 400 response before application storage;
- the Free entitlement does not enforce Stage 2;
- event and source persistence remain aggregated rather than one row per request.

## Acceptance coverage unavailable without a Contao application

The following require a real local Contao installation and are therefore not claimed as live-pass
results: backend login GET/POST through the real firewall, real Contao migrations/cache boot, frontend
member/password-reset/registration/form routes, Contao file-manager persistence, authenticated backend
administrator upload context, real mail transport/spool delivery, CSP headers on a website root,
browser JavaScript console inspection, sidebar navigation, and live Dashboard/Login Security rendering
from a database-backed backend session.

The existing automated suites continue to cover Stage 1 blocks, trusted IPv4/IPv6/CIDR behaviour,
Attack Mode thresholds, CSP application/restore, licence gates, navigation isolation, Twig rendering,
translation parity and notification cooldown logic. These are not substituted for the unavailable
live Contao checks.

## Runtime defect fixed

The request harness exposed that a Stage-2-created automatic block was not consulted by the Stage-2
listener on later non-backend requests. It also exposed that the early trusted-source return could
skip manual-block precedence. Stage 2 now delegates standing-block evaluation to the existing
`ProtectionGate` before classifying the request: trusted sources bypass automatic blocks, while an
explicit manual block still wins. A regression test covers the resulting 429 on the next request.

## Safety observations

The harness uses harmless filenames and short byte fixtures only. It does not execute PHP-like upload
content, flood a server, send real reset requests, or send mail. The application-level limitation
remains: a static file served by nginx/Apache before PHP is not interceptable by this bundle; the Files
scanner remains responsible for reporting that exposure.
