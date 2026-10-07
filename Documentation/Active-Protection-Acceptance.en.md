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
- an explicit IPv4/IPv6/CIDR manual block rejects normal frontend requests with generic 403, including
  when automatic detection is switched off; unrelated sources remain allowed;
- overlapping exact and network manual blocks remain effective until every covering record is lifted;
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

The previous manual-block path only guarded the backend listener, and the Stage-2 listener returned
before the standing-block lookup when automatic detection was disabled. A manually blocked source could
therefore still reach an ordinary frontend controller. Stage 2 now delegates the standing-block lookup
to the existing `ProtectionGate` before the automatic switch: an explicit manual block returns a generic
403 for Contao/PHP requests, while automatic blocks retain their existing 429 Stage-2 behavior and
trusted-source policy. The backend listener continues to reject backend login GET/POST before the
authenticator.

## Safety observations

The harness uses harmless filenames and short byte fixtures only. It does not execute PHP-like upload
content, flood a server, send real reset requests, or send mail. The application-level limitation
remains: a static file served by nginx/Apache before PHP is not interceptable by this bundle; the Files
scanner remains responsible for reporting that exposure.

## Live acceptance: manual source block (staging)

Automated tests prove the listener and the diagnostic against simulated requests only. They do not
prove what a real phone's request resolves to. Run this procedure on the real environment:

1. From the phone, open Login Security → Active Protection (valid Pro licence required).
2. Note **Security Suite enforcement source** in the *Client IP diagnostic* card. Also note
   `REMOTE_ADDR`, whether the request passed a trusted proxy, and which forwarding headers are present.
   If a *Client IP resolution is not reliable* warning is shown, fix the trusted-proxy configuration
   first; blocking cannot protect individual visitors until then.
3. Click **Block current source** and confirm the self-block dialog.
4. Reload any frontend page. Expected: HTTP 403, body `Access denied.`
5. Open `/contao`. Expected: HTTP 403, body `Access denied.`
6. From another, unblocked device or network, open Active Protection. Expected: the block shows
   *Attempts* > 0 and an updated *Last activity*.
7. Unblock it (first click must work).
8. Reload on the phone. Expected: frontend and backend are reachable again.

If step 4/5 still return normal pages: compare the enforcement source with the address you blocked
(an IPv4 block never matches the same phone on IPv6, and a changed carrier address never matches),
check *Passed through a trusted proxy*, and check that the diagnostic does not say blocks are not
enforced (no valid Pro licence). A cached anonymous frontend page served by an HTTP cache in front of
Contao never reaches PHP; test with a URL that bypasses that cache (for example append a query string
the cache keys on).
