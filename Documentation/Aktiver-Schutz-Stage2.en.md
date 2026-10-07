# Active Protection — Stage 2

<p><a href="Aktiver-Schutz-Stage2.md">Deutsche Fassung (primär)</a> · <strong>English (alternate)</strong> · <a href="../README.en.md">← README</a></p>

Stage 2 extends the existing backend-login protection to selected application boundaries.

## Runtime model

`StageTwoRequestProtection` evaluates IP, path, method, Contao scope, standing blocks, trusted
sources, reputation, Attack Mode and Pro entitlement. It produces a deterministic `allow`, `observe`,
`throttle` or `reject` decision with a reason, score and metadata. The existing `ProtectionGate`
remains the single authority for automatic block duration and escalation.

An explicit manual source block is checked before the automatic Stage-2 switch and rejects every
Contao/PHP request from the matching IPv4/IPv6 address or CIDR with a generic HTTP 403. This is an
application-level boundary: Apache/nginx may still serve a directly requested static file before PHP.
Automatic standing blocks retain their existing Stage-2 scope and trusted-source policy; manual blocks
always take precedence over trust.

## Reputation and database load

`tl_secsuite_source` stores at most one aggregated profile per canonical IP. Weights are backend
failure (1), path probe (3), frontend abuse (4), password spraying (12), automatic block (10) and
dangerous upload (30). Scores age with a 24-hour half-life and are bounded to 0–100. Usernames and
path signatures are bounded lists; passwords and form contents are never stored.

`tl_secsuite_request_window` stores one counter per source, action and short window. Security Events
continue to use the existing one-hour aggregation. A large attack therefore does not create one row
per HTTP request.

## Coverage and limits

The central signature catalog covers `.env`, `.git`, WordPress/phpMyAdmin paths, dump/backup archives,
shell names, Composer manifests and editor backups. An isolated ordinary 404 remains harmless.
Password reset, frontend login, registration and `auto_*` Contao forms are limited separately.
Uploads are inspected from Symfony's temporary multipart files before Contao stores them. If nginx or
Apache serves a static file directly, PHP cannot intercept that request; the Files scanner remains
responsible for reporting that exposure. Stage 2 is not a server or network firewall.

## Notifications

The Notifications settings group uses Contao's configured mailer. One alert key per event type and
source is sent during the configured cooldown; `notification_sent` and `notification_suppressed` are
themselves aggregated events. SMTP is not configured by this bundle.

## Editions

Unlicensed installations do not execute new analysis scans. Free may use existing analysis and event
recording, but does not enforce Stage 2 blocking, source management or notifications. Pro enforces the
features server-side. Trusted sources are exempt from automatic reputation enforcement; deliberate
manual blocks remain authoritative.
