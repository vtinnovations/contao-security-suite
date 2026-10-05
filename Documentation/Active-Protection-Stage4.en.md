# Active Protection – Stage 4

<p><a href="Aktiver-Schutz-Stage4.md">Deutsche Fassung (primär)</a> · <strong>English (alternate)</strong> · <a href="../README.en.md">← README</a></p>

Stage 4 optionally extends application protection outward. With no provider configured the safe default is **Application only**; local blocks, reputation and events continue to work.

## External enforcement

Pro can connect Cloudflare with an API token and zone ID. The bundle creates only its own annotated Access Rules. Automatic edge escalation is off by default, applies only to high local reputation/repeat-offender cases through the queue/cron, and removes only Security Suite-owned rules at expiry. Provider failures never weaken local protection.

PHP never executes privileged firewall commands. Fail2ban interoperability uses safe structured protection signals in the bundle log channel (`SECURITY_SUITE_PROTECTION ...`); administrators configure the jail/filter. A signal is not a claim that the server firewall has already blocked anything.

## Threat intelligence

AbuseIPDB is an optional cached enrichment provider. Queries run from the queue after meaningful hostile activity, never on every request. ASN, organisation, country, Tor indication and abuse score are shown separately from local observations and are not treated as permanent truth.

## Hardening and TLS

Known sensitive paths reuse the central Stage 2 catalogue and may receive a generic application-level 404 when the request reaches PHP. Apache/nginx/CDN can serve a static file before PHP, so the application cannot intercept that case. Settings provide optional inactive Apache/nginx snippets, while the Files scanner remains authoritative for actual exposed files.

The `ssl_tls.certificate_health` check performs bounded HTTPS availability, expiry and hostname checks. It is not a cipher scanner and never replaces certificates; unreachable hosts remain honestly unverified.

The bundle does not simulate backend-URL changes with brittle core routing or rewrite logic. Use trusted-network Backend Lockdown, local blocks and optional server/CDN controls for real access restriction.

## Account hardening and evidence

Predictable administrator names (`admin`, `administrator`, `root`, `contao`, `webmaster`) produce guidance, with higher priority when 2FA is absent or the username is heavily targeted. Users are never renamed automatically. Bounded incident evidence can be exported as CSV, JSON or printable HTML; passwords, cookies, tokens, raw session IDs and request bodies are excluded.

These features do not replace a server/network firewall, CDN security rules, TLS operations or Fail2ban.
