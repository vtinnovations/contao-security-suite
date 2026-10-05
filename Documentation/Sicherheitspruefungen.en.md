# Security checks

<p><a href="Sicherheitspruefungen.md">Deutsche Fassung (primär)</a> · <strong>English (alternate)</strong> · <a href="../README.en.md">← README</a></p>

This document describes the 27 security checks of the Contao Security Suite: what each check
detects, which security domain it belongs to, how the result feeds the score, and the path by
which the problem can be remediated.

## Core principles

- Every check evaluates **local** Contao and application state only. The exception is the
  explicitly named live checks (effective HTTP headers, public reachability of sensitive files,
  and the bounded HTTPS/certificate-health probe), which contact this installation's **own**
  website.
- Every check runs in isolation. If a check throws, that is recorded as "check could not run" –
  **never** scored as "secure" or "insecure".
- "Data unavailable" (e.g. `composer audit` could not reach the advisory service) is always
  distinguished from "no problems found". A positive result is only reported when the underlying
  collection actually ran.
- The stable check key (`checkKey`) is also the finding key and never changes after release.

## Security score

The score is aggregated per domain from the results of the implemented checks and combined into
an overall value of 0–100. It explicitly reflects only the checks implemented so far, not full
coverage. Domains without a dedicated check appear in the breakdown as "Not monitored yet" and
are left out of the score, never shown as a score of their own. SSL/TLS now has one bounded
certificate-health check; this is not a complete cipher-suite or SSL Labs-style scan.

| Domain | Dashboard label | Checks | Linked area |
| ------ | --------------- | ------ | ----------- |
| `contao_core` | Contao core | 1 | System |
| `extensions` | Extensions | 3 | Extensions |
| `authentication` | Authentication | 2 | Login Security |
| `http_headers` | HTTP headers | 4 | HTTP Headers |
| `csp` | CSP | 3 | CSP |
| `server_configuration` | Server configuration | 6 | System |
| `file_security` | File security | 4 | Files |
| `user_security` | User security | 3 | Users & Access |
| `ssl_tls` | SSL/TLS | 1 | HTTP Headers |
| `monitoring` | Monitoring | 1 | Events |

## Remediation classes

| Class | Meaning | Automatic in bulk Fix? |
| ----- | ------- | ---------------------- |
| `AutoSafe` | consequence-free correction, no confirmation | yes |
| `AutoConfirm` | the suite makes the change itself, but it has consequences: preview, then one confirmation | yes, after the single confirmation |
| `Assisted` | guided: direct link into the responsible Contao area plus exact steps | no |
| `Manual` | precise instructions; the environment does not permit automation | no |
| `None` | informational only, not a defect | no |

## Check reference

### Contao core

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `contao.version` | Reports the installed Contao version. Informational – no comparison against an advisory source yet. | informational | Manual – upgrading the platform is a person's decision; the exact steps are shown |

### Extensions

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `extensions.known_vulnerabilities` | Known vulnerabilities in installed dependencies via `composer audit` (Packagist / FriendsOfPHP / GitHub advisory data). No "healthy" when the audit could not run. | up to high | **AutoConfirm** → constrained `composer update <vulnerable packages>` (`--no-scripts --no-plugins`, dry run first, backed up); verified by a fresh `composer audit`; guided where Composer is unavailable or a constraint blocks the fix |
| `extensions.abandoned` | Installed packages Composer marks as abandoned, with a suggested replacement where available. | low / informational | Assisted → Extensions area; the replacement Composer names and the exact commands (a replacement is a compatibility decision) |
| `extensions.composer_integrity` | Consistency of local Composer metadata: `composer.json` valid, `composer.lock` present, installed metadata present, lock in sync with the installation. Read-only. | up to medium | **AutoConfirm** → `composer install` from the lock (never resolves new versions); a missing lock file or invalid `composer.json` stays guided |

### Authentication

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `authentication.backend_2fa` | 2FA coverage of active backend users from `tl_user` plus Contao's global backend enforcement. Active administrator without 2FA → high; only non-admins without 2FA → medium. | up to high | **Assisted (always)** → names each affected account with a deep link to its Contao record; the suite never enrols anyone; excluded from every Fix all; resolves itself once Contao reports 2FA active |
| `authentication.request_token` | Verifies that Contao's request-token (CSRF) protection is wired up and can issue a token. Regression guard. | up to high | Manual – a missing token manager is a bundle / infrastructure problem; the exact check is shown |

### HTTP headers

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `headers.security_headers` | Recommended security headers (`X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`) against each website root's live response. An unreachable host → "not observed", never a failure. | up to medium | **AutoConfirm** → `kernel.response` listener per root; verified by a live probe; rollback available |
| `headers.conflicts` | Duplicate or contradictory security headers on the live response (a second CSP/HSTS header, an overridden `X-Frame-Options`, a permissive CORS combination, a legacy `X-XSS-Protection` filter). Usually from the web server / proxy / CDN. | up to medium | Assisted → per conflict the header, observed values, desired value, likely source (CDN / web server) and exact action; another layer owns the value |
| `headers.hsts` | HSTS state from Contao's own configuration (`contao.security.hsts`). Reported only; HSTS is never changed here. | up to medium | **AutoConfirm** → a moderate `Strict-Transport-Security` (`max-age=15552000`, no `includeSubDomains`, no `preload`) sent by the suite, only with proof that HTTPS works; verified against the live response; rollback available |
| `headers.https_context` | HTTPS posture from two local signals: the scheme of the current backend request and `useSSL` per website root. No connection, no certificate check. | up to medium | **AutoConfirm** → "Use SSL" on the website roots, only with proof that `https://` works and never from a plain-HTTP backend; certificates / redirects / web-server TLS stay guided |

### CSP

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `csp.configuration` | CSP state per website root from the native `tl_page` fields: whether CSP is enabled and enforced on every root. | up to medium | **AutoConfirm** → safe CSP baseline through the existing suite architecture; enforced, reporting/logging off; backup/rollback available; guided where a non-suite policy already exists |
| `csp.policy_quality` | The content of each enabled root's policy: invalid syntax, a bare wildcard source, `'unsafe-eval'`, non-deliberate `'unsafe-inline'`, an over-broad `frame-src`/`script-src`, the reporting/logging state on a suite-managed root. | up to medium | **AutoConfirm** → re-applies a managed root's own compiled policy when the stored one drifted (lists the sources that disappear); exact previous state restorable; a weakness in the configuration itself or an unmanaged policy stays guided |
| `csp.inline_styles` | How each suite-managed root treats inline styles (granular `style-src-attr` vs. broad `style-src 'unsafe-inline'`). Score reduction is proportional and explainable. | informational to medium | **AutoConfirm** → legacy blanket `style-src 'unsafe-inline'` → scoped `style-src-attr`, only where the installed Contao supports it; `script-src` untouched; otherwise guided |

### Server configuration

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `server.app_debug` | Application environment and debug mode: production + debug on → high (stack traces, paths, configuration disclosed). Non-production → informational as a dev/staging copy. | up to high | **AutoConfirm** → `APP_DEBUG=0` in `.env.local` (other lines preserved); *pending* until the next boot proves it; rollback available |
| `server.php_version` | Reports the running PHP version. Informational; only flags a version below the minimum required by the bundle and Contao. | informational to medium | Manual – upgrading PHP is a person's decision; the exact steps are shown |
| `system.php_runtime` | PHP runtime with real security impact: `allow_url_include` on → high (RFI); production + `display_errors` on → high; `expose_php` on → low (version disclosure). | up to high | **AutoConfirm** → `display_errors` / `display_startup_errors` via the project-local `.user.ini` and removal of the `X-Powered-By` header; *pending* until the next scan (PHP re-reads `.user.ini` only every `user_ini.cache_ttl` seconds); `allow_url_include` is server-level and stays guided; rollback available |
| `system.session_cookies` | Session-cookie hardening from the live `php.ini`: `cookie_httponly` off → medium; `cookie_secure` off on HTTPS → medium; `cookie_samesite` none/unset → low. No HTTPS request → "secure" reported as context. | up to medium | **AutoConfirm** → session-cookie flags via the project-local `.user.ini` (`Secure` only on HTTPS); *pending* until the next scan; rollback available |
| `system.trusted_proxies` | Trusted-proxy configuration. A catch-all range (`0.0.0.0/0`, `::/0`, `*`) lets any client spoof the source IP and scheme through `X-Forwarded-*`. Wording: "review recommended". | up to medium | Assisted → the exact currently-trusted ranges and an example; which addresses to trust depends on the network in front of the site |

### File security

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `files.sensitive_exposure` | Sensitive files below the document root (environment files, private keys, database dumps, backups, VCS metadata, the Composer manifest). Where reachable, it also records whether the file is actually downloadable over HTTP – a confirmed reachable secret is Critical. | up to critical | **AutoConfirm** → moves exposed files into the non-public quarantine area (reversible); deleting is a separate, explicitly confirmed per-file action and never part of Fix all |
| `files.suspicious` | Suspicious files in writable upload/content areas: server-executable scripts, double extensions (`image.jpg.php`), unexpected `.htaccess`, hidden executables, image files with PHP in the first bytes. Cautious wording ("suspicious", never "malware"). | up to high | **AutoConfirm** → moves suspicious / disguised uploads into quarantine without opening or executing them (reversible); deleting is a separate explicit action |
| `files.permissions` | World-writable files inside the scan scope – worst for application code or configuration. Hosting-aware: an ambiguous permission is reported as "review recommended". | up to high | **AutoConfirm** → clears only the world-write bit on exactly the named files (never a tree); previous modes restorable |
| `files.integrity` | Compares the current application files against the recorded integrity baseline. Informational until a baseline is established from the Files area; after that, any added / changed / removed application file is a finding. Factual wording, no attribution. | up to high | **Assisted** → what changed, quarantine an *added* file, baseline update as a separate decision; never a "fix" (no trusted copy exists, acceptance would hide an intrusion) |

### User security

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `users.admin_hygiene` | Administrator-account hygiene from real `tl_user` data: too many administrators, administrators not seen for months, disabled accounts still holding administrator status, administrator usernames repeatedly targeted by failed logins. Never overlaps the 2FA verdict. | up to medium | Assisted → deep link to each flagged account in Contao (`do=user`); no privilege is ever changed for you |
| `users.privileged_groups` | Backend groups with broad administrative access (account management, system settings, template/theme editing) that have members. Wording: "review recommended". | up to medium | Assisted → deep link to each flagged group in Contao (`do=user_group`); no permission is ever removed for you |
| `users.inventory` | Reports the backend user inventory: total, active, disabled, administrators. Informational only. | informational | None |

### Monitoring

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `suite.hardening` | The suite's own baseline: security-event retention of at least 30 days (a shorter window loses the trail of a slow attack) and the monitoring, login-event recording, file scan, file integrity and advisory checks switched on (a feature that is off is "disabled", not "clean"). Active Protection is deliberately not part of it. | low | **AutoSafe** → restores the suite baseline through the central settings service; consequence-free and fully reversible; never touches Active Protection |

## Verification and rollback

- Every fix runs through **preview → apply → verify → rescan → resolve**. **A write is never proof.**
  A handler either proves the fix itself (re-fetching the live response, reading the files back,
  a fresh `composer audit`) or the check behind the finding is re-run. A finding is only resolved
  once the check no longer fires.
- Where a change is written and read back correctly but only takes effect later (`.user.ini`
  is re-read every `user_ini.cache_ttl` seconds; `.env.local` is read at boot), the finding moves to
  **remediation pending** – not resolved. The next scan resolves it, or reopens it after 24 hours
  if the effect never arrived.
- A failed or unverified fix keeps the finding open, keeps a short error context and records a
  security event; it never aborts the unrelated fixes of a bulk run, and no stack trace or secret
  reaches the UI.
- **Rollback** is offered only where the suite owns the previous state:
  - CSP – the exact previous native `tl_page` policy and editor configuration; the original
    pre-suite state stays in `tl_secsuite_csp_backup`.
  - HTTP headers – the previous header configuration per root.
  - Suite settings – every previous value.
  - Project-local PHP configuration (`.user.ini`) and `.env.local` – the previous content (or
    "did not exist").
  - Quarantined files – moved back; file modes – the recorded previous modes.
  - Composer – the backed-up `composer.json` / `composer.lock` and a `composer install`.
  - "Use SSL" – the previous flag per root.
- Guided and manual remediations have no rollback (the change is outside the suite's ownership),
  and the integrity-repair `composer install` is not advertised as reversible.
- The `payload` snapshot in the remediation history (`tl_secsuite_remediation`) holds the previous
  state and **never** secrets.
- Ignore, accept risk, change severity, disable a check, update the integrity baseline and mark
  resolved by hand are status decisions, not remediation: they never change the underlying
  condition and are never counted as a fix.

## Remediation coverage

27 checks: 1 `AutoSafe`, 14 `AutoConfirm`, 7 `Assisted`, 4 `Manual`, 1 `None`. A test enumerates
every registered check and fails when a check is added without an explicit remediation decision,
when an "automatic" class has no handler that supports it, or when an assisted / manual check has
no concrete guidance.
