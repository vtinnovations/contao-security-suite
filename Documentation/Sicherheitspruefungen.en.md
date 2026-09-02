# Security checks

<p><a href="Sicherheitspruefungen.md">Deutsche Fassung (primär)</a> · <strong>English (alternate)</strong> · <a href="../README.en.md">← README</a></p>

This document describes the 26 security checks of the Contao Security Suite: what each check
detects, which security domain it belongs to, how the result feeds the score, and the path by
which the problem can be remediated.

## Core principles

- Every check evaluates **local** Contao and application state only. The exception is the
  explicitly named live checks (effective HTTP headers, public reachability of sensitive files),
  which send HTTP requests to this installation's **own** website.
- Every check runs in isolation. If a check throws, that is recorded as "check could not run" –
  **never** scored as "secure" or "insecure".
- "Data unavailable" (e.g. `composer audit` could not reach the advisory service) is always
  distinguished from "no problems found". A positive result is only reported when the underlying
  collection actually ran.
- The stable check key (`checkKey`) is also the finding key and never changes after release.

## Security score

The score is aggregated per domain from the results of the implemented checks and combined into
an overall value of 0–100. It explicitly reflects only the checks implemented so far, not full
coverage. Domains without a dedicated check (currently **SSL/TLS**) appear in the breakdown as
"—".

| Domain | Dashboard label | Checks | Linked area |
| ------ | --------------- | ------ | ----------- |
| `contao_core` | Contao core | 1 | System |
| `extensions` | Extensions | 3 | Extensions |
| `authentication` | Authentication | 2 | Login Security |
| `http_headers` | HTTP headers | 4 | HTTP Headers |
| `csp` | CSP | 3 | CSP |
| `server_configuration` | Server configuration | 5 | System |
| `file_security` | File security | 4 | Files |
| `user_security` | User security | 3 | Users & Access |
| `ssl_tls` | SSL/TLS | 0 | HTTP Headers |
| `monitoring` | Monitoring | 1 | Events |

## Remediation classes

| Class | Meaning | Automatic in bulk Fix? |
| ----- | ------- | ---------------------- |
| `AutoSafe` | consequence-free correction, no confirmation | yes |
| `AutoConfirm` | automatic correction with a possible behaviour change, one confirmation dialog | yes |
| `Assisted` | guided: direct link into the responsible Contao area plus exact steps | no |
| `Manual` | precise instructions; the environment does not permit automation | no |
| `None` | informational only, not a defect | no |

## Check reference

### Contao core

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `contao.version` | Reports the installed Contao version. Informational – no comparison against an advisory source yet. | informational | Manual (instructions) |

### Extensions

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `extensions.known_vulnerabilities` | Known vulnerabilities in installed dependencies via `composer audit` (Packagist / FriendsOfPHP / GitHub advisory data). No "healthy" when the audit could not run. | up to high | Assisted → Extensions area, exact `composer require` command |
| `extensions.abandoned` | Installed packages Composer marks as abandoned, with a suggested replacement where available. | low / informational | Assisted → Extensions area; no automatic `composer update` |
| `extensions.composer_integrity` | Consistency of local Composer metadata: `composer.json` valid, `composer.lock` present, installed metadata present, lock in sync with the installation. Read-only. | up to medium | Assisted (instructions) |

### Authentication

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `authentication.backend_2fa` | 2FA coverage of active backend users from `tl_user` plus Contao's global backend enforcement. Active administrator without 2FA → high; only non-admins without 2FA → medium. | up to high | **Assisted (exception)** → `Configure 2FA` in Contao's user administration; never in the bulk Fix, resolves itself on the next scan |
| `authentication.request_token` | Verifies that Contao's request-token (CSRF) protection is wired up and can issue a token. Regression guard. | up to high | Manual (instructions) |

### HTTP headers

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `headers.security_headers` | Recommended security headers (`X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`) against each website root's live response. An unreachable host → "not observed", never a failure. | up to medium | **AutoConfirm** → `kernel.response` listener per root, verified by a live probe, rollback available |
| `headers.conflicts` | Duplicate or contradictory security headers on the live response (a second CSP/HSTS header, an overridden `X-Frame-Options`, a permissive CORS combination, a legacy `X-XSS-Protection` filter). Usually from the web server / proxy / CDN. | up to medium | Assisted → HTTP Headers area; no blind web-server changes |
| `headers.hsts` | HSTS state from Contao's own configuration (`contao.security.hsts`). Reported only; HSTS is never changed here. | up to medium | Assisted → HTTP Headers area |
| `headers.https_context` | HTTPS posture from two local signals: the scheme of the current backend request and `useSSL` per website root. No connection, no certificate check. | up to medium | Manual (instructions) |

### CSP

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `csp.configuration` | CSP state per website root from the native `tl_page` fields: whether CSP is enabled and enforced on every root. | up to medium | **AutoConfirm** → safe CSP baseline through the existing suite architecture; enforced, reporting/logging off; backup/rollback available; guided where a non-suite policy already exists |
| `csp.policy_quality` | The content of each enabled root's policy: invalid syntax, a bare wildcard source, `'unsafe-eval'`, non-deliberate `'unsafe-inline'`, an over-broad `frame-src`/`script-src`, the reporting/logging state on a suite-managed root. | up to medium | **AutoConfirm** → reporting/logging off, policy tightened; rollback via CSP backup |
| `csp.inline_styles` | How each suite-managed root treats inline styles (granular `style-src-attr` vs. broad `style-src 'unsafe-inline'`). Score reduction is proportional and explainable. | informational to medium | Assisted → CSP area |

### Server configuration

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `server.app_debug` | Application environment and debug mode: production + debug on → high (stack traces, paths, configuration disclosed). Non-production → informational as a dev/staging copy. | up to high | Manual → `.env.local` |
| `server.php_version` | Reports the running PHP version. Informational; only flags a version below the minimum required by the bundle and Contao. | informational to medium | Manual (instructions) |
| `system.php_runtime` | PHP runtime with real security impact: `allow_url_include` on → high (RFI); production + `display_errors` on → high; `expose_php` on → low (version disclosure). | up to high | Manual – `expose_php` is `PHP_INI_SYSTEM` and cannot be changed from the application; the area states the server-side change |
| `system.session_cookies` | Session-cookie hardening from the live `php.ini`: `cookie_httponly` off → medium; `cookie_secure` off on HTTPS → medium; `cookie_samesite` none/unset → low. No HTTPS request → "secure" reported as context. | up to medium | Manual → `framework.yaml` |
| `system.trusted_proxies` | Trusted-proxy configuration. A catch-all range (`0.0.0.0/0`, `::/0`, `*`) lets any client spoof the source IP and scheme through `X-Forwarded-*`. Wording: "review recommended". | up to medium | Manual (instructions) |

### File security

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `files.sensitive_exposure` | Sensitive files below the document root (environment files, private keys, database dumps, backups, VCS metadata, the Composer manifest). Where reachable, it also records whether the file is actually downloadable over HTTP – a confirmed reachable secret is Critical. | up to critical | Manual → Files area; **never deletes** unknown files, guided steps (move / deny public access) |
| `files.suspicious` | Suspicious files in writable upload/content areas: server-executable scripts, double extensions (`image.jpg.php`), unexpected `.htaccess`, hidden executables, image files with PHP in the first bytes. Cautious wording ("suspicious", never "malware"). | up to high | Manual → Files area (instructions) |
| `files.permissions` | World-writable files inside the scan scope – worst for application code or configuration. Hosting-aware: an ambiguous permission is reported as "review recommended". | up to high | Assisted → Files area (instructions) |
| `files.integrity` | Compares the current application files against the recorded integrity baseline. Informational until a baseline is established from the Files area; after that, any added / changed / removed application file is a finding. Factual wording, no attribution. | up to high | Manual → Files area (review / re-baseline) |

### User security

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `users.admin_hygiene` | Administrator-account hygiene from real `tl_user` data: too many administrators, administrators not seen for months, disabled accounts still holding administrator status, administrator usernames repeatedly targeted by failed logins. Never overlaps the 2FA verdict. | up to medium | Assisted → Contao user administration (`do=user`) |
| `users.privileged_groups` | Backend groups with broad administrative access (account management, system settings, template/theme editing) that have members. Wording: "review recommended". | up to medium | Assisted → Contao group administration (`do=user_group`) |
| `users.inventory` | Reports the backend user inventory: total, active, disabled, administrators. Informational only. | informational | None |

### Monitoring

| Check key | Detects | Severity | Remediation |
| --------- | ------- | -------- | ----------- |
| `suite.hardening` | Security-event retention must be long enough to investigate an incident after the fact. Too short a window means the trail of a slow-burn attack is gone before anyone looks. | medium | **AutoSafe** → raises the suite-owned retention setting; consequence-free and fully reversible |

## Verification and rollback

- Every fix runs through **preview → apply → verify → rescan → resolve**. Verification re-runs
  exactly the affected check. A finding is only considered fixed when its check stops firing.
- **Rollback** is possible for the changes the suite owns:
  - CSP – previous native `tl_page` state from `tl_secsuite_csp_backup`.
  - Suite-owned HTTP headers – previous header configuration.
  - Suite settings – previous setting value.
- For guided and manual remediations there is no suite rollback, since the change is outside the
  suite's ownership.
- The `payload` snapshot in the remediation history (`tl_secsuite_remediation`) holds the
  previous state and **never** secrets.
