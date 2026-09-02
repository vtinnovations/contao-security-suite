<p align="center">
  <img src="logo.svg" alt="Contao Security Suite" width="96" height="96">
</p>

<h1 align="center">Contao Security Suite</h1>

<p align="center">Contao-native security monitoring, auditing and hardening with a modern backend security console.</p>

<p align="center">
  <img src="https://img.shields.io/badge/PHP-%5E8.1-777BB4?logo=php&logoColor=white" alt="PHP ^8.1">
  <img src="https://img.shields.io/badge/Contao-%5E5.3-F47C00?logo=contao&logoColor=white" alt="Contao ^5.3">
  <img src="https://img.shields.io/badge/licence-proprietary-blue" alt="Proprietary licence">
</p>

<p align="center"><a href="README.md">Deutsche Fassung (primär)</a> · <strong>English (alternate)</strong></p>

---

## Project overview

The Contao Security Suite is a Contao bundle that provides a backend security console for a Contao
installation. It answers two questions at once:

1. **Security posture** – is this installation configured safely?
2. **Security activity** – has anything suspicious happened?

To do that it runs a set of local security checks, derives a security score from them, manages
findings across their whole lifecycle, records security events, analyses backend login activity,
and – in the Pro edition – offers guided one-click remediation for the problems that can be
corrected automatically and safely.

| Property | Value |
| -------- | ----- |
| Package | `vtinnovations/contao-security-suite` |
| Type | `contao-bundle` |
| Namespace | `Vtinnovations\ContaoSecuritySuite` |
| Licence model | proprietary, Free / Pro (V‑T.ONE) |
| Website | <https://www.v-t.one> |

## Current implementation status

All twelve areas of the suite are implemented as real, working modules. The security score, the
findings, the events, the login analysis and the dashboard tiles are produced from data that is
actually collected – not from sample data. The analysis engine is active in the Free **and** the
Pro edition; licensing unlocks access to the areas other than the dashboard and every
state-changing action, not the analysis itself.

The repository carries version `dev-main` and is not tagged. It is installed as a Git or path
repository, or through the Contao Manager from the V‑T.ONE package channel.

## Supported versions

| Component | Requirement |
| --------- | ----------- |
| PHP | `^8.1` |
| Contao | `^5.3` (`contao/core-bundle`) |
| Symfony | `^6.4 \|\| ^7.0` (dictated by Contao) |
| Doctrine DBAL | `^3.6 \|\| ^4.0` |
| Two-factor authentication | `scheb/2fa-bundle` `^6 \|\| ^7 \|\| ^8` |
| Database | the MySQL/MariaDB connection Contao already uses |

## System requirements

- A working Contao 5.3 installation with database access.
- Composer for installing and updating the bundle.
- Write access to the Contao project directory `var/` – in particular
  `var/contao_security_suite/`, where the signed licence record is stored outside the public
  web root.
- For scheduled scans: a configured Contao cron (`contao:cron`, via system cron or web cron).
- For extension vulnerability checks: the `composer` command must be executable on the server
  (the suite calls `composer audit` in a subprocess).
- Optionally a Symfony HTTP client. Without it the suite keeps working; licence operations that
  contact the vendor then report "service unavailable" without changing the stored state.

## Installation

```bash
composer require vtinnovations/contao-security-suite
```

Then update the database and clear the cache:

```bash
vendor/bin/contao-console contao:migrate
vendor/bin/contao-console cache:clear
```

With the **Contao Manager** the package is added like any other bundle; the manager runs the
migration and cache clear itself. The backend assets (CSS/JS) are copied to
`public/bundles/vtinnovationscontaosecuritysuite/` during package installation.

No `config/config.yaml` entries, no manual bundle registration and no changes to `.htaccess` or
the server configuration are required. Bundle and route registration is handled by the bundled
Contao Manager plugin.

## Backend access and permissions

The suite is reached through a **single entry point**: **Settings → Security Suite** in the left
backend navigation (Contao core "System" group). That entry opens the Security Dashboard. Every
other area is navigated through the horizontal tab bar inside each page; those areas are hidden
from the left navigation but registered as individual backend modules and permission-checked
individually by Contao.

- **Administrators** can access all areas.
- **Non-administrators** need the corresponding backend module permissions
  (`security_suite_dashboard`, `security_suite_issues`, …), granted in the user group. In
  addition, the edition (see below) decides whether a Pro area can be opened at all.
- Every state-changing action is reachable by `POST` only, in the backend scope, with Contao
  request-token validation and a repeated server-side permission check.

## Editions: Free and Pro

The licence is **not** entered in the suite's own Settings area, but in the normal Contao backend
under **Settings → "V‑T.ONE Licence management"**. That section is the shared licence management
for all V‑T.ONE products; the Contao Security Suite adds its own field there without altering the
fields of other V‑T.ONE packages.

| Edition | Requirement | Available |
| ------- | ----------- | --------- |
| **Free** | no valid Pro licence (or a signed Free licence) | The Security Dashboard and the whole analysis behind it: audit scan, score, findings summary, event and login overview on the dashboard, `security-suite:scan` and the retention crons. |
| **Pro** | a valid signed Pro record (or an unexpired trial), bound to a domain configured here | All areas, all detail views, Events, Login Security, CSP, HTTP Headers, Users & Access, Files, Extensions, System, Reports, Settings, plus all remediation (individual Fix, section "Fix all issues", dashboard "Fix all issues", rollback). |

Licence evaluation is local and makes no network call. If evaluation fails for any reason the
result is **Free** – a licence problem never takes away an administrator's view of the security
posture and never leaves a broken backend. When the licence is removed or expires, all stored
findings, events, scans, baselines, configuration and history are preserved.

Details – licence states, activation, refresh, removal and the full entitlement matrix – are in
[`Documentation/Lizenzierung.en.md`](Documentation/Lizenzierung.en.md).

## Navigation areas

Order as shown in the suite's tab bar:

| # | Area | Purpose | Edition |
| - | ---- | ------- | ------- |
| 1 | **Dashboard** | Security score with a per-domain breakdown, key indicators, activity chart, findings by severity, prioritised issues, login/attack analytics, combined timeline, security-control status, CSP preview, scan status, 30-day score trend. | Free and Pro |
| 2 | **Security Issues** | Prioritised findings list with a full lifecycle (open, resolved, remediation pending, ignored, risk accepted), history, filters, search, individual Fix and "Fix all issues". | Pro only |
| 3 | **Events** | Recorded security-event telemetry (backend login activity, scan lifecycle, finding transitions) with pagination and CSV export of the filtered view. | Pro only |
| 4 | **Login Security** | Analysis of backend authentication: successful and suspicious sign-ins, targeted accounts, source IP addresses, trend. Observation only. | Pro only |
| 5 | **CSP** | A usable configuration layer over the native Content Security Policy per Contao website root. | Pro only |
| 6 | **HTTP Headers** | Configuration of application-level security headers per website root, live check of the actual response, conflict analysis, HSTS status. | Pro only |
| 7 | **Users & Access** | Read-only audit of backend accounts, groups, permissions and 2FA coverage. | Pro only |
| 8 | **Files** | Bounded filesystem scan, file-integrity baseline, check for publicly reachable sensitive files, suspicious files and filesystem permissions. | Pro only |
| 9 | **Extensions** | Composer inventory, `composer audit`, known vulnerabilities, abandoned packages, Composer integrity. | Pro only |
| 10 | **System** | Read-only audit of Contao, server and environment security configuration (PHP runtime, session cookies, trusted proxies, debug mode, PHP version, Contao version). | Pro only |
| 11 | **Reports** | Five report types from persisted data, export as CSV (formula-injection-safe) and as a print-friendly HTML page. | Pro only |
| 12 | **Settings** | The suite's central typed configuration store with a validation schema and a change log. | Pro only |

### Verified module features

- **Dashboard** – renders only from persisted scan, finding and event data; charts are produced
  as inline SVG from geometry computed in PHP (no chart library, no CDN, no frontend framework).
  The view range ("24h / 7 days / 30 days") and the website selection for multiple roots are
  evaluated server-side.
- **Security Issues** – every open finding gets an action according to its remediation class:
  `Fix issue` (automatic), `Configure 2FA` (link to Contao's user administration) or a guided
  hint with a direct link. Manual decisions (ignore, accept risk, reopen) are pure status
  transitions and never replace a real fix.
- **Events** – repeated identical failure signatures (same type, outcome, username, IP) inside a
  rolling one-hour window increment a counter on one row instead of inserting new rows; this
  caps row growth under sustained load.
- **Login Security** – the detection thresholds (time window, minimum attempts per username and
  per IP, distributed attacks, password spraying, success after failures) are configurable in
  Settings.
- **CSP** – the presets and custom rules chosen by the administrator are compiled into a policy,
  validated against Contao's own CSP parser and written into the native `tl_page.csp` field
  (enforced; `cspReportOnly` and `cspReportLog` stay off). Before every change the previous
  native state is captured in `tl_secsuite_csp_backup`. Nonces for inline scripts stay entirely
  Contao-native.
- **HTTP Headers** – the configured headers are set through a `kernel.response` listener (never
  through `.htaccess`) and only when they are not already present on the response – a header set
  by the web server, a proxy or another bundle is left untouched. HSTS deliberately stays with
  Contao's own `contao.security.hsts` settings.
- **Users & Access** – never changes an account or Contao authentication; every action link
  points at Contao's own user or group administration.
- **Files** – the scan scope is bounded (`public/`, `config/`, `templates/`, the project
  manifest files and the bundle source) and can be extended or narrowed in Settings. The
  integrity baseline (`tl_secsuite_file_baseline`) stores a SHA-256 hash, size and modification
  time – **never file contents**. Establishing or updating the baseline is a deliberate,
  confirmed backend action recorded as an event; a scan never overwrites the baseline on its
  own.
- **Extensions** – "advisory data unavailable" is clearly distinguished from "no
  vulnerabilities". The network use of `composer audit` and the inclusion of transitive
  dependencies can be disabled in Settings.
- **System** – read-only. For values that cannot be changed from the application (e.g.
  `expose_php`, a `PHP_INI_SYSTEM` setting) the area states the exact server-side change and
  claims no success until the runtime confirms the change on the next scan.
- **Reports** – every export is recorded as a security event; CSV output is protected against
  formula injection; the print view contains no secrets.
- **Settings** – every key is declared centrally in a schema and typed; a value outside its
  bounds is rejected. Security-relevant changes are logged in `tl_secsuite_setting_log` (values
  as short strings, never secrets). A missing key means "coded default", so a fresh install
  behaves as before.

## Security checks and score

The suite registers **26 independent security checks** across nine security domains. Each check
evaluates local Contao/application state only, runs in isolation (one failing check does not stop
the rest) and returns a single result. The score is aggregated per domain and combined into an
overall value of 0–100 that explicitly reflects only the checks implemented so far.

| Domain | Checks |
| ------ | ------ |
| Contao core | 1 |
| Extensions | 3 |
| Authentication | 2 |
| HTTP headers | 4 |
| CSP | 3 |
| Server configuration | 5 |
| File security | 4 |
| User security | 3 |
| Monitoring | 1 |

The full reference of all 26 checks – detected condition, security domain, remediation class,
verification and rollback – is in
[`Documentation/Sicherheitspruefungen.en.md`](Documentation/Sicherheitspruefungen.en.md).

### Triggering a scan

| Route | Description |
| ----- | ----------- |
| Backend | The **"Run audit scan"** button on the dashboard (`POST`, request token, repeated permission check). |
| Command line | `vendor/bin/contao-console security-suite:scan` |
| Cron | A Contao cron job, when scheduled scans are enabled in Settings and the configured frequency matches the fired interval. |

A scan **only reads** configuration and records findings. It changes nothing on the site.

## Remediation (Pro)

Each remediation class and its path:

| Class | Meaning | Confirmation |
| ----- | ------- | ------------ |
| `AutoSafe` | consequence-free correction (e.g. hardening the suite settings) | none |
| `AutoConfirm` | automatic correction with a possible behaviour change (security headers, CSP baseline, CSP reporting) | one confirmation dialog |
| `Assisted` | guided: direct link into the responsible Contao area plus exact steps | – |
| `Manual` | precise instructions; the environment does not permit automation | – |
| `None` | not a defect in the strict sense (informational only) | – |

Currently automatically fixable: `suite.hardening`, `headers.security_headers`,
`csp.configuration` and `csp.policy_quality`. Everything else is deliberately guided or manual
for safety reasons (no blind changes to web-server configuration, no deletion of unknown files,
no unrestricted `composer update`).

- **Individual Fix** – a button per open finding.
- **Section "Fix all issues"** – at the top of every area that owns findings: "N open issues /
  M fixable / [Fix all issues]".
- **"Fix all issues" on the Security Issues page** – uses the same dialog and endpoint.
- **Global "Fix all issues" on the dashboard** – runs every available remediation across the
  whole suite.
- Before any bulk remediation a **custom, styled confirmation dialog** appears (a native
  `<dialog>` element with a focus trap, ESC to close and focus return). The browser-native
  `confirm()` dialog is not used.
- **2FA is the explicit exception.** The suite creates no 2FA secret, changes no account and
  marks nothing resolved. It provides the `Configure 2FA` link into Contao's user configuration;
  the finding resolves itself on the next scan once Contao reports 2FA as active. The global
  "Fix all issues" skips 2FA and reports it as "manual action required".
- Every fix runs through **preview → apply → verify → rescan → resolve**. A finding is only
  considered fixed when its check stops firing. A failure in a bulk run does not stop the rest.
- **Rollback** is possible where the suite owns the configuration change (CSP, suite-owned
  headers, suite settings). The history is in `tl_secsuite_remediation`; the `payload` snapshot
  holds the previous state and never secrets.
- The score is recomputed from the actual check results after remediation, not incremented
  directly.

## Command-line commands

```bash
# Run the audit checks and record the result (read-only)
vendor/bin/contao-console security-suite:scan
#   Exit code 0 = clean, 1 = medium findings or check errors,
#   2 = high findings, 3 = critical findings, 4 = the scan itself failed

# Apply the configured retention windows to events, scans and resolved findings
vendor/bin/contao-console security-suite:purge-events
vendor/bin/contao-console security-suite:purge-events --days 30
vendor/bin/contao-console security-suite:purge-events --dry-run
```

Both commands are available in the Free and the Pro edition, since they serve the analysis and
the data maintenance for the Free dashboard. There is no CLI path for state-changing actions
(remediation, configuration, export).

## Scheduled tasks (cron)

| Cron job | Interval | Effect |
| -------- | -------- | ------ |
| Retention | daily | Applies the configured retention windows; removes only rows older than the (bounded) windows. |
| Scheduled scan | every interval Contao supports | Runs a scan only when Settings enable scheduled scans **and** the configured frequency matches the fired interval. |

Both require a running Contao cron (`contao:cron`). If the cron is not triggered on the server,
nothing runs – and the Settings area says so openly and points to the direct
`security-suite:scan` command.

## Runtime directories

| Path | Contents |
| ---- | -------- |
| `var/contao_security_suite/` | The signed licence record and its notes. Outside the public web root. Must be writable. |
| `public/bundles/vtinnovationscontaosecuritysuite/` | Backend assets (CSS/JS) copied during package installation. |
| Database | 12 tables prefixed `tl_secsuite_` plus one field in `tl_settings`. The schema is managed by `contao:migrate`. |

### Database tables

`tl_secsuite_scan`, `tl_secsuite_finding`, `tl_secsuite_finding_history`, `tl_secsuite_event`,
`tl_secsuite_remediation`, `tl_secsuite_snapshot`, `tl_secsuite_csp_config`,
`tl_secsuite_csp_backup`, `tl_secsuite_header_config`, `tl_secsuite_file_baseline`,
`tl_secsuite_setting`, `tl_secsuite_setting_log`. All are pure storage tables (not BE_MOD
tables, never edited by hand).

## External communication

The analysis engine itself calls no external services. External communication happens only in
these clearly bounded cases:

- **Licence activation and "Update Licence"** – defined operations, triggered by an
  administrator in the Contao Settings area, directed at the trusted V‑T.ONE HTTPS service. The
  browser never talks to the vendor directly.
- **Vendor-initiated licence delivery** – a single non-backend endpoint through which the vendor
  delivers a complete signed licence package. The endpoint is reachable anonymously
  (server-to-server) and authenticated cryptographically only.
- **`composer audit`** – called as a subprocess during the extension vulnerability check and may
  contact the Composer advisory service. Can be disabled in Settings (`advisory_network_enabled`).
- **Live checks** (effective HTTP headers, public reachability of sensitive files) – send HTTP
  requests to this installation's **own** website, only during a scan or a manual action.
  Results are cached in `tl_secsuite_snapshot`.

## Logging

The suite logs through its own Monolog channel `contao_security_suite` (when Monolog is
available). No secrets appear in events, the remediation history or logs: the licence key is
never returned (only its last characters are shown), header/CSP snapshots hold configuration
values but no credentials, and setting values are kept as short strings. IP addresses can be
masked through the `privacy_mask_ips` setting; reports can mask usernames and exclude IP
addresses.

## Security model

Verified controls:

- **Access control** – every area is an individually permission-checked Contao backend module.
- **Server-side entitlement enforcement** – every Pro capability is checked at its own boundary
  (backend module, `POST` controller, remediation coordinator, CLI). Removing any single check
  does not open the rest.
- **Authenticated requests** – every state-changing action is `POST`-only, in the backend scope,
  with the Contao request token; no `GET` path changes state.
- **Fail-safe** – a licence problem resolves to "Free", never a broken backend.
- **Private storage** – the licence record is under `var/`, outside the web root.
- **Integrity and authenticity checks** – exchanged licence data is signed and integrity-
  protected in transit; a package that cannot be verified is discarded and the installed state
  is left unchanged.
- **Safe failure behaviour** – the CSP writer never writes an invalid policy; the `tl_page`
  write, the backup and the configuration update run in one transaction; the baseline is never
  overwritten by a scan.
- **Redacted logging** – see above.

Distinguish:

- **Guaranteed behaviour** – established by code (e.g. "a scan changes nothing", "`POST` + token
  for every action", "an invalid CSP is never written").
- **Conditional behaviour** – depends on the environment (e.g. scheduled scans need a running
  Contao cron; `composer audit` needs an executable `composer`).
- **Best-effort** – e.g. invalidating the page cache tag after a CSP change.
- **Known limitations** – see below.

The suite makes **no** claim that a licence or security system cannot be bypassed.

## Deployment and cache

After every update of the bundle:

```bash
vendor/bin/contao-console contao:migrate
vendor/bin/contao-console cache:clear
```

With the Contao Manager both steps run automatically. No separate build step for the backend
assets is needed; they are copied to `public/bundles/` during package installation.

## Tests

```bash
composer test           # unit and integration suites
composer test:unit
composer test:integration
composer lint            # PHP syntax, configuration and Twig checks
composer security        # composer validate --strict and composer audit
```

The test suites are defined in `phpunit.xml.dist` (`unit` and `integration`).

## Troubleshooting

| Symptom | Cause and fix |
| ------- | ------------- |
| "Security Suite" does not appear in the navigation | Run the migration and clear the cache; make sure the user has the permission for the `security_suite_dashboard` module. |
| All areas except the dashboard are locked | The installation runs as Free. Activate a Pro licence under Settings → "V‑T.ONE Licence management". |
| "No domain is configured for this installation" | Set a domain on the root page in the site structure and activate the licence again. |
| The Extensions area reports "advisory data unavailable" | `composer` is not executable on the server or the call could not complete. This is explicitly not the same as "no vulnerabilities". |
| Scheduled scans do not run | No Contao cron is configured. Set up `contao:cron` via system cron or call `security-suite:scan` directly. |
| "The licence was verified but could not be saved" | `var/contao_security_suite/` is not writable. |
| The CSP/Headers area shows no website roots | No root page with a domain is configured. |

## Actual known limitations

- The SSL/TLS domain in the score breakdown is marked "—" because no dedicated check is mapped
  to it yet; HSTS and the HTTPS context are covered in the HTTP headers domain.
- `contao.version` and `server.php_version` report the installed versions but do not yet compare
  them against a maintained advisory source; the summary says so openly.
- `headers.https_context` evaluates configuration but does not yet perform a full response scan.
- `expose_php` (`PHP_INI_SYSTEM`) cannot be changed from the application; the System area states
  the server-side change and claims no success without runtime confirmation.
- Remediation for sensitive files, vulnerable and abandoned packages and header conflicts is
  deliberately guided (direct link plus exact steps), not automated.
- Login Security is observation only: it blocks, disables and enforces nothing.
- Scheduled scans depend on a running Contao cron.

## Licence and copyright

Proprietary. © V&T Innovations Team. See <https://www.v-t.one>.

This software is not open source. Using the Pro feature set requires a valid licence bound to the
installation domain.

## Further documentation

- [`README.md`](README.md) – German version of this document (the canonical primary README).
- [`Documentation/Sicherheitspruefungen.en.md`](Documentation/Sicherheitspruefungen.en.md) – the full
  reference of the 26 security checks.
- [`Documentation/Lizenzierung.en.md`](Documentation/Lizenzierung.en.md) – editions, licence states,
  activation and the entitlement matrix.
- [`Documentation/Konfiguration.en.md`](Documentation/Konfiguration.en.md) – all settings,
  retention, scheduled scans, the CSP and header workflow.
