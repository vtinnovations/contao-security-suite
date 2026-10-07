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
and – in the Pro edition – corrects what it can safely correct itself: one-click remediation with
preview, verification and rollback, automatic IP blocking for the backend login (Active
Protection) and quarantine of exposed or suspicious files, plus Stage 2 malicious-path detection,
source reputation, selected frontend throttling, upload prevention and deduplicated notifications.
Stage 3 adds an adaptive local login challenge, security-aware backend sessions and an emergency
trusted-network backend lockdown.
Stage 4 adds optional external enforcement (Cloudflare), Fail2ban-compatible signals, cached threat
intelligence, sensitive-path hardening, bounded TLS/certificate checks and safe incident evidence
exports. These features do not replace a server or network firewall.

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

- A working Contao installation (`^5.3`; the licence panel in Contao → Settings is verified against the
  Contao 5.7.12 sources, the test-suite runs on that release; 5.3 is covered by the declared constraint but not
  re-run here) with database access.
- Composer for installing and updating the bundle.
- Write access to the Contao project directory `var/` – in particular
  `var/contao_security_suite/`, where the suite keeps private runtime data outside the public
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

**A signed, valid licence is required for every edition.** No licence is *not* Free: an unlicensed
installation can open the dashboard (which says a licence is required) but runs no audit scan – not from
the dashboard, not from the command line (exit code 5), not on a schedule – and has no Pro area. Stored
findings, events and history are kept.

| Edition | Requirement | Available |
| ------- | ----------- | --------- |
| **Unlicensed** | no valid signed licence | The dashboard opens with a "licence required" notice and shows what was recorded earlier. No new scan, no remediation, no Pro area. |
| **Free** | a valid signed Free licence (or a lapsed Pro licence that explicitly continues to permit the Free feature set) | The Security Dashboard and the whole analysis behind it: audit scan, score, findings summary, event and login overview on the dashboard, `security-suite:scan` and the retention crons. |
| **Pro** | a valid signed Pro record (or an unexpired trial), bound to a domain configured here | All areas, all detail views, Events, Login Security including **Active Protection** (automatic IP blocking, Attack Mode, trusted IPs/CIDRs), CSP, HTTP Headers, Users & Access, Files (including quarantine and delete), Extensions, System, Reports, Settings, plus all remediation (individual Fix, section "Fix all issues", dashboard "Fix all issues", rollback). The Free edition has the analysis and **no** remediation and **no** blocking. |

Licence evaluation is local and makes no network call. If evaluation fails for any reason nothing is
licensed (fail restrictive) – but a licence problem never breaks the backend and never takes away the
administrator's view of what was already recorded. When the licence is removed or expires, all stored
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
| 4 | **Login Security** | Analysis of backend authentication (successful and suspicious sign-ins, targeted accounts, source IP addresses, trend) **and Active Protection**: rate limiting, automatic temporary IP blocking, manual block / unblock, trusted IPs and CIDR ranges and Attack Mode. | Pro only |
| 5 | **CSP** | A usable configuration layer over the native Content Security Policy per Contao website root. | Pro only |
| 6 | **HTTP Headers** | Configuration of application-level security headers per website root, live check of the actual response, conflict analysis (with the exact header, observed values and likely source), HSTS. | Pro only |
| 7 | **Users & Access** | Audit of backend accounts, groups, permissions and 2FA coverage; the findings deep-link to the exact user or group. Read-only – it never changes an account. | Pro only |
| 8 | **Files** | Bounded filesystem scan, file-integrity baseline, publicly reachable sensitive files, suspicious files and permissions – with quarantine (reversible), delete (explicitly confirmed) and permission fixes. | Pro only |
| 9 | **Extensions** | Composer inventory, `composer audit`, known vulnerabilities, abandoned packages, Composer integrity. | Pro only |
| 10 | **System** | Audit of Contao, server and environment security configuration (PHP runtime, session cookies, trusted proxies, debug mode, PHP version, Contao version) with project-local fixes (`.user.ini`, `.env.local`) where the application can make them. | Pro only |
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
- **Active Protection (Pro)** – a decision engine in front of Contao's backend login. It reuses the
  recorded failed-login events (no second counting system) and acts on the **source IP** or the
  IP + username combination, never on a `tl_user` row: a username under attack raises severity, it
  never locks the account. A standing block – manual or automatic, exact IPv4/IPv6 or CIDR – is enforced on
  **every backend request**, the login form (`GET`) included, with `429` and a generic message. An explicit
  manual block is additionally enforced at application level on every Contao/PHP request: the website
  frontend and backend receive `403` or the existing backend-protection response; a web server can still
  serve a static file directly before PHP. Automatic detection can be switched off without lifting blocks
  set by hand.
  Precedence: a trusted source bypasses *automatic* blocks, an explicit *manual* block always wins (blocking
  a trusted source asks for a confirmation). Over-threshold sources are rate limited with `429` + `Retry-After` and,
  with automatic blocking on, blocked temporarily with an escalating duration (first, repeat,
  severe). Administrators can block, unblock and trust sources (exact IPs or CIDR ranges; a network
  block needs an extra confirmation) and switch **Attack Mode** on or off – stricter thresholds and
  longer blocks until it is switched off. Trusted sources bypass all automatic protection. While a
  source is blocked, repeated attempts only increment a counter on its block row. It is fail-safe:
  if the licence, the settings or the block table are unavailable the request is allowed. It never
  trusts an arbitrary IP, never lifts an attack block and never turns Attack Mode off on its own;
  Active Protection produces no findings, so remediation never switches it on or off. Blocks live in
  `tl_secsuite_ip_block`.
- **Distributed attack correlation (Pro)** – hostile backend failures and sensitive frontend observations are aggregated in shared database buckets across rotating IPv4/IPv6 sources, target accounts, canonical route families, /24 or /64 network signals and site-wide velocity. The default correlation window is 60 seconds and is configurable from Settings. This detects distributed brute force, password spraying and credential-attack-style route campaigns without disabling the targeted account; it remains application-level protection and does not claim universal botnet or firewall enforcement.
- **Stage 3: adaptive challenge and sessions (Pro)** – sources with elevated but not yet blocking
  risk receive a short-lived, session-bound local arithmetic challenge. It is not shown to normal
  administrators or trusted sources and is not a permanent IP trust grant. Successful backend
  sessions store only hashed session/browser characteristics, the IP, timestamps and an explainable
  risk signal. An IP change alone does not terminate a session; multiple signals create a
  “Suspicious session” event. Administrators can terminate other sessions. Pro **Backend Lockdown**
  prevents new backend authentication from untrusted networks while leaving existing sessions and
  the public frontend available. Attack Mode tightens adaptive checks but is distinct from Lockdown.
  Both are application-level controls and do not replace a firewall.
- **CSP** – the presets and custom rules chosen by the administrator are compiled into a policy,
  validated against Contao's own CSP parser and written into the native `tl_page.csp` field
  (enforced; `cspReportOnly` and `cspReportLog` stay off). Before every change the previous
  native state is captured in `tl_secsuite_csp_backup`. Nonces for inline scripts stay entirely
  Contao-native. "Apply to website root" enables Contao's own CSP on the root itself (`enableCsp`, `csp`,
  `cspReportOnly`, `cspReportLog` – no manual tick needed), writes exactly the policy that was previewed and
  re-reads the native row inside the transaction; a mismatch rolls everything back and no success is shown.
- **HTTP Headers** – the configured headers are set through a `kernel.response` listener (never
  through `.htaccess`) and only when they are not already present on the response – a header set
  by the web server, a proxy or another bundle is left untouched. HSTS is sent by Contao's own
  `contao.security.hsts` setting; when that is off the suite can send a moderate
  `Strict-Transport-Security` itself (only on secure requests, only with proof that HTTPS works).
- **Users & Access** – never changes an account or Contao authentication; every action link
  points at the exact record in Contao's own user or group administration.
- **Files** – the scan scope is bounded (`public/`, `config/`, `templates/`, the project
  manifest files and the bundle source) and can be extended or narrowed in Settings. The
  integrity baseline (`tl_secsuite_file_baseline`) stores a SHA-256 hash, size and modification
  time – **never file contents**. Establishing or updating the baseline is a deliberate,
  confirmed backend action recorded as an event; a scan never overwrites the baseline on its
  own, and a remediation never updates it. Exposed and suspicious files can be moved to
  `var/contao_security_suite/quarantine/` (outside every document root, with a manifest, restorable)
  or deleted – deleting is always a separate, explicitly confirmed, per-file action and never part
  of "Fix all issues". A file is never opened or executed.
- **Extensions** – "advisory data unavailable" is clearly distinguished from "no
  vulnerabilities". The network use of `composer audit` and the inclusion of transitive
  dependencies can be disabled in Settings.
- **System** – the application writes only project-local files: the document-root `.user.ini`
  (preserving unrelated directives, only where PHP honours it – FPM / FastCGI) and `.env.local`.
  A global `php.ini`, the web-server configuration and certificates are never touched. For values
  the application cannot change (`allow_url_include`, `expose_php` itself – `PHP_INI_SYSTEM`) the
  area states the exact server-side change; a change that only takes effect later is shown as
  "remediation pending" and claims no success until the runtime confirms it on the next scan.
- **Reports** – every export is recorded as a security event; CSV output is protected against
  formula injection; the print view contains no secrets.
- **Settings** – every key is declared centrally in a schema and typed; a value outside its
  bounds is rejected. Security-relevant changes are logged in `tl_secsuite_setting_log` (values
  as short strings, never secrets). A missing key means "coded default", so a fresh install
  behaves as before.

## Active Protection — Stage 2

The Pro edition centrally recognises high-risk probe paths such as `/.env`, `/.git/`, `wp-login.php`,
`phpmyadmin`, database dumps, backup archives, shell files, Composer manifests and editor backups.
One ordinary 404 is not an attack; repeated different signatures build deterministic local source
reputation with a 24-hour half-life. Backend failures, password spraying, frontend abuse, blocked
hits and dangerous uploads are aggregated in a bounded source profile rather than one database row
per request.

Password reset, member login, registration and identifiable Contao forms have separate configurable
short windows. Dangerous extensions, double extensions and obvious server-side content are rejected
from temporary multipart uploads before Contao stores them. Notifications use Contao's/Symfony's
configured mailer and a persistent cooldown; a mail failure never interrupts protection.

Application-level protection only sees requests that reach PHP/Contao. A static `.zip`, `.env` or
backup served directly by nginx/Apache cannot be intercepted after the fact; the Files scanner still
reports that exposure. Stage 2 is not a network or web-server firewall and does not trust User-Agent
names. Details are in [`Documentation/Aktiver-Schutz-Stage2.en.md`](Documentation/Aktiver-Schutz-Stage2.en.md).

## Security checks and score

The suite registers **27 independent security checks** across ten security domains. Each check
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
| Server configuration | 6 |
| File security | 4 |
| User security | 3 |
| SSL/TLS | 1 |
| Monitoring | 1 |

The full reference of all 27 checks – detected condition, security domain, remediation class,
verification and rollback – is in
[`Documentation/Sicherheitspruefungen.en.md`](Documentation/Sicherheitspruefungen.en.md).

### Triggering a scan

| Route | Description |
| ----- | ----------- |
| Backend | The **"Run audit scan"** button on the dashboard (`POST`, request token, repeated permission check). |
| Command line | `vendor/bin/contao-console security-suite:scan` |
| Cron | A Contao cron job, when scheduled scans are enabled in Settings and the configured frequency matches the fired interval. |

A scan **only reads** configuration and records findings. It changes nothing on the site. It needs a valid
signed Free or Pro licence; the check applies to every entry point (dashboard, command line, scheduled scans).

## Remediation (Pro)

The principle: **if the Security Suite can safely correct the underlying condition, Pro provides a
real in-suite action.** Only what genuinely needs a person, or infrastructure the application
cannot reach, stays manual – and even then the suite names the exact steps. The Free edition has
the analysis and no remediation; every fix endpoint enforces Pro on the server.

| Class | Meaning | Confirmation |
| ----- | ------- | ------------ |
| `AutoSafe` | consequence-free correction of a suite-owned setting | none |
| `AutoConfirm` | the suite performs the change itself, but it has consequences – preview, then one confirmation | one confirmation (dialog) |
| `Assisted` | the suite cannot finish it itself: exact steps built from live data plus a deep link to the exact record | – |
| `Manual` | no application-level fix exists; the reason and the exact steps are shown | – |
| `None` | informational only | – |

A class is never a promise the code cannot keep: a check is only counted as "fixable" when a
registered handler exists **and** can run in this environment right now (its prerequisites hold).
Otherwise it is reported honestly as "requires review" with the reason.

### What each check can do

| Check | Class | Action | Proof it worked | Rollback |
| ----- | ----- | ------ | --------------- | -------- |
| `suite.hardening` | AutoSafe | Restores the suite baseline: event retention ≥ 30 days; monitoring, login-event recording, file scan, file integrity and advisory checks switched on. Never touches Active Protection, trusted sources or blocks. | the check is re-run | yes |
| `headers.security_headers` | AutoConfirm | The recommended header preset per website root (added only when the response does not already carry the header). | live response re-fetched, check re-run | yes |
| `headers.hsts` | AutoConfirm | A moderate `Strict-Transport-Security` from the suite: `max-age=15552000`, **never** `includeSubDomains` or `preload`. Offered only when the last scan fetched the live `https://` response of every root. | the live response must carry the header; "configured but not observed" is *pending*, never resolved | yes |
| `headers.https_context` | AutoConfirm | Switches on "Use SSL" (`tl_page.useSSL`) for roots that still generate `http://` URLs – only with proof that `https://` works and never from a plain-HTTP backend. Certificates, redirects and web-server TLS are guided, not claimed. | check re-run | yes |
| `headers.conflicts` | Assisted | Per conflict: header, observed values, desired value, likely source (CDN / web server) and the exact action. Another layer owns the value; the application cannot safely win against it. | next audit | – |
| `csp.configuration` | AutoConfirm | An enforcing policy per root from the suite's own architecture (baseline or the root's saved configuration). A foreign policy is never replaced. | check re-run | yes |
| `csp.policy_quality` | AutoConfirm | Re-applies a **managed** root's own compiled policy when the stored policy drifted (wildcard, `unsafe-eval`, reporting on). Lists exactly which sources disappear. A weakness in the configuration itself, or an unmanaged policy, stays manual. | check re-run | exact previous state |
| `csp.inline_styles` | AutoConfirm | Replaces the legacy blanket `style-src 'unsafe-inline'` with the scoped `style-src-attr` – only where the installed Contao accepts it. `script-src` is never touched. | check re-run | exact previous state |
| `authentication.backend_2fa` | Assisted | Names every affected account with a deep link to its Contao record. The suite never enrols anyone or creates a secret. | Contao reports 2FA active | – |
| `users.admin_hygiene` | Assisted | Deep link to each flagged account. Who holds which privilege is a human decision. | next audit | – |
| `users.privileged_groups` | Assisted | Deep link to each flagged group. No permission is ever removed for you. | next audit | – |
| `authentication.request_token` | Manual | CSRF protection cannot be repaired from inside the application when its token manager is missing from the container. | next audit | – |
| `files.sensitive_exposure` | AutoConfirm | Moves exposed files into the non-public quarantine area. Deleting is a separate, explicitly confirmed action per file. | original path gone, scan re-run | yes (restore) |
| `files.suspicious` | AutoConfirm | Moves suspicious or disguised uploads into quarantine **without opening or executing them**. Deleting stays a separate explicit action. | original path gone, scan re-run | yes (restore) |
| `files.permissions` | AutoConfirm | Clears the world-write bit (only that bit) on exactly the files the scan named – never a tree, never a symlink. | every mode re-read, check re-run | yes (previous modes) |
| `files.integrity` | Assisted | Lists what changed, lets you quarantine an *added* file and says that updating the baseline is a separate decision. There is no trusted copy to restore and accepting a change would hide a possible intrusion, so it is never a "fix". | next audit | – |
| `extensions.known_vulnerabilities` | AutoConfirm | A constrained `composer update <vulnerable packages>` with `--no-scripts --no-plugins`: dry run first (it must remove nothing, downgrade nothing, touch no unrelated Contao core package and stay within a small package budget), `composer.json` / `composer.lock` backed up. Never an unrestricted `composer update`. | a fresh `composer audit --locked` finds no advisory | files restored + `composer install` |
| `extensions.abandoned` | Assisted | Direct or transitive, the replacement Composer names and the exact commands. Replacing a package is a compatibility decision. | next audit | – |
| `extensions.composer_integrity` | AutoConfirm | `composer install --no-scripts --no-plugins` – installs exactly what `composer.lock` pins, never resolves new versions. A missing lock file or invalid `composer.json` stays with a person. | integrity analysis re-run | – |
| `server.app_debug` | AutoConfirm | Writes `APP_DEBUG=0` to the project's `.env.local` (other lines preserved). | *pending* until the next boot proves it | yes |
| `server.php_version` | Manual | Upgrading PHP changes the whole platform. | – | – |
| `system.php_runtime` | AutoConfirm | Writes `display_errors` / `display_startup_errors` to the document-root `.user.ini` (project-local, other directives preserved, never a global `php.ini`) and removes PHP's `X-Powered-By` header. `allow_url_include` and `expose_php` itself are server-level and stay guided. | file read back; *pending* because PHP re-reads `.user.ini` only every `user_ini.cache_ttl` seconds | yes |
| `system.session_cookies` | AutoConfirm | Writes the session-cookie flags to `.user.ini` (`Secure` only when you are on HTTPS, so it can never lock you out). | file read back; *pending* until the next scan | yes |
| `system.trusted_proxies` | Assisted | The exact currently-trusted ranges and an example configuration. Which addresses to trust depends on the network in front of the site. | next audit | – |
| `contao.version` | Manual | Upgrading Contao must be planned, tested and done by a person. | – | – |
| `users.inventory` | None | informational | – | – |

Coverage by class: 27 checks – 1 `AutoSafe`, 14 `AutoConfirm`, 7 `Assisted`, 4 `Manual`, 1 `None`.
A test enumerates every registered check and fails when one is added without an explicit
remediation decision.

### How a fix runs

- **Individual Fix** – a button per open finding, labelled with what it really does (`Fix headers`,
  `Apply CSP`, `Secure file`, `Fix permissions`, `Update package`, `Resolve package`,
  `Configure 2FA`, `Review permissions`, `View instructions`, …). The finding detail shows the
  detected problem, why it matters, what will change, the compatibility impact, whether it can be
  rolled back and how it will be verified.
- **Section "Fix all issues"** – at the top of every area that owns findings, driven by the same
  coordinator as everything else. It includes the safe and (after one confirmation) the
  confirmation-class fixes, and lists "requires review" and manual items separately.
- **Global "Fix all issues" on the dashboard** – one dialog with four groups: *fixed automatically*,
  *fixed after your confirmation here*, *requires review* and *manual action required*. One
  confirmation authorises the whole run – never one dialog per finding. Two-factor authentication
  is always excluded.
- Every fix runs through **preview → apply → verify → re-scan → resolve**. **A write is never
  proof.** A handler either proves the fix itself (re-fetching the live response, reading the
  files back, a fresh `composer audit`) or the check behind the finding is re-run. When a change
  is written and read back correctly but only takes effect later (`.user.ini`, `.env.local`), the
  finding moves to **"remediation pending"** – it is not resolved – and the next scan resolves it,
  or reopens it after 24 hours if the effect never arrived.
- **Failure handling** – a failed or unverified fix keeps the finding open, keeps a short error
  context, records a security event and never aborts the unrelated fixes of a bulk run. No stack
  trace or secret reaches the UI.
- **Rollback** is offered only where the suite owns the previous state (CSP, header configuration,
  suite settings, project-local PHP configuration, `.env.local`, quarantined files, file modes,
  Composer files). The history is in `tl_secsuite_remediation`; the snapshot never holds secrets.
- **Never remediation:** ignore, accept risk, change severity, disable a check, update the integrity
  baseline automatically, suppress a warning or mark a finding resolved by hand change a finding's
  status – they do not change the underlying condition and are never counted as a fix.
- Every message, preview, warning, confirmation, instruction and failure text is translated (EN/DE);
  no user-visible string is hard-coded in JavaScript.

### What stays with a person, and why

- **2FA enrolment** – each account holder must enrol; the suite never creates a secret.
- **Administrator privileges and group permissions** – a decision about people, not a configuration.
- **File integrity changes** – ambiguous by nature; the baseline holds hashes, not copies.
- **Abandoned packages** and Composer migrations the suite cannot prove compatible.
- **External TLS / web-server / CDN configuration** – certificates, redirects and header rules that
  live outside the application; the suite shows exactly what to change.
- **PHP and Contao upgrades**, and a missing CSRF token manager.

## Command-line commands

```bash
# Run the audit checks and record the result (read-only)
vendor/bin/contao-console security-suite:scan
#   Exit code 0 = clean, 1 = medium findings or check errors,
#   2 = high findings, 3 = critical findings, 4 = the scan itself failed,
#   5 = no valid signed Free or Pro licence (an audit is a licensed operation)

# Apply the configured retention windows to events, scans, aggregated protection state and resolved findings
vendor/bin/contao-console security-suite:purge-events
vendor/bin/contao-console security-suite:purge-events --days 30
vendor/bin/contao-console security-suite:purge-events --dry-run
```

`security-suite:scan` needs a valid signed Free or Pro licence (it exits with 5 otherwise);
`security-suite:purge-events` is data maintenance and runs regardless. There is no CLI path for state-changing actions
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
| `var/contao_security_suite/` | Private runtime data of the suite, including the licence data. Outside the public web root. Must be writable. |
| `public/bundles/vtinnovationscontaosecuritysuite/` | Backend assets (CSS/JS) copied during package installation. |
| `var/contao_security_suite/quarantine/` | Files moved out of the web root by "Secure file" / the file remediation, each with a JSON manifest. Never web-reachable. |
| `var/contao_security_suite/backups/` | `composer.json` / `composer.lock` backups taken before a constrained package update (for rollback). |
| `public/.user.ini`, `.env.local` | Written only by the System remediation (managed block / one variable, other content preserved; the previous content is the rollback snapshot). |
| Database | 20 tables prefixed `tl_secsuite_` plus one field in `tl_settings`. The schema is managed by `contao:migrate`; daily retention also purges stale request windows, notification cooldown rows, external-action history and threat-intelligence cache rows. |

### Database tables

`tl_secsuite_scan`, `tl_secsuite_finding`, `tl_secsuite_finding_history`, `tl_secsuite_event`,
`tl_secsuite_remediation`, `tl_secsuite_snapshot`, `tl_secsuite_csp_config`,
`tl_secsuite_csp_backup`, `tl_secsuite_header_config`, `tl_secsuite_file_baseline`,
`tl_secsuite_setting`, `tl_secsuite_setting_log`, `tl_secsuite_ip_block`, `tl_secsuite_source`,
`tl_secsuite_request_window`, `tl_secsuite_notification`, `tl_secsuite_session`,
`tl_secsuite_external_block`, `tl_secsuite_intelligence`, and `tl_secsuite_lockdown` (the
Active Protection, session, edge-enforcement and intelligence state). All are pure storage tables
(not BE_MOD tables, never edited by hand). Expired/old operational rows are removed by the daily
retention task; settings, snapshots and CSP backups remain configuration/rollback state.

## External communication

Normal local analysis has no mandatory external dependency. Optional external communication is
disabled by default and happens only in these clearly bounded cases:

- **Licence activation and "Update Licence"** – defined operations, triggered by an
  administrator in the Contao Settings area, directed at the trusted V‑T.ONE HTTPS service. The
  browser never talks to the vendor directly.
- **Vendor-initiated licence delivery** – a single non-backend endpoint through which the vendor
  delivers a complete signed licence package. The delivery is authenticated
  and integrity-protected.
- **`composer audit`** – called as a subprocess during the extension vulnerability check and may
  contact the Composer advisory service. Can be disabled in Settings (`advisory_network_enabled`).
- **Live checks** (effective HTTP headers, public reachability of sensitive files) – send HTTP
  requests to this installation's **own** website, only during a scan or a manual action.
  Results are cached in `tl_secsuite_snapshot`.
- **Package remediation** – an administrator-confirmed "Update package" / "Resolve package" runs
  Composer as a subprocess (`composer update <package>` / `composer install`, no scripts, no
  plugins), which contacts the configured Composer repositories.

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
  (backend areas, state-changing actions, remediation, command line and background tasks).
- **Authenticated requests** – every state-changing action is `POST`-only, in the backend scope,
  with the Contao request token; no `GET` path changes state.
- **Fail-restrictive** – a licence problem unlicenses (no scan, no Pro features); it never breaks the backend and never deletes data.
- **Private storage** – the licence record is under `var/`, outside the web root.
- **Integrity and authenticity checks** – exchanged licence data is authenticated and integrity-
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

`php tools/remediation-coverage.php` prints the remediation classification of every registered check
with the handler or guidance that backs it (total / AUTO_SAFE / AUTO_CONFIRM / ASSISTED / MANUAL /
NONE); `tests/Remediation/RemediationCoverageTest.php` fails when a check is added without an
explicit remediation decision or when a remediation sentence is missing in EN or DE.

## Troubleshooting

| Symptom | Cause and fix |
| ------- | ------------- |
| "Security Suite" does not appear in the navigation | Run the migration and clear the cache; make sure the user has the permission for the `security_suite_dashboard` module. |
| All areas except the dashboard are locked | The installation is Free or unlicensed. Activate a Pro licence under Settings → "V‑T.ONE Licence management". |
| "Run audit scan" is locked | No valid signed licence is installed (unlicensed is not Free). Enter a Free or Pro licence. |
| "No domain is configured for this installation" | Set a domain on the root page in the site structure and activate the licence again. |
| The Extensions area reports "advisory data unavailable" | `composer` is not executable on the server or the call could not complete. This is explicitly not the same as "no vulnerabilities". |
| Scheduled scans do not run | No Contao cron is configured. Set up `contao:cron` via system cron or call `security-suite:scan` directly. |
| "The licence was verified but could not be saved" | `var/contao_security_suite/` is not writable. |
| The CSP/Headers area shows no website roots | No root page with a domain is configured. |

## Actual known limitations

- The SSL/TLS domain uses a bounded HTTPS certificate-health check. It can report reachability,
  expiry and hostname mismatch, but it is not a full TLS scanner and does not inspect cipher suites
  or claim an SSL Labs-style score.
- `contao.version` and `server.php_version` report the installed versions but do not yet compare
  them against a maintained advisory source; the summary says so openly.
- `headers.https_context` evaluates the request scheme and the per-root "Use SSL" flag; it does not
  verify certificates or redirects. Those are web-server / CDN matters the suite cannot change and
  the guidance says so.
- `expose_php` and `allow_url_include` (`PHP_INI_SYSTEM`) cannot be changed from the application. The
  suite removes the `X-Powered-By` header and guides the rest; it claims no success without
  runtime confirmation.
- `.user.ini` is only read under FPM / FastCGI / CGI and only every `user_ini.cache_ttl` seconds, so
  PHP runtime and session-cookie fixes are "remediation pending" until the next scan. A real server
  environment variable overrides `.env.local`.
- Package remediation needs an executable `composer` and a writable `vendor/`; without them the exact
  Composer command is shown instead. Contao's post-update tasks (cache warm-up, database check) are
  not run by the suite.
- Never automated by design: 2FA enrolment, administrator privileges, integrity-baseline acceptance,
  abandoned-package replacement, PHP / Contao upgrades, TLS and web-server configuration.
- Scheduled scans depend on a running Contao cron.
- Application-level protection cannot intercept a static file served by nginx/Apache before PHP;
  use the generated server guidance and the Files findings for that case.
- Cloudflare and threat intelligence are optional, supplemental and fail-safe. Their external calls
  are queued or explicit; local protection does not wait for them.

## Licence and copyright

Proprietary. © V&T Innovations Team. See <https://www.v-t.one>.

This software is not open source. Using the Pro feature set requires a valid licence bound to the
installation domain.

## Further documentation

- [`README.md`](README.md) – German version of this document (the canonical primary README).
- [`Documentation/Sicherheitspruefungen.en.md`](Documentation/Sicherheitspruefungen.en.md) – the full
  reference of the 27 security checks.
- [`Documentation/Lizenzierung.en.md`](Documentation/Lizenzierung.en.md) – editions, licence states,
  activation and the entitlement matrix.
- [`Documentation/Konfiguration.en.md`](Documentation/Konfiguration.en.md) – all settings,
  retention, scheduled scans, the CSP and header workflow.
- [`Documentation/Aktiver-Schutz-Stage2.en.md`](Documentation/Aktiver-Schutz-Stage2.en.md),
  [`Stage 3`](Documentation/Active-Protection-Stage3.en.md),
  [`Stage 4`](Documentation/Active-Protection-Stage4.en.md) – Active Protection in detail; acceptance records:
  [`Acceptance`](Documentation/Active-Protection-Acceptance.en.md),
  [`Stage 4 acceptance`](Documentation/Active-Protection-Stage4-Acceptance.en.md).
- [`Documentation/Release-Readiness.en.md`](Documentation/Release-Readiness.en.md) – release audit and
  licensing matrix (PASS / PARTIAL / NOT LIVE TESTED).
