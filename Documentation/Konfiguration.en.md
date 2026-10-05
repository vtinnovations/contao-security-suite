# Configuration

<p><a href="Konfiguration.md">Deutsche Fassung (primär)</a> · <strong>English (alternate)</strong> · <a href="../README.en.md">← README</a></p>

This document describes the Contao Security Suite's Settings area (Pro only), data retention,
scheduled scans and the workflow for CSP and HTTP headers.

## The Settings area

All suite settings live in one central, typed store (`tl_secsuite_setting`). Every key is
declared in a validation schema; a value outside its bounds is rejected. A **missing** key means
"coded default" – a fresh install behaves exactly as before the table existed.

Security-relevant changes (marked **‡** in the tables below) are logged in
`tl_secsuite_setting_log`: which key, which category, from and to which value, when. Values are
kept as short strings and are never secrets.

Saving is done by `POST` with the Contao request token and a repeated server-side permission
check.

### General

| Key | Type | Default | Effect |
| --- | ---- | ------- | ------ |
| `enabled` ‡ | bool | on | Master switch of the suite. Disabled does not mean "0 problems". |
| `default_dashboard_range` | 24h / 7d / 30d | `7d` | Default range of the activity chart. |
| `show_informational_findings` | bool | on | Whether informational findings appear in the lists. |

### Monitoring

| Key | Type | Default | Effect |
| --- | ---- | ------- | ------ |
| `monitoring_enabled` ‡ | bool | on | Whether security events are recorded. |
| `record_login_events` ‡ | bool | on | Whether backend login activity is recorded (the basis of the login analysis). |

### Scans

| Key | Type | Default | Effect |
| --- | ---- | ------- | ------ |
| `scheduled_scans_enabled` ‡ | bool | off | Whether the scheduled-scan cron is active. |
| `scan_frequency` | hourly / daily / weekly | `daily` | Target frequency of scheduled scans. |
| `scheduled_scan_includes_file_scan` | bool | off | Whether the scheduled scan includes the filesystem scan. |
| `scheduled_scan_includes_advisory` | bool | on | Whether the scheduled scan includes the vulnerability check. |
| `file_scan_enabled` ‡ | bool | on | Whether the filesystem scan runs at all. |

### Retention

| Key | Type | Default | Bounds | Effect |
| --- | ---- | ------- | ------ | ------ |
| `event_retention_days` ‡ | int | 90 | 7–3650 | Security-event retention in days. |
| `scan_history_retention_days` ‡ | int | 365 | 30–3650 | Scan-history retention. |
| `finding_history_retention_days` ‡ | int | 365 | 30–3650 | Finding-history row retention. |

These values drive both the retention cron and the `security-suite:purge-events` command. Only
rows older than the respective window are removed; the lower bounds are set so that the evidence
trail for a slow-burn attack does not disappear prematurely (see the `suite.hardening` check).

### Login detection

| Key | Type | Default | Bounds | Effect |
| --- | ---- | ------- | ------ | ------ |
| `login_window_days` | int | 3 | 1–30 | Rolling analysis window. |
| `login_min_attempts_username` | int | 10 | 3–100000 | Failed attempts per username at which a targeted attack is reported. |
| `login_min_attempts_ip` | int | 15 | 3–100000 | Failed attempts per IP address. |
| `login_distributed_ip_threshold` | int | 3 | 2–1000 | Number of distinct IPs for a distributed attack. |
| `login_min_usernames_spraying` | int | 5 | 2–10000 | Number of distinct usernames for password spraying. |
| `login_success_after_failures` | int | 10 | 1–100000 | Failures before a success that mark the success as suspicious. |
| `login_success_correlation_hours` | int | 24 | 1–168 | Time window for that correlation. |

### Findings

| Key | Type | Default | Bounds | Effect |
| --- | ---- | ------- | ------ | ------ |
| `risk_acceptance_default_expiry_days` | int | 90 | 0–3650 | Default expiry for "accept risk" (0 = no expiry). |

### Files

| Key | Type | Default | Bounds | Effect |
| --- | ---- | ------- | ------ | ------ |
| `file_integrity_enabled` ‡ | bool | on | Whether the integrity-baseline check runs. |
| `file_extra_paths` | path list | empty | – | Additional project-relative paths in the scan scope. |
| `file_excluded_paths` | path list | empty | – | Project-relative paths excluded from the scan. |
| `file_max_inspection_bytes` | int | 8 MiB | 64 KiB – 64 MiB | Maximum number of bytes inspected per file. |
| `file_deep_scan` | bool | off | – | More thorough content inspection (slower). |

The default scan scope covers `public/`, `config/`, `templates/`, the project manifest files and
the bundle source. Path inputs are sanitised; a path outside the project directory is not
accepted.

### Extensions

| Key | Type | Default | Effect |
| --- | ---- | ------- | ------ |
| `advisory_checks_enabled` ‡ | bool | on | Whether the dependency vulnerability check runs. |
| `advisory_network_enabled` ‡ | bool | on | Whether `composer audit` may contact the advisory service. |
| `include_transitive_dependencies` | bool | on | Whether transitive dependencies are included. |
| `report_abandoned_packages` | bool | on | Whether abandoned packages are reported as a finding. |

### Reports

| Key | Type | Default | Effect |
| --- | ---- | ------- | ------ |
| `report_default_range` | today / 24h / 7d / 30d / 90d | `30d` | Default report range. |
| `report_organisation_label` | text | empty | Organisation name in a report header. |
| `report_include_ips` | bool | on | Whether IP addresses appear in reports. |
| `report_mask_usernames` | bool | off | Whether usernames are masked in reports. |
| `report_include_informational` | bool | off | Whether informational findings are included in reports. |

### Privacy

| Key | Type | Default | Effect |
| --- | ---- | ------- | ------ |
| `privacy_mask_ips` ‡ | bool | off | Whether IP addresses are shown masked throughout the suite. |

### Advanced

| Key | Type | Default | Effect |
| --- | ---- | ------- | ------ |
| `hide_php_version_header` ‡ | bool | off | Removes PHP's `X-Powered-By` version header from every response. Set by the System remediation (`expose_php` itself is a server-level directive and cannot be changed from a project file). |

## Report types

The Reports area produces five report types from persisted data:

| Type | Contents |
| ---- | -------- |
| Current security | Snapshot from score, open findings and control status. |
| Scan | History and outcome of audit scans in the range. |
| Findings | Findings with lifecycle and history in the range. |
| Events | Security events in the range. |
| Login security | Login activity and attack analysis in the range. |

Export as CSV (formula-injection-safe) or as a print-friendly HTML page. Every export is recorded
as a security event.

## CSP workflow

The CSP area is a configuration layer over Contao's native, per-website-root Content Security
Policy. Per root:

1. **Choose presets and custom rules** – presets with their option values, advanced custom
   rules, the baseline toggle and the explicit `unsafe-inline` opt-ins.
2. **Save the draft** (`save`) – the inputs are stored in `tl_secsuite_csp_config` and a preview
   is compiled. `tl_page` is not changed.
3. **Apply** (`apply`) – the compiled policy is validated against Contao's own CSP parser and
   written into `tl_page.csp`: `enableCsp = 1`, `cspReportOnly = 0`, `cspReportLog = 0`. Before
   the write, the previous native state is captured in `tl_secsuite_csp_backup`. Only the chosen
   root is touched. The `tl_page` write, the backup and the configuration update run in one
   transaction.
4. **Disable** (`disable`) – `enableCsp = 0` for this root (the policy text is kept), the
   configuration is marked "unmanaged".
5. **Restore** (`restore`) – the earliest recorded native state before the first suite change is
   written back.

Nonces for inline scripts stay entirely Contao-native. An invalid policy is never written.

## HTTP header workflow

The HTTP Headers area manages application-level security headers per website root through a
`kernel.response` listener – **never** through `.htaccess` or server configuration. Per root:

1. **Configure headers** – individual columns are "not configured" (the server's value stays) or
   an explicit value.
2. **Save** (`save`) – stored in `tl_secsuite_header_config`.
3. **Apply** (`apply`) – the listener becomes active for this root (`managed = 1`) and sets the
   configured headers, **only when they are not already present on the response**. A header set
   by the web server, a proxy or another bundle is left untouched.
4. **Disable** (`disable`) – the listener is no longer active for this root.

HSTS is **not** managed here: it stays with Contao's own `contao.security.hsts` settings.

The live check ("effective headers") sends an HTTP request to the own website and stores the
result in `tl_secsuite_snapshot`, so opening the area triggers no network request.

## File-integrity baseline

In the Files area:

- **Establish baseline** (`establish`) – records a SHA-256 hash, size and modification time for
  every file in the scan scope. No file contents.
- **Update baseline** (`update`) – adopts the current filesystem state as the new baseline.

Both are deliberate actions confirmed by `POST` and request token and recorded as a security
event. A scan never overwrites the baseline on its own.
