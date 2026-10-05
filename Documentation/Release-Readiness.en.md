# Release Readiness

<p><a href="Release-Bereitschaft.md">Deutsche Fassung (primär)</a> · <strong>English (alternate)</strong> · <a href="../README.en.md">← README</a></p>

This is the bundle-level release audit for the current checkout. It does not replace manual QA on an owned Contao staging installation.

## Acceptance matrix

| Area | Status | Evidence / boundary |
| --- | --- | --- |
| Package metadata and autoloading | PASS | `composer validate`, PHP lint, release-material check |
| Service container and routes | PASS | YAML/config validation, container compilation and route architecture tests |
| DCA/schema inventory | PASS | 20 `tl_secsuite_*` tables are declared; SQLite fixture cross-checks repository columns |
| Clean-install simulation | PARTIAL | Bundle-level services, DCA, translations, templates and migrations are represented; no complete Contao app was available |
| Upgrade safety | PARTIAL | Additive Contao migration model; no destructive migration code; real old-install migration still requires staging QA |
| Uninstall/data policy | PASS | No automatic table-drop/uninstall code; Contao migration policy leaves security history unless an administrator removes it explicitly |
| Entitlement enforcement | PASS | Scan, remediation, active protection, exports and external providers have server-side gates; V&T.ONE licensing internals were not changed |
| Settings | PASS | Visible settings are schema-backed and consumed; the unused `verbose_logging` control was removed |
| Remediation | PASS | 27 checks have explicit classifications: 1 AutoSafe, 14 AutoConfirm, 7 Assisted, 4 Manual, 1 None |
| Protection hot paths | PASS | Local indexed/aggregated operations only; external providers, intelligence and TLS checks stay off request/dashboard hot paths |
| External enforcement | PASS | Null provider is fail-safe; Cloudflare changes only Suite-owned rules; automatic escalation defaults off |
| Threat intelligence | PASS | Optional cached enrichment; local scoring remains authoritative; provider failure is non-fatal |
| TLS health | PASS | Bounded certificate reachability/expiry/hostname check; no full cipher scanner claim |
| CSP and headers | PASS | Native Contao persistence, effective-vs-configured distinction and rollback remain covered by regression tests |
| Files/users/extensions/system | PASS | Existing bounded scans, safe file roots, predictable-account guidance and Composer failure semantics retained |
| Reports/incident evidence | PASS | Bounded, authorized, secret-free CSV/JSON/HTML output with CSV formula protection |
| UI and translations | PASS | Twig render checks and EN/DE parity pass; no new top-level tab added |
| Live Contao request lifecycle | NOT LIVE TESTED | No owned local/test Contao installation, database, web server or browser was available in this workspace |
| Live Cloudflare/AbuseIPDB/SMTP/TLS | NOT LIVE TESTED | No external credentials or staging endpoints were used |

## Licensing matrix

The effective state is resolved from the licence only; having no licence never behaves as Free. Verified by the automated edition and licence test suites.

| Capability | Unlicensed | Free | Pro | Status |
| --- | --- | --- | --- | --- |
| Dashboard shell / licence notice | yes | yes | yes | PASS |
| Dashboard analysis, audit scan, `security-suite:scan` | denied (exit 5) | yes | yes | PASS |
| Remediation (single, bulk, rollback), file actions | denied | denied | yes | PASS |
| Pro tabs, CSP/header/settings writes, reports | denied | denied | yes | PASS |
| Active Protection (blocks, Attack Mode, lockdown, session termination, challenge, notifications) | off | off | on | PASS |
| External enforcement, threat intelligence, incident export | denied | denied | yes | PASS |
| Security headers / X-Powered-By hardening listeners | off | off | on | PASS |
| Transitions unlicensed → Free → Pro → Free → invalid keep security data | n/a | n/a | n/a | PASS |
| Tampered / truncated / invalid / wrong-domain licence data | unlicensed | n/a | n/a | PASS |
| Vendor-initiated licence delivery: authenticity, replay and wrong-target rejection | n/a | n/a | n/a | PASS |
| Real V&T.ONE verification / push delivery against live endpoints | n/a | n/a | n/a | NOT LIVE TESTED |
| Real Contao backend licence panel in a browser | n/a | n/a | n/a | NOT LIVE TESTED |

## Database inventory and policy

The bundle declares these 20 tables:

| Table | Purpose | Retention/owner |
| --- | --- | --- |
| `tl_secsuite_scan` | Audit-run summaries | Scan history window; `RetentionService` |
| `tl_secsuite_finding` | Current finding state | Resolved finding window; `RetentionService` |
| `tl_secsuite_finding_history` | Finding lifecycle history | Finding-history window; `RetentionService` |
| `tl_secsuite_event` | Aggregated security events | Event window; `RetentionService` |
| `tl_secsuite_remediation` | Remediation attempts/results | Preserved operational history; review policy remains explicit |
| `tl_secsuite_snapshot` | Rollback/config snapshots | Unique by kind/scope; preserved for rollback |
| `tl_secsuite_csp_config` | CSP editor state | One row per root; current configuration |
| `tl_secsuite_csp_backup` | CSP rollback history | Preserved for restore |
| `tl_secsuite_header_config` | Header editor state | One row per root; current configuration |
| `tl_secsuite_file_baseline` | File integrity baseline | One row per path; replaced on baseline update |
| `tl_secsuite_setting` | Typed settings | One row per setting |
| `tl_secsuite_setting_log` | Setting change history | Preserved administrative history |
| `tl_secsuite_ip_block` | Local block ledger | Event retention window |
| `tl_secsuite_source` | Aggregated source reputation | Old low-risk rows purged by repository |
| `tl_secsuite_request_window` | Per-source/action rate windows | Event retention window |
| `tl_secsuite_notification` | Per-alert cooldown state | Event retention window |
| `tl_secsuite_session` | Hashed backend-session metadata | Event retention window for inactive rows |
| `tl_secsuite_external_block` | Suite-owned edge actions | Expired/failed rows under event retention; active rows are not deleted |
| `tl_secsuite_intelligence` | Cached external enrichment | Event retention window |
| `tl_secsuite_lockdown` | Single lockdown state row | Singleton current state |

`tl_settings` also receives the existing V&T.ONE licence-management field. It is not a Security Suite telemetry table.

## Known limitations

- PHP cannot intercept a static sensitive file served by Apache/nginx before the application; use generated server guidance and the Files scanner.
- Cloudflare and threat intelligence require explicit configuration and network access. They are supplemental and never replace local enforcement.
- TLS health is not a cipher-suite scanner or compliance certification.
- 2FA, user renaming, privilege changes, certificates, server configuration and account disabling remain human decisions.
- A complete Contao migration, browser, mailer, provider and request-lifecycle acceptance pass remains necessary before production use.

