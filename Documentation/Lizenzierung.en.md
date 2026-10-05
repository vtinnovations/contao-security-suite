# Licensing (Free / Pro)

<p><a href="Lizenzierung.md">Deutsche Fassung (primär)</a> · <strong>English (alternate)</strong> · <a href="../README.en.md">← README</a></p>

The Contao Security Suite comes in two editions, **Free** and **Pro** — and **a signed, valid licence is
required for every edition**. Having *no* licence is not the same as having a Free licence: an
unlicensed installation runs nothing new (no audit scan, no remediation, no Pro area) until a valid Free
or Pro licence is entered. Everything already recorded is kept. This document describes the editions,
the licence states and the activation flow at the administrator level.

## Where the licence is entered

The licence is **not** entered in the Security Suite's own Settings area, but in the normal Contao
backend:

**Settings → "V‑T.ONE Licence management" section**

That section is the shared licence management for all V‑T.ONE products. If another V‑T.ONE package
is installed (e.g. File Inspector), its licence field and the Security Suite's field appear in the
same fieldset. The Security Suite adds its field without moving, renaming or overwriting other
packages' fields – regardless of install order.

The Security Suite's own Settings area remains responsible for the operational Pro settings; it
contains no licence field. A Free user can therefore always enter a Pro licence through the normal
Contao settings.

## Editions

### Unlicensed (no valid signed licence)

No licence is stored, or the stored one is invalid, revoked, expired without a Free entitlement, bound to
another domain or cannot be verified. The dashboard opens and says that a licence is required; the
"Run audit scan" button is locked, and the scan is refused server-side as well (dashboard POST, the
`security-suite:scan` command with exit code 5, scheduled scans). Nothing recorded earlier is deleted.

### Free

Active with a **valid signed Free licence** (or a lapsed Pro licence whose signed record keeps the Free
feature set).

**Available:**

- The Security Dashboard with the full security score and its breakdown.
- The whole analysis behind it: audit scan, findings, event recording, login analysis.
- The findings and severity summaries and the login activity on the dashboard.
- The `security-suite:scan` command-line command and the retention crons.

**Not available:**

- All areas other than the dashboard (Security Issues, Events, Login Security, CSP, HTTP Headers,
  Users & Access, Files, Extensions, System, Reports, Settings).
- All remediation: individual Fix, section "Fix all issues", dashboard "Fix all issues",
  rollback.
- Report exports.

The locked tabs stay visible and labelled so it is clear what Pro contains; clicking one opens a
reusable "Pro required" notice instead of the protected module.

### Pro

Active with a valid signed Pro record (or an unexpired trial) bound to a domain configured here.

All areas, all detail views and all remediation are unlocked. The Pro licence is a one-time
licence.

## Entitlement matrix (administrator-visible)

| Capability | Unlicensed | Free | Pro |
| ---------- | ---------- | ---- | --- |
| Dashboard opens (shows "licence required") | ✔ | ✔ | ✔ |
| Audit scan (dashboard button, scan POST, `security-suite:scan`, scheduled scan) | – | ✔ | ✔ |
| Security score and findings summary of recorded scans | ✔ | ✔ | ✔ |
| Retention crons (data maintenance) | ✔ | ✔ | ✔ |
| "Security Issues" area (detail list, history) | – | – | ✔ |
| Events, Login Security areas | – | – | ✔ |
| CSP, HTTP Headers areas (configuration) | – | – | ✔ |
| Users & Access, Files, Extensions, System areas | – | – | ✔ |
| Reports area and CSV/print export | – | – | ✔ |
| Settings area (Security Suite) and save | – | – | ✔ |
| Individual Fix, section and dashboard "Fix all issues" | – | – | ✔ |
| Rollback of a suite-owned change | – | – | ✔ |

Every one of these boundaries is enforced server-side. A hand-crafted request or a direct `do=`
URL does not bypass licensing.

## Licence states

The "V‑T.ONE Licence management" section shows a short status text. The possible states:

| State | Meaning | Effective edition |
| ----- | ------- | ----------------- |
| No active licence | No licence key is entered. | Unlicensed — no scan, no Pro |
| Free licence active | A signed Free licence is entered. | Free |
| Trial active | A trial record is valid and not yet expired. | Pro |
| Pro licence active | A valid Pro record is bound to a domain configured here. | Pro |
| Pro licence expired — Free features active | The Pro term has passed; the record explicitly authorises continued use of the Free feature set. | Free |
| Update required | The stored record is out of date. Choose "Update Licence". | Unlicensed (until updated) — no scan, no Pro |
| Pro licence withdrawn for this installation | The vendor delivered a signed revocation (usually because the licence was moved to another domain). | Unlicensed — cannot be undone by restoring an older licence file — no scan, no Pro |
| Licence must be re-verified | The re-verification deadline has passed and the vendor could not be reached. Choose "Update Licence". | Unlicensed (until re-verified) — no scan, no Pro |
| Licence expired | The Pro term has passed and there is no Free fallback. | Unlicensed — no scan, no Pro |
| Not yet valid | The licence start date is in the future. | Unlicensed (until the start date) — no scan, no Pro |
| Not bound to a domain configured here | The record is genuine, but none of its bound hosts is configured here. | Unlicensed — no scan, no Pro |
| No domain is configured for this installation | No root page carries a domain, so no licence can be matched. | Unlicensed — no scan, no Pro |
| This build cannot verify licences | The package was not installed from an official release. Reinstall it. | Unlicensed — no scan, no Pro |
| No valid licence | The entered record could not be verified. | Unlicensed — no scan, no Pro |

## Activation, update, removal

In the "V‑T.ONE Licence management" section:

1. **Activate** – enter the licence key and choose **"Verify and Activate Licence"**. The suite
   checks the key and loads the associated signed record. On success, Pro is unlocked
   immediately: the tabs open, remediation becomes available, and all existing analysis, history
   and data are preserved.
2. **Update** – choose **"Update Licence"** to fetch the stored record from the vendor again
   (e.g. after a renewal or a domain change). If the service was unreachable, the installed
   licence stays active.
3. **Remove** – choose **"Remove Licence"**. After a confirmation, the record is removed from the
   installation; the suite locks its Pro features. **No findings, events, scans, baselines or
   configuration are deleted.**

### Prerequisite: a configured domain

A licence can only be activated if at least one root page in the site structure carries a domain.
Without a configured domain the section reports this and activation is not possible.

## Licence evaluation, storage and communication

- The regular check of whether a capability is allowed is done **locally and without a network
  call**.
- The licence data is stored **outside the public web root** in the suite's private runtime
  directory under `var/`. That directory must be writable.
- Trusted HTTPS vendor services are contacted **only** during the defined licence operations:
  activation, "Update Licence" and the vendor-initiated delivery of an updated record.
- Exchanged licence data is authenticated and integrity-protected in transit. A package that cannot be
  verified for this installation is discarded; the installed licence is left unchanged.
- The licence key is never returned to the browser – only its last characters are shown so an
  administrator can recognise which key is installed.
- If evaluation fails, nothing is licensed (fail restrictive: no scan, no Pro features). Contao's
  operation is never interrupted by a licence problem.
- An expired Pro term falls back to the Free feature set **only** when the effective record
  explicitly authorises that behaviour.

## Revocation and domain transfer

The vendor can withdraw Pro entitlement for an installation without waiting to be asked. This uses
the same authenticated channel as a normal update — never an unauthenticated "disable" command.

- When a licence is moved from domain A to domain B, one new licence version is issued: A receives a
  revocation, B receives its valid record. A's Pro features lock on the next request; B's
  unlock.
- The highest licence version accepted here — grant **or** revocation — is stored durably. Restoring
  an older, historically valid licence file from a backup does **not** bring Pro back after a
  revocation.
- If the push cannot be delivered (the installation is offline or blocks inbound requests), the
  the licence carries a re-verification deadline: the entitlement must be re-verified against the
  vendor within it. Past that point, with no successful re-verification, the installation is
  unlicensed until a newer valid record is fetched. A licence without such a deadline is never taken
  offline by an unreachable vendor.
- The background `contao:cron` runner attempts the re-verification automatically once the last check
  is stale; "Update Licence" does it on demand.

## Transitions

| From | To | Behaviour |
| ---- | -- | --------- |
| Free | Pro | Tabs and remediation are unlocked; all analysis, history and data are preserved. |
| Pro | Free (a Free licence is in force) | Dashboard stays usable and scans keep working; Pro tabs and actions lock; findings, events, scans, baselines, configuration and history stay stored. |
| Free / Pro | Unlicensed (removed, expired, revoked, re-verification deadline passed, invalid) | Dashboard opens and says a licence is required; audit scans stop; Pro tabs and actions lock; findings, events, scans, baselines, configuration and history stay stored. |
| Unlicensed | Free / Pro | Scanning (and, for Pro, everything else) works again. |

Security Suite data is never deleted because of the licence state.
