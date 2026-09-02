# Licensing (Free / Pro)

<p><a href="Lizenzierung.md">Deutsche Fassung (primär)</a> · <strong>English (alternate)</strong> · <a href="../README.en.md">← README</a></p>

The Contao Security Suite comes in two editions: **Free** and **Pro**. This document describes the
editions, the licence states and the activation flow at the administrator level.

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

### Free

Active when there is no valid Pro licence (or a signed Free licence).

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

| Capability | Free | Pro |
| ---------- | ---- | --- |
| Security Dashboard and analysis engine | ✔ | ✔ |
| Security score and findings summary | ✔ | ✔ |
| `security-suite:scan`, retention crons | ✔ | ✔ |
| "Security Issues" area (detail list, history) | – | ✔ |
| Events, Login Security areas | – | ✔ |
| CSP, HTTP Headers areas (configuration) | – | ✔ |
| Users & Access, Files, Extensions, System areas | – | ✔ |
| Reports area and CSV/print export | – | ✔ |
| Settings area (Security Suite) and save | – | ✔ |
| Individual Fix, section and dashboard "Fix all issues" | – | ✔ |
| Rollback of a suite-owned change | – | ✔ |

Every one of these boundaries is enforced server-side. A hand-crafted request or a direct `do=`
URL does not bypass licensing.

## Licence states

The "V‑T.ONE Licence management" section shows a short status text. The possible states:

| State | Meaning | Effective edition |
| ----- | ------- | ----------------- |
| No active licence | No licence key is entered. | Free |
| Free licence active | A signed Free licence is entered. | Free |
| Trial active | A trial record is valid and not yet expired. | Pro |
| Pro licence active | A valid Pro record is bound to a domain configured here. | Pro |
| Pro licence expired — Free features active | The Pro term has passed; the record explicitly authorises continued use of the Free feature set. | Free |
| Update required | The record is authentic but predates the multi-domain fields. Choose "Update Licence". | Free (until updated) |
| Licence expired | The Pro term has passed and there is no Free fallback. | Free |
| Not yet valid | The licence start date is in the future. | Free (until the start date) |
| Not bound to a domain configured here | The record is authentic, but none of its bound hosts is configured here. | Free |
| No domain is configured for this installation | No root page carries a domain, so no licence can be matched. | Free |
| This build cannot verify licences | The package was not installed from an official release. Reinstall it. | Free |
| No valid licence | The entered record could not be verified. | Free |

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
- The licence record is stored **outside the public web root** under
  `var/contao_security_suite/`. That directory must be writable.
- Trusted HTTPS vendor services are contacted **only** during the defined licence operations:
  activation, "Update Licence" and the vendor-initiated delivery of an updated record.
- Exchanged licence data is signed and integrity-protected in transit. A package that cannot be
  verified for this installation is discarded; the installed licence is left unchanged.
- The licence key is never returned to the browser – only its last characters are shown so an
  administrator can recognise which key is installed.
- If evaluation fails, the restricted feature set is disabled (fallback to Free). Contao's
  operation is never interrupted by a licence problem.
- An expired Pro term falls back to the Free feature set **only** when the effective record
  explicitly authorises that behaviour.

## Transitions

| From | To | Behaviour |
| ---- | -- | --------- |
| Free | Pro | Tabs and remediation are unlocked; all analysis, history and data are preserved. |
| Pro | Free (removed or expired) | Dashboard stays usable; Pro tabs and actions lock; findings, events, scans, baselines, configuration and history stay stored. |

Security Suite data is never deleted because of the licence state.
