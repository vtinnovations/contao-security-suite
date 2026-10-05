# Active Protection — Stage 3

<p><a href="Aktiver-Schutz-Stage3.md">Deutsche Fassung (primär)</a> · <strong>English (alternate)</strong> · <a href="../README.en.md">← README</a></p>

Stage 3 extends Active Protection with a deliberately small authentication and incident-response
layer. It remains application-level protection; it is not a replacement for a reverse proxy,
network firewall or web-server rules.

## Adaptive challenge

The built-in provider is a local arithmetic challenge. It is created only for a Pro backend login
whose source has elevated risk: decayed reputation above the configured threshold, recent backend
failures, probing or password-spraying activity, a repeat-offender return, or the stricter Attack
Mode policy. Trusted sources bypass it. A challenge is one-time, bound to the current Symfony
session and canonical source, and expires quickly. A successful answer grants only a short-lived
pass for the backend-authentication purpose. Failed answers are aggregated as reputation and
security-event activity and can feed the existing temporary-block escalation.

The provider abstraction leaves room for an external provider. This release deliberately ships
only the local provider: no Turnstile credentials or external validation are enabled by default.

## Backend session security

After a successful backend authentication the bundle records a bounded security record in
`tl_secsuite_session`. It stores the backend user, canonical source IP, timestamps, a keyed hash of
the session identifier, a keyed hash of the user agent, challenge flags and an explainable risk
score. It never stores session contents, cookies, passwords, CSRF tokens, 2FA secrets or reset
tokens. Inactive records are removed by the normal retention job.

The Active Protection page shows active sessions without raw session identifiers. A source change
alone is informational. A source change combined with a fingerprint change, high reputation,
Attack Mode or unusual overlap raises the session risk and records an aggregated anomaly event.
The UI can terminate another session and terminate all other sessions for the current administrator
where the Contao session store supports the operation. The current session is never terminated by
the “other sessions” action.

## Backend Lockdown

Backend Lockdown is distinct from Attack Mode:

- Attack Mode applies stricter adaptive thresholds and escalation.
- Backend Lockdown allows new backend authentication only from explicitly trusted IPs/CIDRs.

Existing authenticated sessions continue by default and the public frontend is unaffected. Enabling
Lockdown refuses to proceed when the current source is not trusted, preventing an administrator
from accidentally locking themselves out. The setting can expire after 30 minutes, one hour, four
hours or be manual. Enable/disable operations are POST-only, Pro-gated, authorization-checked and
recorded as events. The current trusted-network state is visible in the incident panel.

“Secure backend now” is a controlled action: the administrator explicitly selects Attack Mode,
temporary Lockdown and/or blocking currently high-risk sources, reviews the action summary and
confirms once. It does not disable users, change passwords, alter privileges or configure a server
firewall.

## Licensing and limitations

The active challenge, session management and Lockdown are Pro functionality. Free retains analysis
and dashboard visibility but cannot enforce these controls. Unlicensed installations do not run
active protection. Static files served by nginx or Apache before PHP remain outside application
interception; the Files scanner is still responsible for identifying such exposure.

The bundle does not claim account compromise from a session signal. Session anomalies are
deterministic indicators for administrator review.
