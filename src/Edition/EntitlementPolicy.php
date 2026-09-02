<?php

/*
 * Contao Security Suite
 *
 * Package: vtinnovations/contao-security-suite
 * Copyright: V&T Innovations Team
 * Licence: proprietary
 * Website: https://www.v-t.one
 */

declare(strict_types=1);

namespace Vtinnovations\ContaoSecuritySuite\Edition;

/**
 * The single place that decides what this installation may do, capability by capability.
 *
 * The answer comes entirely from the signed record judged by {@see EditionResolver} — no network
 * call, no cached verdict, nothing a site owner can edit into a "yes". The shared
 * {@see EditionState} is immutable input, not a switch: every protected boundary (a backend module,
 * a POST controller, the remediation coordinator, a CLI command) asks its own question here, so
 * removing any single check does not open the rest.
 *
 * There are exactly two effective editions:
 *
 *   FREE  — no valid Pro record, or a signed Free record. The Security Dashboard and the whole
 *           analysis engine behind it (audit scan, scoring, findings, events, retention) stay
 *           available: a licence problem must never leave an administrator without their security
 *           posture. Nothing that changes site configuration is available.
 *   PRO   — a valid signed `pro` (or unexpired `trial`) record bound to a domain configured here.
 *           Every tab, every remediation action, every export.
 *
 * Failure is fail-safe. If evaluation throws for any reason the result is FREE — the Security Suite
 * backend is never taken down by a licence problem.
 */
final class EntitlementPolicy
{
    /** Every Security Suite tab other than the Dashboard (Issues, Events, CSP, Headers, …). */
    public const SECURITY_MODULES = 'security_modules';

    /** Individual Fix, section Fix All, Dashboard Fix All and rollback. */
    public const REMEDIATION = 'remediation';

    /** The Reports tab and its CSV / print exports. */
    public const REPORTS = 'reports';

    /** The Security Suite Settings tab and its save action. */
    public const SETTINGS = 'settings';

    public function __construct(private readonly ?EditionResolver $resolver = null)
    {
    }

    /** A policy with no resolver at all: everything resolves to Free. The fail-safe fallback. */
    public static function free(): self
    {
        return new self(null);
    }

    /** The current judged record state. Never throws; a missing resolver reads as Free. */
    public function state(): EditionState
    {
        if (null === $this->resolver) {
            return EditionState::withheld(EditionState::MALFORMED);
        }

        try {
            return $this->resolver->state();
        } catch (\Throwable) {
            return EditionState::withheld(EditionState::MALFORMED);
        }
    }

    /** Re-reads the record from disk. Call after it has been replaced or removed. */
    public function reset(): void
    {
        try {
            $this->resolver?->reset();
        } catch (\Throwable) {
            // Nothing to reset if the resolver itself is unavailable.
        }
    }

    /**
     * The Security Dashboard and the analysis engine behind it. Always available — this is the Free
     * product, and it is never gated.
     */
    public function allowsDashboard(): bool
    {
        return true;
    }

    /** True only for a valid signed Pro (or unexpired Trial) record bound to a domain configured here. */
    public function isPro(): bool
    {
        $state = $this->state();

        return $state->valid && $state->isPaid();
    }

    /** The effective edition: everything that is not Pro is Free. */
    public function isFree(): bool
    {
        return !$this->isPro();
    }

    /** True when a Pro capability is granted, by its code. */
    public function allows(string $capability): bool
    {
        return match ($capability) {
            self::SECURITY_MODULES, self::REMEDIATION, self::REPORTS, self::SETTINGS => $this->isPro(),
            default => false,
        };
    }

    /**
     * The boundary check itself. Services and commands call this immediately before doing the
     * protected work, whatever checked before them.
     */
    public function mustAllow(string $capability): void
    {
        if (!$this->allows($capability)) {
            throw new EntitlementDeniedException($capability);
        }
    }

    /**
     * A short, safe status category for the administrator status panel, the dashboard badge and the
     * "Pro required" screen. It never reveals which verification step failed.
     */
    public function statusKey(): string
    {
        $state = $this->state();

        if ($state->valid) {
            if ($state->expiredFallback) {
                return 'pro_expired_free';
            }

            if ($state->isPaid()) {
                return 'trial' === $state->package ? 'trial_active' : 'pro_active';
            }

            return 'free_active';
        }

        return match ($state->reason) {
            EditionState::MISSING              => 'unlicensed',
            EditionState::REFRESH_REQUIRED     => 'refresh_required',
            EditionState::EXPIRED              => 'expired',
            EditionState::NOT_STARTED          => 'not_started',
            EditionState::DOMAIN_MISMATCH      => 'domain_mismatch',
            EditionState::NO_CONFIGURED_DOMAIN => 'no_domain',
            EditionState::NO_ANCHORS           => 'no_anchors',
            default                            => 'invalid',
        };
    }

    /**
     * The body of a refusal, for AJAX callers. Deliberately generic and identical in shape whatever
     * the internal reason was.
     *
     * @return array<string, mixed>
     */
    public function refusal(): array
    {
        return [
            'success' => false,
            'reason'  => 'edition',
            'error'   => 'This feature requires a Contao Security Suite Pro licence.',
        ];
    }
}
