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
 * A SIGNED VALID LICENCE IS REQUIRED FOR EVERY EDITION. There are three states:
 *
 *   UNLICENSED — no valid signed record at all (none stored, invalid, revoked, expired without a Free
 *                entitlement, domain mismatch, …). Nothing is *run*: no audit scan, no remediation, no
 *                Pro area. The dashboard still opens and says a licence is required; previously stored
 *                findings, events and history are only read, never deleted.
 *   FREE       — a valid signed Free record (or a lapsed Pro record whose signed `free_available`
 *                keeps the documented Free feature set). The Security Dashboard and the analysis
 *                behind it (audit scan, scoring, findings) work; nothing that changes site
 *                configuration does.
 *   PRO        — a valid signed `pro` (or unexpired `trial`) record bound to a domain configured here.
 *                Every tab, every remediation action, every export.
 *
 * {@see self::canAnalyse()} = valid Free OR valid Pro; {@see self::canUsePro()} = valid Pro.
 * Failure is fail-safe in the *restrictive* direction: if evaluation throws, nothing is licensed.
 */
final class EntitlementPolicy
{
    /** Every Security Suite tab other than the Dashboard (Issues, Events, CSP, Headers, …). */
    public const SECURITY_MODULES = 'security_modules';

    /** Individual Fix, section Fix All, Dashboard Fix All and rollback. */
    public const REMEDIATION = 'remediation';

    /** Running an audit scan (manual, CLI, scheduled): any valid signed licence, Free or Pro. */
    public const ANALYSE = 'analyse';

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

    /** A valid signed Free licence is in force (a valid Pro licence is *not* "Free"). */
    public function isFree(): bool
    {
        $state = $this->state();

        return $state->valid && !$state->isPaid();
    }

    /** No valid signed licence of any edition. Unlicensed is NOT Free. */
    public function isUnlicensed(): bool
    {
        return !$this->state()->valid;
    }

    /** May an audit scan run? Valid Free OR valid Pro — never an unlicensed installation. */
    public function canAnalyse(): bool
    {
        return $this->state()->valid;
    }

    /** May Pro capabilities be used? Valid Pro only. */
    public function canUsePro(): bool
    {
        return $this->isPro();
    }

    /** True when a Pro capability is granted, by its code. */
    public function allows(string $capability): bool
    {
        return match ($capability) {
            self::ANALYSE => $this->canAnalyse(),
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
            EditionState::REVOKED             => 'revoked',
            EditionState::LEASE_EXPIRED       => 'lease_expired',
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
