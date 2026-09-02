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

namespace Vtinnovations\ContaoSecuritySuite\Enum;

/**
 * Lifecycle of a security finding.
 *
 *  - Open / Resolved / RemediationPending are driven by audit scans.
 *  - Ignored / RiskAccepted are deliberate administrator decisions and are
 *    never changed by a scan (only by a person, or — for a lapsed risk
 *    acceptance — by the expiry sweep, which moves it back to Open).
 */
enum FindingStatus: string
{
    case Open = 'open';
    case RemediationPending = 'remediation_pending';
    case Resolved = 'resolved';
    case Ignored = 'ignored';
    case RiskAccepted = 'risk_accepted';

    public function token(): string
    {
        return match ($this) {
            self::Open => 'warning',
            self::RemediationPending => 'info',
            self::Resolved => 'positive',
            self::Ignored, self::RiskAccepted => 'neutral',
        };
    }

    /** Still counts as needing attention on the dashboard / issue counters. */
    public function isActionable(): bool
    {
        return self::Open === $this || self::RemediationPending === $this;
    }

    /** Set by a person, not a scan. Scans leave these untouched. */
    public function isManual(): bool
    {
        return self::Ignored === $this || self::RiskAccepted === $this;
    }

    /**
     * The statuses the Issues filter offers, plus a virtual "all".
     *
     * @return list<string>
     */
    public static function filterValues(): array
    {
        return ['open', 'resolved', 'ignored', 'risk_accepted', 'remediation_pending', 'all'];
    }
}
