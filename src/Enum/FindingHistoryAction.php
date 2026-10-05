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
 * A meaningful transition in a finding's lifecycle, persisted to
 * tl_secsuite_finding_history. Only real state changes are recorded — an
 * unchanged re-detection by a later scan does not add a row.
 */
enum FindingHistoryAction: string
{
    case Detected = 'detected';
    case Resolved = 'resolved';
    case Reopened = 'reopened';
    case Ignored = 'ignored';
    case RiskAccepted = 'risk_accepted';
    case RiskAcceptanceExpired = 'risk_expired';
    case ReopenedManually = 'reopened_manually';
    case Remediated = 'remediated';
    case RemediationAttemptFailed = 'remediation_failed';
    case RemediationRolledBack = 'remediation_rolled_back';
    case RemediationPending = 'remediation_pending';

    public function labelKey(): string
    {
        return match ($this) {
            self::Detected => 'detected',
            self::Resolved => 'resolved',
            self::Reopened => 'reopened',
            self::Ignored => 'ignored',
            self::RiskAccepted => 'riskAccepted',
            self::RiskAcceptanceExpired => 'riskExpired',
            self::ReopenedManually => 'reopenedManually',
            self::Remediated => 'remediated',
            self::RemediationAttemptFailed => 'remediationFailed',
            self::RemediationRolledBack => 'remediationRolledBack',
            self::RemediationPending => 'remediationPending',
        };
    }

    public function token(): string
    {
        return match ($this) {
            self::Resolved, self::Remediated => 'positive',
            self::Detected, self::Reopened, self::RemediationPending => 'warning',
            self::RiskAcceptanceExpired, self::RemediationAttemptFailed => 'high',
            self::Ignored, self::RiskAccepted, self::ReopenedManually, self::RemediationRolledBack => 'neutral',
        };
    }
}
