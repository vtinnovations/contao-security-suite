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

namespace Vtinnovations\ContaoSecuritySuite\Persistence;

/**
 * The single source of truth for finding counts, shared by the dashboard and
 * the Security Issues screen so they can never disagree (#12).
 *
 * Severity counts (critical/high/medium/low) are for *actionable* findings
 * (open + remediation pending). Status counts cover the whole store.
 */
final readonly class FindingStats
{
    public function __construct(
        public int $critical = 0,
        public int $high = 0,
        public int $medium = 0,
        public int $low = 0,
        public int $open = 0,
        public int $remediationPending = 0,
        public int $resolved = 0,
        public int $ignored = 0,
        public int $riskAccepted = 0,
    ) {
    }

    public static function empty(): self
    {
        return new self();
    }

    /** Actionable findings (open + remediation pending). */
    public function actionable(): int
    {
        return $this->open + $this->remediationPending;
    }

    /**
     * @return array{critical: int, high: int, medium: int, low: int}
     */
    public function severityTiers(): array
    {
        return ['critical' => $this->critical, 'high' => $this->high, 'medium' => $this->medium, 'low' => $this->low];
    }
}
