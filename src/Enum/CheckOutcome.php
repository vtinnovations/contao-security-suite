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
 * The result of running one security check.
 *
 *  - Passed / Warning / Failed contribute to the score (full / half / no credit).
 *  - Info is excluded from scoring: it reports state without a pass/fail verdict.
 *  - Error means the check could not run and is excluded from scoring — it is
 *    never treated as "secure" or "insecure".
 */
enum CheckOutcome: string
{
    case Passed = 'passed';
    case Warning = 'warning';
    case Failed = 'failed';
    case Info = 'info';
    case Error = 'error';

    public function countsTowardScore(): bool
    {
        return self::Passed === $this || self::Warning === $this || self::Failed === $this;
    }

    /** Fraction of the check's weight earned (only meaningful when {@see countsTowardScore()}). */
    public function scoreFraction(): float
    {
        return match ($this) {
            self::Passed => 1.0,
            self::Warning => 0.5,
            default => 0.0,
        };
    }

    /** Whether this outcome should be persisted as an open finding. */
    public function producesFinding(): bool
    {
        return self::Warning === $this || self::Failed === $this;
    }
}
