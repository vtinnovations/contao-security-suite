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

namespace Vtinnovations\ContaoSecuritySuite\Remediation;

/**
 * Whether a handler can currently run against a finding — the precondition
 * check the coordinator runs before applying (#11 step 3).
 */
final readonly class RemediationEligibility
{
    private function __construct(
        public bool $eligible,
        public ?string $reason,
    ) {
    }

    public static function yes(): self
    {
        return new self(true, null);
    }

    public static function no(string $reason): self
    {
        return new self(false, $reason);
    }
}
