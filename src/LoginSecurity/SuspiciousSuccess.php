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

namespace Vtinnovations\ContaoSecuritySuite\LoginSecurity;

use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * A successful backend login that was preceded by a suspicious run of failed
 * attempts against the same account. Deserves heightened attention — it is
 * never described as a compromise, only as what was observed:
 * "Successful backend login followed N recent failed attempts."
 */
final readonly class SuspiciousSuccess
{
    public function __construct(
        public string $username,
        public ?string $ip,
        public \DateTimeImmutable $at,
        public bool $targetIsAdmin,
        public int $precedingFailures,
        public int $windowHours,
        public Severity $severity,
        public ?string $device,
    ) {
    }
}
