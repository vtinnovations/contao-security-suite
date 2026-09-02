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
 * A source IP that generated failed backend logins. Only locally derivable
 * facts — country / ASN / proxy / Tor are deliberately "unavailable" until a
 * threat-intelligence integration exists, and are not invented.
 */
final readonly class SourceAddress
{
    public function __construct(
        public string $ip,
        public int $attempts,
        public int $distinctUsernames,
        public \DateTimeImmutable $firstSeen,
        public \DateTimeImmutable $lastSeen,
        public bool $succeededAfterFailures,
        public Severity $severity,
    ) {
    }
}
