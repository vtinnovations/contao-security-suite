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

namespace Vtinnovations\ContaoSecuritySuite\LoginIntelligence;

use Vtinnovations\ContaoSecuritySuite\Enum\LoginThreatKind;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * A single suspicious login cluster identified by {@see LoginThreatAnalyzer}
 * from real recorded events.
 */
final readonly class LoginThreat
{
    public function __construct(
        public LoginThreatKind $kind,
        public Severity $severity,
        public int $attempts,
        public int $distinctIps,
        public int $distinctUsernames,
        public int $windowDays,
        public \DateTimeImmutable $lastSeen,
        public ?string $username = null,
        public ?string $ip = null,
        public bool $targetExists = false,
        public bool $targetIsAdmin = false,
    ) {
    }
}
