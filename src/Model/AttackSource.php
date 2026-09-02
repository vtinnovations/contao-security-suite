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

namespace Vtinnovations\ContaoSecuritySuite\Model;

use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * A ranked attack source. `country` / `network` are approximate lookups, never
 * proof of attacker identity, and are presented as such.
 */
final readonly class AttackSource
{
    public function __construct(
        public string $ip,
        public int $events,
        public \DateTimeImmutable $lastSeen,
        public Severity $severity,
        public ?string $country = null,
        public ?string $network = null,
    ) {
    }
}
