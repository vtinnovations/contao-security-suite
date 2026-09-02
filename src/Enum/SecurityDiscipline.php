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
 * The three conceptual classes every current and future Security Suite feature
 * belongs to. The UI uses this so administrators can tell what a signal means:
 *
 *  - Monitor  observes security events and suspicious behaviour;
 *  - Audit    evaluates whether configuration and posture are safe;
 *  - Protect  actively changes, blocks, enforces or remediates something.
 *
 * A finding or event must never imply that the suite actively prevented
 * something unless its discipline is {@see self::Protect} and it really did.
 */
enum SecurityDiscipline: string
{
    case Monitor = 'monitor';
    case Audit = 'audit';
    case Protect = 'protect';

    public function icon(): string
    {
        return match ($this) {
            self::Monitor => 'discipline-monitor',
            self::Audit => 'discipline-audit',
            self::Protect => 'discipline-protect',
        };
    }
}
