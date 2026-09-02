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
 * The single place the security-event retention window is defined. Stage 2 uses
 * a fixed default supplied as a container parameter
 * (contao_security_suite.event_retention_days, default 90) so a later Settings
 * screen can make it user-configurable without touching call sites.
 *
 * The purge command removes events last seen before {@see self::cutoff()};
 * nothing deletes recent forensic data automatically.
 */
final class RetentionPolicy
{
    private const MINIMUM_DAYS = 7;

    private int $eventDays;

    public function __construct(int $eventRetentionDays = 90)
    {
        $this->eventDays = max(self::MINIMUM_DAYS, $eventRetentionDays);
    }

    public function eventRetentionDays(): int
    {
        return $this->eventDays;
    }

    public function cutoff(\DateTimeImmutable $now, ?int $overrideDays = null): \DateTimeImmutable
    {
        $days = null !== $overrideDays ? max(self::MINIMUM_DAYS, $overrideDays) : $this->eventDays;

        return $now->modify('-'.$days.' days');
    }
}
