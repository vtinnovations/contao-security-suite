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

use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;

/**
 * A lightweight application-level lock so two administrators cannot start a bulk
 * remediation at the same time (#33). It reuses the generic snapshot store —
 * no dedicated queue. A lock older than {@see self::TTL_SECONDS} is considered
 * stale (the process that took it died) and can be taken over.
 */
final class RemediationLock
{
    private const KIND = 'remediation.lock';
    private const TTL_SECONDS = 600;

    public function __construct(
        private readonly SnapshotRepository $snapshots,
        private readonly Clock $clock,
    ) {
    }

    public function acquire(string $scope, string $actor): bool
    {
        $existing = $this->snapshots->latest(self::KIND, 'bulk');
        $now = $this->clock->now()->getTimestamp();

        if (null !== $existing && ($now - $existing->capturedAt->getTimestamp()) < self::TTL_SECONDS) {
            return false;
        }

        $this->snapshots->store(self::KIND, 'bulk', 'held', 'scope='.$scope.' by '.$actor, ['scope' => $scope, 'actor' => $actor]);

        return true;
    }

    public function release(): void
    {
        $this->snapshots->delete(self::KIND, 'bulk');
    }

    public function isHeld(): bool
    {
        $existing = $this->snapshots->latest(self::KIND, 'bulk');

        return null !== $existing
            && ($this->clock->now()->getTimestamp() - $existing->capturedAt->getTimestamp()) < self::TTL_SECONDS;
    }
}
