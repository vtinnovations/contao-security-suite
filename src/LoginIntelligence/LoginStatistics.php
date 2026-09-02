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

use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\DashboardRange;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Model\AttackSource;
use Vtinnovations\ContaoSecuritySuite\Model\TargetedUsername;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserLookup;

/**
 * Real backend login statistics derived from persisted events. Every number is
 * computed from actual recorded activity; where there is no data it returns
 * zero, never a fabricated value.
 */
final class LoginStatistics
{
    public function __construct(
        private readonly SecurityEventRepository $events,
        private readonly BackendUserLookup $userLookup,
        private readonly Clock $clock,
    ) {
    }

    public function failedLogins(DashboardRange $range): int
    {
        return $this->events->countFailedLoginsSince($this->since($range));
    }

    public function successfulLogins(DashboardRange $range): int
    {
        return $this->events->countSuccessfulLoginsSince($this->since($range));
    }

    /**
     * Failed-login counts per x-axis bucket for the given range.
     *
     * @return list<int>
     */
    public function failedLoginSeries(DashboardRange $range): array
    {
        $now = $this->clock->now();

        return $this->events->failedLoginBuckets(
            $now->modify('-'.$range->windowSeconds().' seconds'),
            $now,
            $range->bucketSeconds(),
        );
    }

    /**
     * @return list<TargetedUsername>
     */
    public function topTargetedUsernames(DashboardRange $range, int $limit = 6): array
    {
        $out = [];

        foreach ($this->events->topTargetedUsernames($this->since($range), $limit) as $row) {
            // Re-resolve current account state so "valid administrator" reflects
            // reality now, not only what was true at attack time.
            $info = $this->userLookup->resolve($row['username']);

            $out[] = new TargetedUsername(
                username: $row['username'],
                attempts: $row['attempts'],
                classification: $info->classification(),
            );
        }

        return $out;
    }

    /**
     * @return list<AttackSource>
     */
    public function attackSources(DashboardRange $range, int $limit = 6): array
    {
        $out = [];

        foreach ($this->events->attackSources($this->since($range), $limit) as $row) {
            $out[] = new AttackSource(
                ip: $row['ip'],
                events: $row['events'],
                lastSeen: (new \DateTimeImmutable())->setTimestamp($row['lastSeen']),
                severity: $this->sourceSeverity($row['events'], $row['distinctUsernames']),
                // GeoIP / ASN lookups are deliberately out of scope for this stage.
                country: null,
                network: null,
            );
        }

        return $out;
    }

    public function monitoringSince(): ?\DateTimeImmutable
    {
        return $this->events->earliestEventTime();
    }

    private function since(DashboardRange $range): \DateTimeImmutable
    {
        return $this->clock->now()->modify('-'.$range->windowSeconds().' seconds');
    }

    private function sourceSeverity(int $events, int $distinctUsernames): Severity
    {
        return match (true) {
            $events >= 100 || $distinctUsernames >= 8 => Severity::High,
            $events >= 25 || $distinctUsernames >= 4 => Severity::Warning,
            default => Severity::Low,
        };
    }
}
