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

use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;

/**
 * Applies the configured retention windows across the Security Suite's own
 * telemetry: security events, completed scan rows, resolved findings and their
 * history. Every window comes from the Settings store (with the coded fallback
 * used before the settings table exists), and every minimum is bounded so a
 * mistaken value can never wipe recent forensic data.
 *
 * Run from {@see \Vtinnovations\ContaoSecuritySuite\Command\PurgeEventsCommand}
 * and the daily {@see \Vtinnovations\ContaoSecuritySuite\Cron\RetentionCron}.
 */
final class RetentionService
{
    public function __construct(
        private readonly SecurityEventRepository $events,
        private readonly ScanRepository $scans,
        private readonly FindingRepository $findings,
        private readonly FindingHistoryRepository $findingHistory,
        private readonly SecuritySuiteSettings $settings,
        private readonly Clock $clock,
    ) {
    }

    /**
     * @param int|null $eventDaysOverride one-off override for the event window only (from the CLI --days flag)
     *
     * @return array{events: int, scans: int, findings: int, findingHistory: int, windows: array<string, int>}
     */
    public function purge(?int $eventDaysOverride = null, bool $dryRun = false): array
    {
        $now = $this->clock->now();

        $eventDays = max(7, $eventDaysOverride ?? $this->retention()->eventRetentionDays());
        $scanDays = max(30, $this->settings->scanHistoryRetentionDays());
        $findingDays = max(30, $this->settings->findingHistoryRetentionDays());

        $windows = ['events' => $eventDays, 'scans' => $scanDays, 'findings' => $findingDays];

        if ($dryRun) {
            return ['events' => 0, 'scans' => 0, 'findings' => 0, 'findingHistory' => 0, 'windows' => $windows];
        }

        $result = [
            'events' => $this->events->purgeOlderThan($now->modify('-'.$eventDays.' days')),
            'scans' => $this->scans->purgeOlderThan($now->modify('-'.$scanDays.' days')),
            'findings' => $this->findings->purgeResolvedOlderThan($now->modify('-'.$findingDays.' days')),
            'findingHistory' => $this->findingHistory->purgeOlderThan($now->modify('-'.$findingDays.' days')),
            'windows' => $windows,
        ];

        $total = $result['events'] + $result['scans'] + $result['findings'] + $result['findingHistory'];

        if ($total > 0) {
            $this->events->recordEvent(
                EventType::ConfigurationChange,
                Severity::Info,
                'info',
                'retention',
                \sprintf(
                    'Security Suite retention applied: %d event(s), %d scan(s), %d resolved finding(s), %d history row(s) removed',
                    $result['events'],
                    $result['scans'],
                    $result['findings'],
                    $result['findingHistory'],
                ),
                $windows,
            );
        }

        return $result;
    }

    private function retention(): RetentionPolicy
    {
        return $this->settings->retentionPolicy();
    }
}
