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
use Vtinnovations\ContaoSecuritySuite\Protection\IpBlockRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\BackendSessionRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\RequestAbuseRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\NotificationRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\ExternalEnforcementRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\SourceReputationRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\ThreatIntelligenceRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\DistributedAttackRepository;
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
        private readonly IpBlockRepository $ipBlocks,
        private readonly BackendSessionRepository $sessions,
        private readonly RequestAbuseRepository $requestAbuse,
        private readonly NotificationRepository $notifications,
        private readonly ExternalEnforcementRepository $externalBlocks,
        private readonly SourceReputationRepository $sourceReputation,
        private readonly ThreatIntelligenceRepository $intelligence,
        private readonly Clock $clock,
        private readonly ?DistributedAttackRepository $distributed = null,
    ) {
    }

    /**
     * @param int|null $eventDaysOverride one-off override for the event window only (from the CLI --days flag)
     *
     * @return array{events: int, scans: int, findings: int, findingHistory: int, ipBlocks: int, sessions: int, requestWindows: int, notifications: int, externalBlocks: int, sourceReputation: int, intelligence: int, distributedWindows: int, windows: array<string, int>}
     */
    public function purge(?int $eventDaysOverride = null, bool $dryRun = false): array
    {
        $now = $this->clock->now();

        $eventDays = max(7, $eventDaysOverride ?? $this->retention()->eventRetentionDays());
        $scanDays = max(30, $this->settings->scanHistoryRetentionDays());
        $findingDays = max(30, $this->settings->findingHistoryRetentionDays());

        $windows = ['events' => $eventDays, 'scans' => $scanDays, 'findings' => $findingDays];

        if ($dryRun) {
            return ['events' => 0, 'scans' => 0, 'findings' => 0, 'findingHistory' => 0, 'ipBlocks' => 0, 'sessions' => 0, 'requestWindows' => 0, 'notifications' => 0, 'externalBlocks' => 0, 'sourceReputation' => 0, 'intelligence' => 0, 'distributedWindows' => 0, 'windows' => $windows];
        }

        // Finished login-protection blocks share the event retention window; the sweep of
        // expired-but-still-'active' rows runs first so enforcement stays honest even before
        // physical cleanup (#38).
        $this->ipBlocks->expireStale();

        $result = [
            'events' => $this->events->purgeOlderThan($now->modify('-'.$eventDays.' days')),
            'scans' => $this->scans->purgeOlderThan($now->modify('-'.$scanDays.' days')),
            'findings' => $this->findings->purgeResolvedOlderThan($now->modify('-'.$findingDays.' days')),
            'findingHistory' => $this->findingHistory->purgeOlderThan($now->modify('-'.$findingDays.' days')),
            'ipBlocks' => $this->ipBlocks->purgeOlderThan($now->modify('-'.$eventDays.' days')),
            'sessions' => $this->sessions->purge($now->modify('-'.$eventDays.' days')->getTimestamp()),
            'requestWindows' => $this->requestAbuse->purgeOlderThan($now->modify('-'.$eventDays.' days')),
            'notifications' => $this->notifications->purgeOlderThan($now->modify('-'.$eventDays.' days')),
            'externalBlocks' => $this->externalBlocks->purgeOlderThan($now->modify('-'.$eventDays.' days')),
            'sourceReputation' => $this->sourceReputation->purgeOlderThan($now->modify('-'.$eventDays.' days')),
            'intelligence' => $this->intelligence->purgeOlderThan($now->modify('-'.$eventDays.' days')),
            'distributedWindows' => $this->distributed?->purgeOlderThan($now->getTimestamp() - 7200) ?? 0,
            'windows' => $windows,
        ];

        $total = $result['events'] + $result['scans'] + $result['findings'] + $result['findingHistory'] + $result['ipBlocks']
            + $result['sessions'] + $result['requestWindows'] + $result['notifications']
            + $result['externalBlocks'] + $result['sourceReputation'] + $result['intelligence'];
        $total += $result['distributedWindows'];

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
