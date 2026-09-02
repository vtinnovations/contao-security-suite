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

use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\LoginIntelligence\DetectionThresholds;
use Vtinnovations\ContaoSecuritySuite\Persistence\EventRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;

/**
 * Correlates recorded successful backend logins with the failed attempts that
 * immediately preceded them for the same account.
 *
 * A success that follows a run of failures ("Successful backend login followed
 * N recent failed attempts") is highlighted for attention. It is never labelled
 * a compromise — only what was observed is stated.
 *
 * The recent-success list is bounded, so the per-success failure lookup is a
 * fixed, small number of queries — not an unbounded N+1.
 */
final class LoginSuccessAnalyzer
{
    private const RECENT_LIMIT = 12;

    public function __construct(
        private readonly SecurityEventRepository $events,
        private readonly Clock $clock,
        private readonly ?DetectionThresholds $thresholds = null,
    ) {
    }

    /**
     * @return list<RecentSuccess>
     */
    public function recentSuccesses(int $limit = self::RECENT_LIMIT): array
    {
        $thresholds = $this->thresholds ?? new DetectionThresholds();
        $since = $this->clock->now()->modify('-30 days');
        $out = [];

        foreach ($this->events->recentSuccessfulLogins($since, $limit) as $success) {
            $out[] = new RecentSuccess(
                username: (string) $success->username,
                at: $success->lastSeen,
                ip: $success->ip,
                isAdmin: $success->targetIsAdmin,
                device: DeviceSummary::of($success->userAgent),
                precedingFailures: $this->precedingFailures($success, $thresholds->successCorrelationHours),
            );
        }

        return $out;
    }

    /**
     * The suspicious subset of a recent-success list — a success that followed a
     * run of failures against the same account.
     *
     * @param list<RecentSuccess> $recent
     *
     * @return list<SuspiciousSuccess>
     */
    public function suspiciousSuccesses(array $recent): array
    {
        $thresholds = $this->thresholds ?? new DetectionThresholds();
        $out = [];

        foreach ($recent as $success) {
            if ($success->precedingFailures < $thresholds->successAfterFailuresThreshold) {
                continue;
            }

            $out[] = new SuspiciousSuccess(
                username: $success->username,
                ip: $success->ip,
                at: $success->at,
                targetIsAdmin: $success->isAdmin,
                precedingFailures: $success->precedingFailures,
                windowHours: $thresholds->successCorrelationHours,
                severity: $this->severity($success),
                device: $success->device,
            );
        }

        return $out;
    }

    private function precedingFailures(EventRecord $success, int $windowHours): int
    {
        if (null === $success->username) {
            return 0;
        }

        return $this->events->countFailedLogins(
            $success->username,
            null,
            $success->lastSeen->modify('-'.max(1, $windowHours).' hours'),
            $success->lastSeen,
        );
    }

    private function severity(RecentSuccess $success): Severity
    {
        if ($success->isAdmin) {
            return $success->precedingFailures >= 30 ? Severity::Critical : Severity::High;
        }

        return $success->precedingFailures >= 40 ? Severity::High : Severity::Medium;
    }
}
