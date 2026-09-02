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

namespace Vtinnovations\ContaoSecuritySuite\Dashboard;

use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\DashboardRange;
use Vtinnovations\ContaoSecuritySuite\Enum\SecurityDiscipline;
use Vtinnovations\ContaoSecuritySuite\LoginIntelligence\LoginStatistics;
use Vtinnovations\ContaoSecuritySuite\LoginIntelligence\LoginThreat;
use Vtinnovations\ContaoSecuritySuite\LoginIntelligence\LoginThreatAnalyzer;
use Vtinnovations\ContaoSecuritySuite\LoginIntelligence\LoginThreatNarrator;
use Vtinnovations\ContaoSecuritySuite\Model\ActivityChart;
use Vtinnovations\ContaoSecuritySuite\Model\ActivityChartSet;
use Vtinnovations\ContaoSecuritySuite\Model\ActivitySeries;
use Vtinnovations\ContaoSecuritySuite\Model\LoginIntelligence;
use Vtinnovations\ContaoSecuritySuite\Model\TrendPoint;
use Vtinnovations\ContaoSecuritySuite\Model\TrendSeries;

/**
 * Assembles the login-intelligence dashboard data from real recorded backend
 * login events: the activity chart (failed logins per bucket), the single most
 * significant suspicious cluster, the targeted-username list and attack sources.
 *
 * The activity chart currently carries only the "failed logins" series because
 * that is the only monitor implemented; suspicious-request, CSP-violation and
 * blocked-attempt series appear as their monitors are built.
 */
final class LoginSectionBuilder
{
    public function __construct(
        private readonly LoginStatistics $statistics,
        private readonly LoginThreatAnalyzer $analyzer,
        private readonly LoginThreatNarrator $narrator,
        private readonly Clock $clock,
    ) {
    }

    public function build(): LoginSection
    {
        return new LoginSection(
            activity: $this->activity(),
            loginIntelligence: $this->intelligence($this->analyzer->analyse()),
            targetedUsernames: $this->statistics->topTargetedUsernames(DashboardRange::Last30Days, 6),
            attackSources: $this->statistics->attackSources(DashboardRange::Last30Days, 6),
            failedLast24h: $this->statistics->failedLogins(DashboardRange::Last24Hours),
            failedLast7d: $this->statistics->failedLogins(DashboardRange::Last7Days),
            failedLast30d: $this->statistics->failedLogins(DashboardRange::Last30Days),
            successfulLast7d: $this->statistics->successfulLogins(DashboardRange::Last7Days),
            monitoringSince: $this->statistics->monitoringSince(),
        );
    }

    private function activity(): ActivityChartSet
    {
        $charts = [];

        foreach (DashboardRange::cases() as $range) {
            $values = $this->statistics->failedLoginSeries($range);

            $charts[$range->value] = new ActivityChart(
                range: $range,
                buckets: $this->bucketLabels($range, \count($values)),
                series: [
                    new ActivitySeries('failed_logins', 'failedLogins', 'high', $values),
                ],
            );
        }

        return new ActivityChartSet($charts);
    }

    /**
     * @return list<string>
     */
    private function bucketLabels(DashboardRange $range, int $count): array
    {
        $now = $this->clock->now();
        $bucket = $range->bucketSeconds();
        $labels = [];

        for ($i = $count - 1; $i >= 0; --$i) {
            $at = $now->modify('-'.($i * $bucket).' seconds');
            $labels[] = DashboardRange::Last24Hours === $range ? $at->format('H:i') : $at->format('j M');
        }

        return $labels;
    }

    private function intelligence(?LoginThreat $threat): ?LoginIntelligence
    {
        if (null === $threat) {
            return null;
        }

        $sparkValues = $this->statistics->failedLoginSeries(DashboardRange::Last7Days);
        $points = [];

        foreach ($sparkValues as $index => $value) {
            $points[] = new TrendPoint((string) $index, $value);
        }

        return new LoginIntelligence(
            failedAttempts: $threat->attempts,
            username: $threat->username ?? ('IP '.($threat->ip ?? 'unknown')),
            // Localised in the backend where TL_LANG is loaded; falls back to
            // English elsewhere (e.g. the CLI scan, where it is not displayed).
            periodLabel: \sprintf(
                (string) ($GLOBALS['TL_LANG']['MSC']['securitySuite']['login']['periodDays'] ?? 'Last %d days'),
                $threat->windowDays,
            ),
            distinctIps: $threat->distinctIps,
            distinctCountries: 0,
            assessment: $this->narrator->assessment($threat),
            severity: $threat->severity,
            sparkline: new TrendSeries('login-threat', $points),
            suggestedActions: ['view_events', 'add_to_watchlist', 'require_2fa'],
            discipline: SecurityDiscipline::Monitor,
        );
    }

}
