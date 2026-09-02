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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Fixtures;

use Vtinnovations\ContaoSecuritySuite\Enum\ControlStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\DashboardRange;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\SecurityDiscipline;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Enum\UsernameClassification;
use Vtinnovations\ContaoSecuritySuite\Model\ActivityChart;
use Vtinnovations\ContaoSecuritySuite\Model\ActivityChartSet;
use Vtinnovations\ContaoSecuritySuite\Model\ActivitySeries;
use Vtinnovations\ContaoSecuritySuite\Model\AttackSource;
use Vtinnovations\ContaoSecuritySuite\Model\CspSummary;
use Vtinnovations\ContaoSecuritySuite\Model\DashboardData;
use Vtinnovations\ContaoSecuritySuite\Model\FindingsBreakdown;
use Vtinnovations\ContaoSecuritySuite\Model\KpiCard;
use Vtinnovations\ContaoSecuritySuite\Model\LoginIntelligence;
use Vtinnovations\ContaoSecuritySuite\Model\ScanStatus;
use Vtinnovations\ContaoSecuritySuite\Model\ScoreCategory;
use Vtinnovations\ContaoSecuritySuite\Model\SecurityControl;
use Vtinnovations\ContaoSecuritySuite\Model\SecurityEvent;
use Vtinnovations\ContaoSecuritySuite\Model\SecurityFinding;
use Vtinnovations\ContaoSecuritySuite\Model\SecurityScore;
use Vtinnovations\ContaoSecuritySuite\Model\SiteScope;
use Vtinnovations\ContaoSecuritySuite\Model\TargetedUsername;
use Vtinnovations\ContaoSecuritySuite\Model\TrendPoint;
use Vtinnovations\ContaoSecuritySuite\Model\TrendSeries;

/**
 * Builds representative {@see DashboardData} instances for presenter and
 * template tests. Test fixture only — not production data.
 */
final class DashboardDataFactory
{
    public static function populated(): DashboardData
    {
        $now = new \DateTimeImmutable('2026-08-29 09:32:00');

        return new DashboardData(
            selectedSiteId: 'all',
            sites: [new SiteScope('all', 'All websites', null, true), new SiteScope('root-1', 'example.com')],
            score: new SecurityScore(74, 70, $now->modify('-2 hours'), [
                new ScoreCategory('authentication', 'authentication', 65, 'security_suite_login', 60),
                new ScoreCategory('csp', 'csp', 50, 'security_suite_csp', 50),
                new ScoreCategory('extensions', 'extensions', null, 'security_suite_extensions', null, false),
            ], 10),
            kpis: [
                new KpiCard('criticalFindings', 'criticalFindings', 1, Severity::Critical, SecurityDiscipline::Audit, 0, 'sinceLastScan', 'security_suite_issues'),
                KpiCard::notMonitored('cspViolations24h', 'cspViolations24h', SecurityDiscipline::Monitor, 'security_suite_csp'),
            ],
            activity: new ActivityChartSet([
                DashboardRange::Last7Days->value => new ActivityChart(DashboardRange::Last7Days, ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'], [
                    new ActivitySeries('failed_logins', 'failedLogins', 'high', [2, 5, 3, 9, 4, 1, 0]),
                ]),
                DashboardRange::Last24Hours->value => new ActivityChart(DashboardRange::Last24Hours, array_fill(0, 12, '00:00'), [
                    new ActivitySeries('failed_logins', 'failedLogins', 'high', array_fill(0, 12, 1)),
                ]),
                DashboardRange::Last30Days->value => new ActivityChart(DashboardRange::Last30Days, array_fill(0, 30, '1 Aug'), [
                    new ActivitySeries('failed_logins', 'failedLogins', 'high', array_fill(0, 30, 2)),
                ]),
            ]),
            findingsBreakdown: new FindingsBreakdown(1, 2, 1, 0),
            findings: [
                new SecurityFinding('1', 'authentication', Severity::High, FindingStatus::Open, '2 of 3 administrators do not use 2FA', 'Enable 2FA.', ['3 admins', '1 with 2FA'], 'tl_user', $now->modify('-3 days'), $now->modify('-2 hours'), true, SecurityDiscipline::Audit, 'security_suite_users'),
            ],
            loginIntelligence: new LoginIntelligence(25, 'xyz', 'Last 3 days', 8, 0, 'Possible credential-stuffing activity: 25 failed logins from 8 addresses.', Severity::High, new TrendSeries('t', [new TrendPoint('0', 2), new TrendPoint('1', 9)]), ['view_events'], SecurityDiscipline::Monitor),
            targetedUsernames: [new TargetedUsername('admin', 42, UsernameClassification::Unknown)],
            attackSources: [new AttackSource('203.0.113.9', 42, $now->modify('-1 hour'), Severity::Warning)],
            recentEvents: [new SecurityEvent('1', $now->modify('-11 minutes'), EventType::LoginFailed, Severity::Warning, 'Failed backend login for username "admin"', '17 occurrences', 'admin', '203.0.113.9', 'backend_firewall')],
            timeline: [new SecurityEvent('2', $now->modify('-1 hour'), EventType::ScanCompleted, Severity::Info, 'Security audit scan completed', null, null, null, 'scan')],
            controls: [
                new SecurityControl('csp', 'csp', ControlStatus::NeedsAttention, 'Report-Only on 1 of 2 roots', null, SecurityDiscipline::Audit, 'security_suite_csp', 'cspReportOnlySome', [1, 2]),
                new SecurityControl('file_integrity', 'fileIntegrity', ControlStatus::NotMonitored, 'Not monitored yet', null, SecurityDiscipline::Monitor, 'security_suite_files', 'notMonitoredYet'),
            ],
            csp: new CspSummary('enforce', true, 2, 1, 1, 1, [['label' => 'example.com', 'mode' => 'enforce', 'managed' => true], ['label' => 'example.de', 'mode' => 'off', 'managed' => false]], 'security_suite_csp'),
            scoreTrend: new TrendSeries('history', [new TrendPoint('01.08.', 70), new TrendPoint('15.08.', 72), new TrendPoint('29.08.', 74)]),
            scan: new ScanStatus(true, $now->modify('-2 hours'), 10, 6, 2, 1, 1, 74, 240, 'manual'),
            isDemoData: false,
            monitoringSince: $now->modify('-9 days'),
        );
    }

    public static function empty(): DashboardData
    {
        $now = new \DateTimeImmutable('2026-08-29 09:32:00');

        return new DashboardData(
            selectedSiteId: 'all',
            sites: [new SiteScope('all', 'All websites', null, true)],
            score: new SecurityScore(null, null, null, [
                new ScoreCategory('authentication', 'authentication', null, 'security_suite_login', null, true),
                new ScoreCategory('extensions', 'extensions', null, 'security_suite_extensions', null, false),
            ], 10),
            kpis: [KpiCard::notMonitored('vulnerablePackages', 'vulnerablePackages', SecurityDiscipline::Audit, 'security_suite_extensions')],
            activity: new ActivityChartSet([
                DashboardRange::Last7Days->value => new ActivityChart(DashboardRange::Last7Days, ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'], [
                    new ActivitySeries('failed_logins', 'failedLogins', 'high', [0, 0, 0, 0, 0, 0, 0]),
                ]),
                DashboardRange::Last24Hours->value => new ActivityChart(DashboardRange::Last24Hours, array_fill(0, 12, '00:00'), [new ActivitySeries('failed_logins', 'failedLogins', 'high', array_fill(0, 12, 0))]),
                DashboardRange::Last30Days->value => new ActivityChart(DashboardRange::Last30Days, array_fill(0, 30, '1 Aug'), [new ActivitySeries('failed_logins', 'failedLogins', 'high', array_fill(0, 30, 0))]),
            ]),
            findingsBreakdown: new FindingsBreakdown(0, 0, 0, 0),
            findings: [],
            loginIntelligence: null,
            targetedUsernames: [],
            attackSources: [],
            recentEvents: [],
            timeline: [],
            controls: [new SecurityControl('csp', 'csp', ControlStatus::NotConfigured, 'No website roots', null, SecurityDiscipline::Audit, 'security_suite_csp', 'noRoots')],
            csp: new CspSummary('off', false, 0, 0, 0, 0, [], 'security_suite_csp'),
            scoreTrend: new TrendSeries('history', []),
            scan: ScanStatus::neverRun(10),
            isDemoData: false,
            monitoringSince: null,
        );
    }
}
