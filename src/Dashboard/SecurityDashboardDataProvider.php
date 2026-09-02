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
use Vtinnovations\ContaoSecuritySuite\Enum\SecurityDiscipline;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Model\DashboardData;
use Vtinnovations\ContaoSecuritySuite\Model\FindingsBreakdown;
use Vtinnovations\ContaoSecuritySuite\Extensions\DependencyAudit;
use Vtinnovations\ContaoSecuritySuite\Model\KpiCard;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;

/**
 * The real Security Dashboard data source. It composes the persistence
 * repositories, the login-intelligence services and the live configuration
 * inspectors into one {@see DashboardData}; it never queries a table directly
 * and never runs a security scan (that only happens on the "Run scan" action
 * or the CLI command).
 *
 * Every value it returns is real: recorded events, persisted scans/findings, or
 * current configuration and user data. Areas not yet monitored are represented
 * as such rather than filled with invented numbers.
 */
final class SecurityDashboardDataProvider implements DashboardDataProviderInterface
{
    public function __construct(
        private readonly SecuritySuiteSites $sites,
        private readonly AuditSectionBuilder $audit,
        private readonly LoginSectionBuilder $login,
        private readonly ControlSectionBuilder $controls,
        private readonly EventMapper $events,
        private readonly SecurityEventRepository $eventRepository,
        private readonly SnapshotRepository $snapshots,
        private readonly Clock $clock,
    ) {
    }

    public function getDashboardData(?string $siteId = null): DashboardData
    {
        $selected = $this->sites->resolve($siteId);
        $now = $this->clock->now();

        $audit = $this->audit->build();
        $login = $this->login->build();
        $controls = $this->controls->build();

        $monitoringSince = $login->monitoringSince ?? $this->eventRepository->earliestEventTime();

        return new DashboardData(
            selectedSiteId: $selected->id,
            sites: $this->sites->sites(),
            score: $audit->score,
            kpis: $this->kpis($audit, $login),
            activity: $login->activity,
            findingsBreakdown: $audit->findingsBreakdown,
            findings: $audit->findings,
            loginIntelligence: $login->loginIntelligence,
            targetedUsernames: $login->targetedUsernames,
            attackSources: $login->attackSources,
            recentEvents: $this->events->recent(8),
            timeline: $this->events->timeline($now->modify('-14 days'), 25),
            controls: $controls->controls,
            csp: $controls->csp,
            scoreTrend: $audit->scoreTrend,
            scan: $audit->scan,
            isDemoData: false,
            monitoringSince: $monitoringSince,
        );
    }

    public function getSites(): array
    {
        return $this->sites->sites();
    }

    /**
     * @return list<KpiCard>
     */
    private function kpis(AuditSection $audit, LoginSection $login): array
    {
        $b = $audit->findingsBreakdown;
        $prev = $audit->previousFindingsBreakdown;
        $issues = SecuritySuiteModule::Issues->value;

        return [
            new KpiCard('criticalFindings', 'criticalFindings', $b->critical, $b->critical > 0 ? Severity::Critical : Severity::Healthy, SecurityDiscipline::Audit, $this->delta($b->critical, $prev?->critical), 'sinceLastScan', $issues),
            new KpiCard('highFindings', 'highFindings', $b->high, $b->high > 0 ? Severity::High : Severity::Healthy, SecurityDiscipline::Audit, $this->delta($b->high, $prev?->high), 'sinceLastScan', $issues),
            new KpiCard('openFindings', 'openFindings', $b->total(), $b->total() > 0 ? Severity::Warning : Severity::Healthy, SecurityDiscipline::Audit, $this->delta($b->total(), $prev?->total()), 'sinceLastScan', $issues),
            new KpiCard('failedLogins24h', 'failedLogins24h', $login->failedLast24h, $this->loginSeverity($login->failedLast24h), SecurityDiscipline::Monitor, null, 'lastDay', SecuritySuiteModule::Login->value),
            new KpiCard('failedLogins7d', 'failedLogins7d', $login->failedLast7d, $this->loginSeverity($login->failedLast7d), SecurityDiscipline::Monitor, null, 'last7Days', SecuritySuiteModule::Login->value),
            new KpiCard('backendLogins7d', 'backendLogins7d', $login->successfulLast7d, Severity::Healthy, SecurityDiscipline::Monitor, null, 'last7Days', SecuritySuiteModule::Login->value),
            new KpiCard('events24h', 'events24h', $this->eventRepository->countEventsSince($this->clock->now()->modify('-1 day')), Severity::Info, SecurityDiscipline::Monitor, null, 'lastDay', SecuritySuiteModule::Events->value),
            KpiCard::notMonitored('cspViolations24h', 'cspViolations24h', SecurityDiscipline::Monitor, SecuritySuiteModule::Csp->value),
            $this->vulnerablePackagesKpi(),
            $this->lastScanKpi($audit),
        ];
    }

    /**
     * Real vulnerable-package count from the last dependency audit. When the
     * audit has never run, or could not run, the card stays "not monitored" —
     * it is never shown as 0 / healthy on the strength of a failed check.
     */
    private function vulnerablePackagesKpi(): KpiCard
    {
        $module = SecuritySuiteModule::Extensions->value;
        $snapshot = $this->snapshots->latest(DependencyAudit::SNAPSHOT_KIND);

        if (null === $snapshot || !\in_array($snapshot->status, ['clean', 'vulnerable'], true)) {
            return KpiCard::notMonitored('vulnerablePackages', 'vulnerablePackages', SecurityDiscipline::Audit, $module);
        }

        $count = \count((array) ($snapshot->payload['advisories'] ?? []));

        return new KpiCard(
            'vulnerablePackages',
            'vulnerablePackages',
            $count,
            $count > 0 ? Severity::Critical : Severity::Healthy,
            SecurityDiscipline::Audit,
            null,
            'sinceLastScan',
            $module,
        );
    }

    private function lastScanKpi(AuditSection $audit): KpiCard
    {
        if (!$audit->scan->hasRun || null === $audit->scan->lastRun) {
            return new KpiCard('lastScan', 'lastScan', '—', Severity::Info, SecurityDiscipline::Audit, null, 'noScanYet', SecuritySuiteModule::Reports->value);
        }

        $minutes = max(0, (int) round(($this->clock->now()->getTimestamp() - $audit->scan->lastRun->getTimestamp()) / 60));
        $value = match (true) {
            $minutes < 60 => $minutes.'m',
            $minutes < 1440 => intdiv($minutes, 60).'h',
            default => intdiv($minutes, 1440).'d',
        };

        return new KpiCard('lastScan', 'lastScan', $value, Severity::Healthy, SecurityDiscipline::Audit, null, 'ago', SecuritySuiteModule::Reports->value);
    }

    private function delta(int $current, ?int $previous): ?int
    {
        return null === $previous ? null : $current - $previous;
    }

    private function loginSeverity(int $count): Severity
    {
        return match (true) {
            $count >= 100 => Severity::High,
            $count >= 20 => Severity::Warning,
            $count > 0 => Severity::Low,
            default => Severity::Healthy,
        };
    }
}
