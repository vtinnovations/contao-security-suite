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

namespace Vtinnovations\ContaoSecuritySuite\Model;

use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * The complete, presentation-ready view model for the Security Dashboard.
 *
 * This is the API boundary between security collection (future scanners and
 * monitors) and the dashboard UI. A {@see \Vtinnovations\ContaoSecuritySuite\Dashboard\DashboardDataProviderInterface}
 * produces it; the backend module and templates only consume it.
 */
final readonly class DashboardData
{
    /**
     * @param list<SiteScope>        $sites
     * @param list<KpiCard>          $kpis
     * @param list<SecurityFinding>  $findings
     * @param list<TargetedUsername> $targetedUsernames
     * @param list<AttackSource>     $attackSources
     * @param list<SecurityEvent>    $recentEvents
     * @param list<SecurityEvent>    $timeline
     * @param list<SecurityControl>  $controls
     */
    public function __construct(
        public string $selectedSiteId,
        public array $sites,
        public SecurityScore $score,
        public array $kpis,
        public ActivityChartSet $activity,
        public FindingsBreakdown $findingsBreakdown,
        public array $findings,
        public ?LoginIntelligence $loginIntelligence,
        public array $targetedUsernames,
        public array $attackSources,
        public array $recentEvents,
        public array $timeline,
        public array $controls,
        public CspSummary $csp,
        public TrendSeries $scoreTrend,
        public ScanStatus $scan,
        public bool $isDemoData = true,
        public ?\DateTimeImmutable $monitoringSince = null,
    ) {
    }

    public function selectedSite(): ?SiteScope
    {
        foreach ($this->sites as $site) {
            if ($site->id === $this->selectedSiteId) {
                return $site;
            }
        }

        return $this->sites[0] ?? null;
    }

    /**
     * @return list<SecurityFinding>
     */
    public function openFindings(): array
    {
        return array_values(array_filter(
            $this->findings,
            static fn (SecurityFinding $f): bool => FindingStatus::Open === $f->status || FindingStatus::RemediationPending === $f->status,
        ));
    }

    public function hasCriticalAttention(): bool
    {
        foreach ($this->openFindings() as $finding) {
            if (Severity::Critical === $finding->severity) {
                return true;
            }
        }

        return false;
    }

    public function attentionCount(): int
    {
        return \count($this->openFindings());
    }
}
