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

use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Check\CheckRegistry;
use Vtinnovations\ContaoSecuritySuite\Enum\SecurityDiscipline;
use Vtinnovations\ContaoSecuritySuite\Model\FindingsBreakdown;
use Vtinnovations\ContaoSecuritySuite\Model\ScanStatus;
use Vtinnovations\ContaoSecuritySuite\Model\ScoreCategory;
use Vtinnovations\ContaoSecuritySuite\Model\SecurityFinding;
use Vtinnovations\ContaoSecuritySuite\Model\SecurityScore;
use Vtinnovations\ContaoSecuritySuite\Model\TrendPoint;
use Vtinnovations\ContaoSecuritySuite\Model\TrendSeries;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRepository;

/**
 * Assembles the audit-driven dashboard data (score, score trend, scan status,
 * findings) from the persisted scan and finding stores. Nothing is computed by
 * running checks here — that only happens during an explicit scan — so
 * dashboard loads stay light.
 */
final class AuditSectionBuilder
{
    public function __construct(
        private readonly ScanRepository $scans,
        private readonly FindingRepository $findings,
        private readonly CheckRegistry $registry,
    ) {
    }

    public function build(): AuditSection
    {
        $latest = $this->scans->latestCompleted();
        $previous = $this->scans->previousCompleted();
        $findingRecords = $this->findings->openFindings();

        return new AuditSection(
            score: $this->score($latest, $previous),
            scoreTrend: $this->trend(),
            scan: $this->scan($latest),
            findings: array_map($this->toFinding(...), $findingRecords),
            findingsBreakdown: $this->breakdown($this->findings->openSeverityCounts()),
            previousFindingsBreakdown: null !== $previous
                ? new FindingsBreakdown($previous->countCritical, $previous->countHigh, $previous->countMedium, $previous->countLow)
                : null,
        );
    }

    private function score(?ScanRecord $latest, ?ScanRecord $previous): SecurityScore
    {
        $covered = $this->registry->coveredCategories();
        $latestScores = $latest?->categoryScores ?? [];
        $previousScores = $previous?->categoryScores ?? [];
        $categories = [];

        foreach (CheckCategory::ids() as $id) {
            $monitored = \in_array($id, $covered, true);

            $categories[] = new ScoreCategory(
                id: $id,
                labelKey: CheckCategory::labelKey($id),
                score: $monitored ? ($latestScores[$id] ?? null) : null,
                targetModule: CheckCategory::targetModule($id),
                previousScore: $monitored ? ($previousScores[$id] ?? null) : null,
                monitored: $monitored,
            );
        }

        return new SecurityScore(
            total: $latest?->score,
            previousTotal: $previous?->score,
            lastScan: $latest?->startedAt,
            categories: $categories,
            checkCount: $this->registry->count(),
            partialCoverage: true,
        );
    }

    private function trend(): TrendSeries
    {
        $points = [];

        foreach ($this->scans->scoreHistory(30) as $entry) {
            $points[] = new TrendPoint($entry['at']->format('d.m.'), $entry['score']);
        }

        return new TrendSeries('security-score-history', $points);
    }

    private function scan(?ScanRecord $latest): ScanStatus
    {
        if (null === $latest) {
            return ScanStatus::neverRun($this->registry->count());
        }

        return new ScanStatus(
            hasRun: true,
            lastRun: $latest->startedAt,
            totalChecks: $latest->totalChecks,
            passed: $latest->passedChecks,
            warnings: $latest->countLow + $latest->countMedium,
            high: $latest->countHigh,
            critical: $latest->countCritical,
            score: $latest->score,
            durationMs: $latest->durationMs,
            triggeredBy: $latest->triggeredBy->value,
        );
    }

    /**
     * @param array{critical: int, high: int, medium: int, low: int} $counts
     */
    private function breakdown(array $counts): FindingsBreakdown
    {
        return new FindingsBreakdown(
            critical: $counts['critical'],
            high: $counts['high'],
            medium: $counts['medium'],
            low: $counts['low'],
        );
    }

    private function toFinding(FindingRecord $record): SecurityFinding
    {
        return new SecurityFinding(
            id: (string) $record->id,
            category: $record->category,
            severity: $record->severity,
            status: $record->status,
            title: $record->title,
            summary: $record->summary,
            evidence: $record->evidence,
            affectedComponent: $record->affectedComponent,
            firstDetected: $record->firstDetected,
            lastDetected: $record->lastDetected,
            remediationAvailable: $record->remediationType->isAvailable(),
            discipline: SecurityDiscipline::Audit,
            targetModule: CheckCategory::targetModule($record->category),
        );
    }
}
