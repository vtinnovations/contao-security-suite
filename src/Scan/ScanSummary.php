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

namespace Vtinnovations\ContaoSecuritySuite\Scan;

use Vtinnovations\ContaoSecuritySuite\Check\CheckResult;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingSyncResult;

/**
 * What one scan run produced. Returned by {@see ScanRunner::run()} to the
 * backend controller and the CLI command so both give the same feedback.
 */
final readonly class ScanSummary
{
    /**
     * @param list<CheckResult>              $results
     * @param list<string>                   $erroredCheckKeys
     * @param array{critical:int,high:int,medium:int,low:int} $openSeverityCounts
     */
    public function __construct(
        public int $scanId,
        public \DateTimeImmutable $startedAt,
        public int $durationMs,
        public int $totalChecks,
        public int $passedChecks,
        public array $results,
        public array $erroredCheckKeys,
        public ScoreBreakdown $score,
        public FindingSyncResult $findingChanges,
        public array $openSeverityCounts,
    ) {
    }

    public function erroredChecks(): int
    {
        return \count($this->erroredCheckKeys);
    }

    public function openFindingsTotal(): int
    {
        return array_sum($this->openSeverityCounts);
    }
}
