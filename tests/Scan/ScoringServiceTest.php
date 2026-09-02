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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Scan;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Check\CheckResult;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Scan\ScoringService;

final class ScoringServiceTest extends TestCase
{
    private ScoringService $scoring;

    protected function setUp(): void
    {
        $this->scoring = new ScoringService();
    }

    private function checkResult(CheckOutcome $outcome, int $weight, string $category = CheckCategory::AUTHENTICATION): CheckResult
    {
        return new CheckResult('k'.uniqid(), $category, $outcome, Severity::High, 't', 's', $weight);
    }

    public function testPassedEarnsFullWeightFailedEarnsNone(): void
    {
        $breakdown = $this->scoring->score([
            $this->checkResult(CheckOutcome::Passed, 20),
            $this->checkResult(CheckOutcome::Failed, 20),
        ], 2);

        // earned 20 of 40 possible
        self::assertSame(50, $breakdown->total);
    }

    public function testWarningEarnsHalfWeight(): void
    {
        $breakdown = $this->scoring->score([
            $this->checkResult(CheckOutcome::Passed, 10),
            $this->checkResult(CheckOutcome::Warning, 10),
        ], 2);

        // earned 15 of 20
        self::assertSame(75, $breakdown->total);
    }

    public function testInformationalAndErroredChecksAreExcludedFromScoring(): void
    {
        $breakdown = $this->scoring->score([
            $this->checkResult(CheckOutcome::Passed, 10),
            $this->checkResult(CheckOutcome::Info, 999),
            $this->checkResult(CheckOutcome::Error, 999),
        ], 3);

        self::assertSame(100, $breakdown->total);
        self::assertSame(1, $breakdown->scoredCheckCount);
    }

    public function testScoreIsNullWhenNothingIsScorable(): void
    {
        $breakdown = $this->scoring->score([
            $this->checkResult(CheckOutcome::Info, 0, CheckCategory::CONTAO_CORE),
        ], 1);

        self::assertNull($breakdown->total);
    }

    public function testPerCategoryBreakdownAndMonitoredFlags(): void
    {
        $breakdown = $this->scoring->score([
            $this->checkResult(CheckOutcome::Passed, 10, CheckCategory::AUTHENTICATION),
            $this->checkResult(CheckOutcome::Failed, 10, CheckCategory::AUTHENTICATION),
            $this->checkResult(CheckOutcome::Info, 0, CheckCategory::CONTAO_CORE),
        ], 3);

        self::assertSame(50, $breakdown->categoryScores[CheckCategory::AUTHENTICATION]);
        self::assertNull($breakdown->categoryScores[CheckCategory::CONTAO_CORE]);
        self::assertTrue($breakdown->categoryMonitored[CheckCategory::AUTHENTICATION]);
        self::assertTrue($breakdown->categoryMonitored[CheckCategory::CONTAO_CORE]);
        self::assertFalse($breakdown->categoryMonitored[CheckCategory::FILE_SECURITY]);
    }

    public function testScoringIsDeterministic(): void
    {
        $results = [
            $this->checkResult(CheckOutcome::Passed, 15),
            $this->checkResult(CheckOutcome::Warning, 10),
            $this->checkResult(CheckOutcome::Failed, 20),
        ];

        self::assertEquals($this->scoring->score($results, 3), $this->scoring->score($results, 3));
    }
}
