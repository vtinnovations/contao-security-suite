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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Enum;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

final class SeverityTest extends TestCase
{
    public function testCriticalOutranksEverything(): void
    {
        foreach (Severity::cases() as $case) {
            if (Severity::Critical === $case) {
                continue;
            }

            self::assertGreaterThan($case->rank(), Severity::Critical->rank(), $case->name);
        }
    }

    public function testWarningAndMediumShareARank(): void
    {
        self::assertSame(Severity::Warning->rank(), Severity::Medium->rank());
    }

    public function testPositiveOutcomesRankLowest(): void
    {
        self::assertSame(0, Severity::Healthy->rank());
        self::assertSame(0, Severity::Success->rank());
    }

    public function testEverySeverityHasATokenAndIcon(): void
    {
        foreach (Severity::cases() as $case) {
            self::assertNotSame('', $case->token());
            self::assertNotSame('', $case->icon());
        }
    }

    public function testTokensCollapseToTheDesignSystemPalette(): void
    {
        $allowed = ['critical', 'high', 'warning', 'low', 'info', 'positive'];

        foreach (Severity::cases() as $case) {
            self::assertContains($case->token(), $allowed, $case->name);
        }
    }
}
