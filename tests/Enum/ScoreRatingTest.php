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
use Vtinnovations\ContaoSecuritySuite\Enum\ScoreRating;

final class ScoreRatingTest extends TestCase
{
    /**
     * @dataProvider scores
     */
    public function testFromScore(int $score, ScoreRating $expected): void
    {
        self::assertSame($expected, ScoreRating::fromScore($score));
    }

    public static function scores(): iterable
    {
        yield [100, ScoreRating::Excellent];
        yield [90, ScoreRating::Excellent];
        yield [89, ScoreRating::Good];
        yield [78, ScoreRating::Good];
        yield [75, ScoreRating::Good];
        yield [74, ScoreRating::Fair];
        yield [60, ScoreRating::Fair];
        yield [59, ScoreRating::Poor];
        yield [40, ScoreRating::Poor];
        yield [39, ScoreRating::Critical];
        yield [0, ScoreRating::Critical];
    }

    public function testOutOfRangeScoresAreClamped(): void
    {
        self::assertSame(ScoreRating::Excellent, ScoreRating::fromScore(140));
        self::assertSame(ScoreRating::Critical, ScoreRating::fromScore(-20));
    }
}
