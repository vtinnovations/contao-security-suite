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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Presentation;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Presentation\SvgGeometry;

final class SvgGeometryTest extends TestCase
{
    private SvgGeometry $geometry;

    protected function setUp(): void
    {
        $this->geometry = new SvgGeometry();
    }

    public function testPolylineHasOnePointPerValue(): void
    {
        $points = $this->geometry->polyline([1, 4, 2, 8, 5], 100, 40);

        self::assertCount(5, explode(' ', $points));
    }

    public function testPolylineSpansTheFullWidth(): void
    {
        $points = explode(' ', $this->geometry->polyline([3, 1, 4, 1, 5], 200, 50, 0));

        self::assertSame('0', explode(',', $points[0])[0]);
        self::assertSame('200', explode(',', $points[array_key_last($points)])[0]);
    }

    public function testPolylineKeepsPeaksInsidePadding(): void
    {
        $points = explode(' ', $this->geometry->polyline([0, 100], 10, 100, 8));
        $ys = array_map(static fn (string $p): float => (float) explode(',', $p)[1], $points);

        self::assertGreaterThanOrEqual(8.0, min($ys));
        self::assertLessThanOrEqual(92.0, max($ys));
    }

    public function testExplicitDomainClampsOutOfRangeValues(): void
    {
        // value 50 against a [0,100] domain must sit at the vertical mid-point
        $points = explode(' ', $this->geometry->polyline([50], 100, 100, 0, 0.0, 100.0));

        self::assertSame(50.0, (float) explode(',', $points[0])[1]);
    }

    public function testEmptyInputProducesEmptyOutput(): void
    {
        self::assertSame('', $this->geometry->polyline([], 100, 40));
        self::assertSame('', $this->geometry->areaPath([], 100, 40));
    }

    public function testAreaPathIsClosed(): void
    {
        $path = $this->geometry->areaPath([2, 6, 4], 100, 40);

        self::assertStringStartsWith('M ', $path);
        self::assertStringEndsWith(' Z', $path);
    }

    public function testDonutSegmentsCoverTheWholeCircle(): void
    {
        $radius = 42.0;
        $segments = $this->geometry->donutSegments(['critical' => 1, 'high' => 3, 'warning' => 4, 'low' => 2], $radius);
        $circumference = 2 * M_PI * $radius;

        $sum = array_sum(array_map(static fn (array $s): float => $s['dash'], $segments));

        self::assertEqualsWithDelta($circumference, $sum, 0.01);
        self::assertEqualsWithDelta(100.0, array_sum(array_column($segments, 'percent')), 0.2);
    }

    public function testDonutSegmentsHandleAllZeroInput(): void
    {
        $segments = $this->geometry->donutSegments(['critical' => 0, 'high' => 0], 42.0);

        self::assertSame(0.0, array_sum(array_column($segments, 'dash')));
    }

    public function testRingDashPlusGapEqualsCircumference(): void
    {
        $ring = $this->geometry->ring(78, 52.0);

        self::assertEqualsWithDelta($ring['circumference'], $ring['dash'] + $ring['gap'], 0.01);
        self::assertGreaterThan(0, $ring['dash']);
        self::assertLessThan($ring['circumference'], $ring['dash']);
    }

    public function testRingClampsScore(): void
    {
        $full = $this->geometry->ring(100, 52.0);
        $over = $this->geometry->ring(250, 52.0);

        self::assertSame($full['dash'], $over['dash']);
    }
}
