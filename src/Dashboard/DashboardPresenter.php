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
use Vtinnovations\ContaoSecuritySuite\Model\ActivityChart;
use Vtinnovations\ContaoSecuritySuite\Model\DashboardData;
use Vtinnovations\ContaoSecuritySuite\Presentation\SvgGeometry;

/**
 * Turns {@see DashboardData} into a template-ready {@see DashboardView}.
 *
 * The only real work here is chart geometry: every polyline, area path and
 * donut segment the templates need is computed once, in PHP, so the Twig layer
 * stays declarative.
 */
final class DashboardPresenter
{
    private const SPARK_W = 120.0;
    private const SPARK_H = 34.0;
    private const ACTIVITY_W = 640.0;
    private const ACTIVITY_H = 200.0;
    private const TREND_W = 480.0;
    private const TREND_H = 120.0;

    public function __construct(
        private readonly SvgGeometry $geometry,
        private readonly Clock $clock,
    ) {
    }

    public function present(DashboardData $data): DashboardView
    {
        $sparkValues = $data->loginIntelligence?->sparkline->values() ?? [];

        return new DashboardView(
            data: $data,
            charts: [
                'scoreRing' => $this->geometry->ring($data->score->total ?? 0, 52.0),
                'scoreTrend' => $this->trend($data->scoreTrend->values()),
                'loginSparkline' => $this->line($sparkValues, self::SPARK_W, self::SPARK_H, 3.0),
                'findingsDonut' => $this->geometry->donutSegments($data->findingsBreakdown->segments(), 42.0),
                'activity' => $this->activitySet($data),
            ],
            generatedAt: $this->clock->now()->format(\DateTimeInterface::ATOM),
        );
    }

    /**
     * @param list<int|float> $values
     *
     * @return array{points: string, area: string, width: float, height: float}
     */
    private function line(array $values, float $width, float $height, float $padding): array
    {
        return [
            'points' => $this->geometry->polyline($values, $width, $height, $padding),
            'area' => $this->geometry->areaPath($values, $width, $height, $padding),
            'width' => $width,
            'height' => $height,
        ];
    }

    /**
     * @param list<int|float> $values
     *
     * @return array{points: string, area: string, min: int|float, max: int|float, first: int|float, last: int|float, width: float, height: float}
     */
    private function trend(array $values): array
    {
        $line = $this->line($values, self::TREND_W, self::TREND_H, 6.0);

        return $line + [
            'min' => $values ? min($values) : 0,
            'max' => $values ? max($values) : 0,
            'first' => $values[0] ?? 0,
            'last' => $values ? $values[array_key_last($values)] : 0,
        ];
    }

    /**
     * @return array<string, array{width: float, height: float, max: int, gridlines: list<array{y: float, value: int}>, series: list<array{id: string, token: string, points: string, area: string, total: int}>}>
     */
    private function activitySet(DashboardData $data): array
    {
        $out = [];

        foreach ($data->activity->all() as $chart) {
            $out[$chart->range->value] = $this->activityChart($chart);
        }

        return $out;
    }

    /**
     * @return array{width: float, height: float, max: int, gridlines: list<array{y: float, value: int}>, series: list<array{id: string, token: string, points: string, area: string, total: int}>}
     */
    private function activityChart(ActivityChart $chart): array
    {
        $max = max(1, $chart->max());
        $series = [];

        foreach ($chart->series as $s) {
            // All series share the domain [0, max] so their lines are comparable.
            $series[] = [
                'id' => $s->id,
                'token' => $s->token,
                'points' => $this->geometry->polyline($s->values, self::ACTIVITY_W, self::ACTIVITY_H, 8.0, 0.0, (float) $max),
                'area' => $this->geometry->areaPath($s->values, self::ACTIVITY_W, self::ACTIVITY_H, 8.0, 0.0, (float) $max),
                'total' => $s->total(),
            ];
        }

        return [
            'width' => self::ACTIVITY_W,
            'height' => self::ACTIVITY_H,
            'max' => $max,
            'gridlines' => $this->geometry->gridlines(self::ACTIVITY_H, $max, 4),
            'series' => $series,
        ];
    }
}
