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

namespace Vtinnovations\ContaoSecuritySuite\Presentation;

/**
 * Pure geometry for the dashboard's inline-SVG charts. No chart library, no CDN:
 * the templates only drop the strings this produces into static SVG markup.
 *
 * All methods are deterministic and side-effect free so they can be unit tested
 * in isolation.
 */
final class SvgGeometry
{
    /**
     * Evenly spaced polyline points for a sparkline / trend line.
     *
     * @param list<int|float> $values
     * @param float|null      $min    lower bound of the value domain (defaults to min($values))
     * @param float|null      $max    upper bound of the value domain (defaults to max($values))
     *
     * @return string `x,y x,y ...` in the given viewBox
     */
    public function polyline(array $values, float $width, float $height, float $padding = 2.0, ?float $min = null, ?float $max = null): string
    {
        $points = $this->coordinates($values, $width, $height, $padding, $min, $max);

        return implode(' ', array_map(
            static fn (array $p): string => self::num($p[0]).','.self::num($p[1]),
            $points,
        ));
    }

    /**
     * Closed area path for a filled trend chart (line plus baseline).
     *
     * @param list<int|float> $values
     */
    public function areaPath(array $values, float $width, float $height, float $padding = 2.0, ?float $min = null, ?float $max = null): string
    {
        $points = $this->coordinates($values, $width, $height, $padding, $min, $max);

        if ([] === $points) {
            return '';
        }

        $first = $points[0];
        $last = $points[array_key_last($points)];

        $d = 'M '.self::num($first[0]).' '.self::num($height);
        foreach ($points as $p) {
            $d .= ' L '.self::num($p[0]).' '.self::num($p[1]);
        }
        $d .= ' L '.self::num($last[0]).' '.self::num($height).' Z';

        return $d;
    }

    /**
     * Stroke-dasharray donut segments on a circle of the given radius.
     *
     * @param array<string, int> $valuesByToken
     *
     * @return list<array{token: string, value: int, percent: float, dash: float, gap: float, offset: float}>
     */
    public function donutSegments(array $valuesByToken, float $radius): array
    {
        $circumference = 2 * M_PI * $radius;
        $total = array_sum($valuesByToken);
        $segments = [];
        $consumed = 0.0;

        foreach ($valuesByToken as $token => $value) {
            $value = max(0, $value);
            $fraction = $total > 0 ? $value / $total : 0.0;
            $length = $fraction * $circumference;

            $segments[] = [
                'token' => (string) $token,
                'value' => $value,
                'percent' => round($fraction * 100, 1),
                'dash' => round($length, 3),
                'gap' => round($circumference - $length, 3),
                // negative offset so the first segment starts at 12 o'clock
                'offset' => round(-$consumed, 3),
            ];

            $consumed += $length;
        }

        return $segments;
    }

    /**
     * Ring geometry for the overall score indicator.
     *
     * @return array{circumference: float, dash: float, gap: float}
     */
    public function ring(int $score, float $radius): array
    {
        $score = max(0, min(100, $score));
        $circumference = 2 * M_PI * $radius;
        $dash = $circumference * ($score / 100);

        return [
            'circumference' => round($circumference, 3),
            'dash' => round($dash, 3),
            'gap' => round($circumference - $dash, 3),
        ];
    }

    /**
     * Horizontal gridline positions for a chart of the given height.
     *
     * @return list<array{y: float, value: int}>
     */
    public function gridlines(float $height, int $max, int $lines = 4): array
    {
        $out = [];

        for ($i = 0; $i <= $lines; ++$i) {
            $fraction = $i / $lines;
            $out[] = [
                'y' => round($height - $fraction * $height, 3),
                'value' => (int) round($fraction * $max),
            ];
        }

        return $out;
    }

    /**
     * @param list<int|float> $values
     *
     * @return list<array{0: float, 1: float}>
     */
    private function coordinates(array $values, float $width, float $height, float $padding, ?float $min, ?float $max): array
    {
        $count = \count($values);

        if (0 === $count) {
            return [];
        }

        $min ??= (float) min($values);
        $max ??= (float) max($values);
        $span = $max - $min;
        $usable = max(0.0, $height - 2 * $padding);
        $step = $count > 1 ? $width / ($count - 1) : 0.0;

        $points = [];
        foreach (array_values($values) as $i => $value) {
            $x = $count > 1 ? $i * $step : $width / 2;
            $ratio = $span > 0 ? ($value - $min) / $span : 0.5;
            $ratio = max(0.0, min(1.0, $ratio));
            $y = $padding + ($usable - $ratio * $usable);
            $points[] = [round($x, 3), round($y, 3)];
        }

        return $points;
    }

    private static function num(float $value): string
    {
        $formatted = rtrim(rtrim(number_format($value, 3, '.', ''), '0'), '.');

        return '' === $formatted || '-0' === $formatted ? '0' : $formatted;
    }
}
