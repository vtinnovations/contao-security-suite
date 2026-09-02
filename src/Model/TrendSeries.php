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

/**
 * An ordered numeric series used for sparklines and the security score trend.
 */
final readonly class TrendSeries
{
    /**
     * @param list<TrendPoint> $points
     */
    public function __construct(
        public string $id,
        public array $points = [],
    ) {
    }

    /**
     * @return list<int|float>
     */
    public function values(): array
    {
        return array_map(static fn (TrendPoint $p): int|float => $p->value, $this->points);
    }

    public function first(): ?TrendPoint
    {
        return $this->points[0] ?? null;
    }

    public function last(): ?TrendPoint
    {
        return $this->points[array_key_last($this->points)] ?? null;
    }

    public function delta(): int|float
    {
        $first = $this->first();
        $last = $this->last();

        if (null === $first || null === $last) {
            return 0;
        }

        return $last->value - $first->value;
    }
}
