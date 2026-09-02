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

namespace Vtinnovations\ContaoSecuritySuite\LoginSecurity;

use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\DashboardRange;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;

/**
 * Builds real login-activity trends (failed + successful backend logins) from
 * recorded events: hourly buckets for 24h, daily buckets for 7d and 30d.
 * Every value is an actual count; missing buckets are zero.
 */
final class LoginTrendService
{
    public function __construct(
        private readonly SecurityEventRepository $events,
        private readonly Clock $clock,
    ) {
    }

    public function trend(DashboardRange $range): LoginTrend
    {
        $now = $this->clock->now();
        $from = $now->modify('-'.$range->windowSeconds().' seconds');
        $bucket = $range->bucketSeconds();

        $failed = $this->events->failedLoginBuckets($from, $now, $bucket);
        $successful = $this->events->successfulLoginBuckets($from, $now, $bucket);

        return new LoginTrend($range, $this->labels($range, \count($failed), $now, $bucket), $failed, $successful);
    }

    /**
     * @return array<string, LoginTrend>
     */
    public function all(): array
    {
        $out = [];

        foreach (DashboardRange::cases() as $range) {
            $out[$range->value] = $this->trend($range);
        }

        return $out;
    }

    /**
     * @return list<string>
     */
    private function labels(DashboardRange $range, int $count, \DateTimeImmutable $now, int $bucket): array
    {
        $labels = [];

        for ($i = $count - 1; $i >= 0; --$i) {
            $at = $now->modify('-'.($i * $bucket).' seconds');
            $labels[] = DashboardRange::Last24Hours === $range ? $at->format('H:i') : $at->format('j M');
        }

        return $labels;
    }
}
