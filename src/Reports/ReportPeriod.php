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

namespace Vtinnovations\ContaoSecuritySuite\Reports;

/**
 * A validated, bounded reporting window. Custom ranges are clamped so a report
 * query can never be unbounded: the span is capped at one year and the end is
 * never in the future.
 */
final readonly class ReportPeriod
{
    public const PRESETS = ['today', '24h', '7d', '30d', '90d', 'custom'];
    private const MAX_SPAN_DAYS = 366;

    public function __construct(
        public string $preset,
        public \DateTimeImmutable $from,
        public \DateTimeImmutable $to,
    ) {
    }

    /**
     * @param array<string, mixed> $params
     */
    public static function fromRequest(array $params, \DateTimeImmutable $now, string $default = '30d'): self
    {
        $preset = \in_array($params['period'] ?? null, self::PRESETS, true) ? (string) $params['period'] : $default;

        if ('custom' === $preset) {
            $from = self::parseDate($params['from'] ?? null) ?? $now->modify('-30 days')->setTime(0, 0);
            $to = (self::parseDate($params['to'] ?? null) ?? $now)->setTime(23, 59, 59);

            if ($from > $to) {
                [$from, $to] = [$to->setTime(0, 0), $from->setTime(23, 59, 59)];
            }

            if ($to > $now) {
                $to = $now;
            }

            if ($from < $to->modify('-'.self::MAX_SPAN_DAYS.' days')) {
                $from = $to->modify('-'.self::MAX_SPAN_DAYS.' days');
            }

            return new self('custom', $from, $to);
        }

        return self::preset($preset, $now);
    }

    public static function preset(string $preset, \DateTimeImmutable $now): self
    {
        [$from, $to] = match ($preset) {
            'today' => [$now->setTime(0, 0), $now],
            '24h' => [$now->modify('-24 hours'), $now],
            '7d' => [$now->modify('-7 days'), $now],
            '90d' => [$now->modify('-90 days'), $now],
            default => [$now->modify('-30 days'), $now],
        };

        return new self(\in_array($preset, self::PRESETS, true) ? $preset : '30d', $from, $to);
    }

    public function days(): int
    {
        return max(1, (int) ceil(($this->to->getTimestamp() - $this->from->getTimestamp()) / 86400));
    }

    public function label(): string
    {
        return match ($this->preset) {
            'today' => 'Today',
            '24h' => 'Last 24 hours',
            '7d' => 'Last 7 days',
            '30d' => 'Last 30 days',
            '90d' => 'Last 90 days',
            default => $this->from->format('d.m.Y').' – '.$this->to->format('d.m.Y'),
        };
    }

    /**
     * @return array<string, string>
     */
    public function toQuery(): array
    {
        if ('custom' === $this->preset) {
            return ['period' => 'custom', 'from' => $this->from->format('Y-m-d'), 'to' => $this->to->format('Y-m-d')];
        }

        return ['period' => $this->preset];
    }

    private static function parseDate(mixed $value): ?\DateTimeImmutable
    {
        if (!\is_string($value) || 1 !== preg_match('/^\d{4}-\d{2}-\d{2}$/', $value)) {
            return null;
        }

        try {
            return new \DateTimeImmutable($value.' 00:00:00');
        } catch (\Throwable) {
            return null;
        }
    }
}
