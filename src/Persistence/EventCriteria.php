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

namespace Vtinnovations\ContaoSecuritySuite\Persistence;

use Vtinnovations\ContaoSecuritySuite\Enum\EventType;

/**
 * A validated, whitelisted query for the Events monitor. Every value that
 * becomes SQL is constrained to a known set here (#37); free-text fields are
 * length-bounded and only ever used as bound LIKE parameters.
 */
final readonly class EventCriteria
{
    public const RANGES = ['24h', '3d', '7d', '30d', 'all', 'custom'];
    public const SEVERITIES = ['critical', 'high', 'warning', 'medium', 'low', 'info', 'success'];
    public const OUTCOMES = ['success', 'failure', 'info'];
    public const SORTS = ['newest', 'oldest'];
    public const PER_PAGE = 25;
    public const EXPORT_CAP = 50000;

    public function __construct(
        public string $range = '7d',
        public ?\DateTimeImmutable $from = null,
        public ?\DateTimeImmutable $to = null,
        public ?string $family = null,
        public ?string $severity = null,
        public ?string $outcome = null,
        public ?string $username = null,
        public ?string $ip = null,
        public ?string $source = null,
        public ?string $search = null,
        public string $sort = 'newest',
        public int $page = 1,
        public int $perPage = self::PER_PAGE,
        public ?int $eventId = null,
    ) {
    }

    /**
     * @param array<string, mixed> $params
     * @param list<string>         $knownFamilies
     */
    public static function fromRequest(array $params, \DateTimeImmutable $now, array $knownFamilies = []): self
    {
        $eventId = isset($params['event']) && ctype_digit((string) $params['event']) ? (int) $params['event'] : null;

        // A deep link to a specific event must reach it regardless of age.
        $defaultRange = null !== $eventId && !isset($params['range']) ? 'all' : '7d';
        $range = self::pick($params['range'] ?? null, self::RANGES, $defaultRange);
        [$from, $to] = self::resolveWindow($range, $params, $now);

        $family = self::text($params['family'] ?? null, 32);
        if (null !== $family && [] !== $knownFamilies && !\in_array($family, $knownFamilies, true)) {
            $family = null;
        }

        $page = (int) ($params['page'] ?? 1);

        return new self(
            range: 'custom' === $range && null === $from && null === $to ? '7d' : $range,
            from: $from,
            to: $to,
            family: $family,
            severity: self::pick($params['severity'] ?? null, self::SEVERITIES, null),
            outcome: self::pick($params['outcome'] ?? null, self::OUTCOMES, null),
            username: self::text($params['username'] ?? null, 128),
            ip: self::text($params['ip'] ?? null, 45),
            source: self::text($params['source'] ?? null, 32),
            search: self::text($params['search'] ?? null, 128),
            sort: self::pick($params['sort'] ?? null, self::SORTS, 'newest'),
            page: $page > 0 ? min($page, 100000) : 1,
            perPage: self::PER_PAGE,
            eventId: $eventId,
        );
    }

    /**
     * The eventType column values the family filter selects.
     *
     * @return list<string>
     */
    public function eventTypeColumnValues(): array
    {
        if (null === $this->family) {
            return [];
        }

        return array_values(array_map(
            static fn (EventType $t): string => $t->value,
            array_filter(EventType::cases(), fn (EventType $t): bool => $t->family() === $this->family),
        ));
    }

    /**
     * The raw severity column values this filter selects (the "medium" tier
     * covers both `warning` and `medium`).
     *
     * @return list<string>
     */
    public function severityColumnValues(): array
    {
        return match ($this->severity) {
            null => [],
            'medium' => ['medium', 'warning'],
            default => [$this->severity],
        };
    }

    /**
     * @return array<string, string|int|null>
     */
    public function toQuery(): array
    {
        return array_filter([
            'range' => '7d' !== $this->range ? $this->range : null,
            'from' => 'custom' === $this->range ? $this->from?->format('Y-m-d') : null,
            'to' => 'custom' === $this->range ? $this->to?->format('Y-m-d') : null,
            'family' => $this->family,
            'severity' => $this->severity,
            'outcome' => $this->outcome,
            'username' => $this->username,
            'ip' => $this->ip,
            'source' => $this->source,
            'search' => $this->search,
            'sort' => 'newest' !== $this->sort ? $this->sort : null,
        ], static fn ($v): bool => null !== $v && '' !== $v);
    }

    public function withPage(int $page): self
    {
        $clone = clone $this;

        return new self(
            $clone->range, $clone->from, $clone->to, $clone->family, $clone->severity, $clone->outcome,
            $clone->username, $clone->ip, $clone->source, $clone->search, $clone->sort, max(1, $page), $clone->perPage, $clone->eventId,
        );
    }

    /**
     * @param array<string, mixed> $params
     *
     * @return array{0: ?\DateTimeImmutable, 1: ?\DateTimeImmutable}
     */
    private static function resolveWindow(string $range, array $params, \DateTimeImmutable $now): array
    {
        return match ($range) {
            '24h' => [$now->modify('-24 hours'), null],
            '3d' => [$now->modify('-3 days'), null],
            '7d' => [$now->modify('-7 days'), null],
            '30d' => [$now->modify('-30 days'), null],
            'all' => [null, null],
            'custom' => [
                self::date($params['from'] ?? null),
                self::endOfDay(self::date($params['to'] ?? null)),
            ],
            default => [$now->modify('-7 days'), null],
        };
    }

    private static function date(mixed $value): ?\DateTimeImmutable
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

    private static function endOfDay(?\DateTimeImmutable $date): ?\DateTimeImmutable
    {
        return $date?->setTime(23, 59, 59);
    }

    private static function text(mixed $value, int $max): ?string
    {
        if (!\is_string($value)) {
            return null;
        }

        $value = trim($value);

        return '' === $value ? null : mb_substr($value, 0, $max);
    }

    /**
     * @param list<string> $allowed
     */
    private static function pick(mixed $value, array $allowed, ?string $default): ?string
    {
        return \is_string($value) && \in_array($value, $allowed, true) ? $value : $default;
    }
}
