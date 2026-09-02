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

use Vtinnovations\ContaoSecuritySuite\Persistence\FindingCriteria;

/**
 * A validated request for a report: which report, over which window, in which
 * mode (executive vs technical), plus the whitelisted per-type filters.
 */
final readonly class ReportRequest
{
    public const MODES = ['executive', 'technical'];

    public function __construct(
        public ReportType $type,
        public ReportPeriod $period,
        public string $mode,
        public ?int $scanId = null,
        public ?string $severity = null,
        public ?string $status = null,
        public ?string $category = null,
        public ?string $family = null,
    ) {
    }

    /**
     * @param array<string, mixed> $params
     */
    public static function fromRequest(array $params, \DateTimeImmutable $now, string $defaultPeriod = '30d'): self
    {
        $type = ReportType::tryFrom((string) ($params['type'] ?? '')) ?? ReportType::CurrentSecurity;
        $mode = \in_array($params['mode'] ?? null, self::MODES, true) ? (string) $params['mode'] : 'executive';
        $period = ReportPeriod::fromRequest($params, $now, $defaultPeriod);

        $scanId = isset($params['scan']) && ctype_digit((string) $params['scan']) ? (int) $params['scan'] : null;

        $severity = self::pick($params['severity'] ?? null, FindingCriteria::SEVERITIES);
        $status = self::pick($params['status'] ?? null, FindingCriteria::STATUSES);
        $category = \is_string($params['category'] ?? null) && '' !== trim($params['category']) ? mb_substr(trim($params['category']), 0, 40) : null;
        $family = \is_string($params['family'] ?? null) && '' !== trim($params['family']) ? mb_substr(trim($params['family']), 0, 32) : null;

        return new self($type, $period, $mode, $scanId, $severity, $status, $category, $family);
    }

    public function isExecutive(): bool
    {
        return 'executive' === $this->mode;
    }

    /**
     * @return array<string, string|int>
     */
    public function toQuery(): array
    {
        return array_filter([
            'type' => $this->type->value,
            'mode' => $this->mode,
            'scan' => $this->scanId,
            'severity' => $this->severity,
            'status' => $this->status,
            'category' => $this->category,
            'family' => $this->family,
        ] + $this->period->toQuery(), static fn ($v): bool => null !== $v && '' !== $v);
    }

    /**
     * @param list<string> $allowed
     */
    private static function pick(mixed $value, array $allowed): ?string
    {
        return \is_string($value) && \in_array($value, $allowed, true) ? $value : null;
    }
}
