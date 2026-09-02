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

/**
 * A validated, whitelisted query for the Security Issues list. Everything the
 * repository turns into SQL is constrained to a known set here, so no request
 * value ever reaches an ORDER BY clause or a column name unchecked (#37).
 */
final readonly class FindingCriteria
{
    public const STATUSES = ['open', 'resolved', 'ignored', 'risk_accepted', 'remediation_pending', 'all'];
    public const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
    public const SORTS = ['severity', 'newest', 'oldest', 'last_detected', 'title'];
    public const PER_PAGE = 20;

    public const REMEDIATION = ['automatic', 'confirmation', 'assisted', 'manual'];

    public function __construct(
        public string $status = 'open',
        public ?string $severity = null,
        public ?string $category = null,
        public ?string $search = null,
        public string $sort = 'severity',
        public int $page = 1,
        public int $perPage = self::PER_PAGE,
        public ?int $findingId = null,
        public ?string $remediation = null,
        public bool $showPlan = false,
    ) {
    }

    /**
     * @param array<string, mixed> $params raw request query
     * @param list<string>         $knownCategories categories that actually exist, to bound the filter
     */
    public static function fromRequest(array $params, array $knownCategories = []): self
    {
        $findingId = isset($params['finding']) && ctype_digit((string) $params['finding']) ? (int) $params['finding'] : null;

        // A deep link to a specific finding must be able to reach it whatever
        // its status, so default to "all" when one is named and no status was
        // explicitly chosen.
        $defaultStatus = null !== $findingId && !isset($params['status']) ? 'all' : 'open';

        $status = self::pick($params['status'] ?? null, self::STATUSES, $defaultStatus);
        $severity = self::pick($params['severity'] ?? null, self::SEVERITIES, null);
        $sort = self::pick($params['sort'] ?? null, self::SORTS, 'severity');

        $category = \is_string($params['category'] ?? null) ? trim($params['category']) : null;
        if ('' === $category || (null !== $category && [] !== $knownCategories && !\in_array($category, $knownCategories, true))) {
            $category = null;
        }

        $search = \is_string($params['search'] ?? null) ? trim($params['search']) : null;
        $search = null !== $search && '' !== $search ? mb_substr($search, 0, 128) : null;

        $page = (int) ($params['page'] ?? 1);
        $page = $page > 0 ? min($page, 100000) : 1;

        $remediation = self::pick($params['remediation'] ?? null, self::REMEDIATION, null);
        $showPlan = 'plan' === ($params['remediate'] ?? null);

        return new self($status, $severity, $category, $search, $sort, $page, self::PER_PAGE, $findingId, $remediation, $showPlan);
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
            'critical' => ['critical'],
            'high' => ['high'],
            'medium' => ['medium', 'warning'],
            'low' => ['low'],
            'info' => ['info'],
            default => [],
        };
    }

    /**
     * The status column values this filter selects (empty = no status
     * restriction, i.e. "all").
     *
     * @return list<string>
     */
    public function statusColumnValues(): array
    {
        return match ($this->status) {
            'all' => [],
            'open' => ['open', 'remediation_pending'],
            default => [$this->status],
        };
    }

    /**
     * @return array<string, string|int|null> parameters safe to put back into filter links
     */
    public function toQuery(): array
    {
        return array_filter([
            'status' => 'open' !== $this->status ? $this->status : null,
            'severity' => $this->severity,
            'category' => $this->category,
            'search' => $this->search,
            'sort' => 'severity' !== $this->sort ? $this->sort : null,
            'remediation' => $this->remediation,
        ], static fn ($v): bool => null !== $v);
    }

    public function withPage(int $page): self
    {
        return new self($this->status, $this->severity, $this->category, $this->search, $this->sort, max(1, $page), $this->perPage, $this->findingId, $this->remediation, $this->showPlan);
    }

    /**
     * @param list<string> $allowed
     */
    private static function pick(mixed $value, array $allowed, ?string $default): ?string
    {
        return \is_string($value) && \in_array($value, $allowed, true) ? $value : $default;
    }
}
