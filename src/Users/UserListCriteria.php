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

namespace Vtinnovations\ContaoSecuritySuite\Users;

/**
 * The validated, bounded filter/sort/paginate state for the backend account
 * table. Every value is re-read and clamped server-side.
 */
final readonly class UserListCriteria
{
    public const PER_PAGE = 25;

    public function __construct(
        public ?string $search = null,
        public string $role = 'all',      // all | admin | user
        public string $twoFactor = 'all', // all | with | without
        public string $state = 'all',     // all | active | disabled
        public ?int $groupId = null,
        public string $sort = 'username',  // username | last_login | created | attention
        public int $page = 1,
    ) {
    }

    /**
     * @param array<string, mixed> $query
     */
    public static function fromRequest(array $query): self
    {
        $string = static function (mixed $v): ?string {
            $v = \is_string($v) ? trim($v) : '';

            return '' === $v ? null : mb_substr($v, 0, 128);
        };

        $enum = static fn (mixed $v, array $allowed, string $default): string => \in_array($v, $allowed, true) ? (string) $v : $default;

        $group = $query['group'] ?? null;

        return new self(
            search: $string($query['q'] ?? null),
            role: $enum($query['role'] ?? null, ['all', 'admin', 'user'], 'all'),
            twoFactor: $enum($query['twofa'] ?? null, ['all', 'with', 'without'], 'all'),
            state: $enum($query['state'] ?? null, ['all', 'active', 'disabled'], 'all'),
            groupId: \is_string($group) && ctype_digit($group) && (int) $group > 0 ? (int) $group : null,
            sort: $enum($query['sort'] ?? null, ['username', 'last_login', 'created', 'attention'], 'username'),
            page: max(1, (int) ($query['page'] ?? 1)),
        );
    }

    /**
     * @return array<string, string|int|null>
     */
    public function toQuery(): array
    {
        return array_filter([
            'q' => $this->search,
            'role' => 'all' === $this->role ? null : $this->role,
            'twofa' => 'all' === $this->twoFactor ? null : $this->twoFactor,
            'state' => 'all' === $this->state ? null : $this->state,
            'group' => $this->groupId,
            'sort' => 'username' === $this->sort ? null : $this->sort,
        ], static fn ($v): bool => null !== $v);
    }
}
