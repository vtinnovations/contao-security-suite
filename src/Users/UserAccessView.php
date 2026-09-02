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
 * Everything the Users & Access screen renders. Audit-only: it contains no
 * action links that change an account's state.
 */
final readonly class UserAccessView
{
    /**
     * @param array<string, int>      $inventory
     * @param list<BackendAccount>    $accounts       the current filtered page
     * @param list<BackendGroup>      $groups
     * @param list<AccountConcern>    $concerns
     * @param array<int, string>      $groupNames     id => name, for the account rows
     * @param list<array{id: int, name: string}> $groupFilterOptions
     */
    public function __construct(
        public bool $available,
        public array $inventory,
        public array $accounts,
        public int $totalAccounts,
        public int $page,
        public int $pageCount,
        public array $groups,
        public array $concerns,
        public PermissionMatrix $matrix,
        public array $groupNames,
        public array $groupFilterOptions,
        public UserListCriteria $criteria,
        public bool $enforceBackendTwoFactor,
        public \DateTimeImmutable $dormantCutoff,
    ) {
    }

    public function hasConcerns(): bool
    {
        return [] !== $this->concerns;
    }

    public function inv(string $key): int
    {
        return $this->inventory[$key] ?? 0;
    }
}
