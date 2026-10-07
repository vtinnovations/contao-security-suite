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

use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserStats;

/**
 * Composes the Users & Access screen view model from real tl_user / tl_user_group
 * data, the shared 2FA snapshot and the recorded login telemetry. Read-only —
 * it never changes an account, a group or Contao authentication.
 */
final class UserAccessOverview
{
    /** An administrator not seen for this long is flagged for review. */
    private const DORMANT_ADMIN_DAYS = 180;

    /** More active administrators than this is worth a review. */
    private const ADMIN_COUNT_THRESHOLD = 5;

    /** Usernames that are common attack targets; this is guidance, not a vulnerability verdict. */
    private const PREDICTABLE_ADMIN_NAMES = ['admin', 'administrator', 'root', 'contao', 'webmaster'];

    public function __construct(
        private readonly BackendAccountDirectory $accounts,
        private readonly BackendGroupDirectory $groups,
        private readonly BackendUserStats $stats,
        private readonly SecurityEventRepository $events,
        private readonly Clock $clock,
    ) {
    }

    public function build(UserListCriteria $criteria): UserAccessView
    {
        $accounts = $this->accounts->accounts();
        $snapshot = $this->stats->snapshot();
        $dormantCutoff = $this->clock->now()->modify('-'.self::DORMANT_ADMIN_DAYS.' days');

        if (!$this->accounts->lastReadAvailable()) {
            return new UserAccessView(
                available: false,
                inventory: [],
                accounts: [],
                totalAccounts: 0,
                page: 1,
                pageCount: 1,
                groups: [],
                concerns: [],
                matrix: PermissionMatrix::build(),
                groupNames: [],
                groupFilterOptions: [],
                criteria: $criteria,
                enforceBackendTwoFactor: $snapshot->enforceBackendTwoFactor,
                dormantCutoff: $dormantCutoff,
            );
        }

        $memberCounts = $this->memberCounts($accounts);
        $groups = $this->groups->groups($memberCounts);
        $groupNames = [];
        foreach ($groups as $group) {
            $groupNames[$group->id] = $group->name;
        }

        $filtered = $this->filter($accounts, $criteria);
        $sorted = $this->sort($filtered, $criteria, $dormantCutoff);
        $total = \count($sorted);
        $pageCount = max(1, (int) ceil($total / UserListCriteria::PER_PAGE));
        $page = min($criteria->page, $pageCount);
        $slice = \array_slice($sorted, ($page - 1) * UserListCriteria::PER_PAGE, UserListCriteria::PER_PAGE);

        return new UserAccessView(
            available: true,
            inventory: $this->inventory($accounts, $dormantCutoff),
            accounts: array_values($slice),
            totalAccounts: $total,
            page: $page,
            pageCount: $pageCount,
            groups: $groups,
            concerns: $this->concerns($accounts, $groups, $snapshot->enforceBackendTwoFactor, $dormantCutoff),
            matrix: PermissionMatrix::build(...$groups),
            groupNames: $groupNames,
            groupFilterOptions: array_map(static fn (BackendGroup $g): array => ['id' => $g->id, 'name' => $g->name], $groups),
            criteria: $criteria,
            enforceBackendTwoFactor: $snapshot->enforceBackendTwoFactor,
            dormantCutoff: $dormantCutoff,
        );
    }

    /**
     * The administrator / group audit concerns on their own, for the security
     * checks. Reuses exactly the same rules as the screen.
     *
     * @return list<AccountConcern>
     */
    public function auditConcerns(): array
    {
        $accounts = $this->accounts->accounts();
        $snapshot = $this->stats->snapshot();

        if (!$this->accounts->lastReadAvailable()) {
            return [];
        }

        $groups = $this->groups->groups($this->memberCounts($accounts));

        return $this->concerns(
            $accounts,
            $groups,
            $snapshot->enforceBackendTwoFactor,
            $this->clock->now()->modify('-'.self::DORMANT_ADMIN_DAYS.' days'),
        );
    }

    public function accountTableUnavailable(): bool
    {
        $accounts = $this->accounts->accounts();

        return !$this->accounts->lastReadAvailable() && [] === $accounts;
    }

    /**
     * @param list<BackendAccount> $accounts
     *
     * @return array<int, int>
     */
    private function memberCounts(array $accounts): array
    {
        $counts = [];

        foreach ($accounts as $account) {
            foreach ($account->groupIds as $id) {
                $counts[$id] = ($counts[$id] ?? 0) + 1;
            }
        }

        return $counts;
    }

    /**
     * @param list<BackendAccount> $accounts
     *
     * @return array<string, int>
     */
    private function inventory(array $accounts, \DateTimeImmutable $dormantCutoff): array
    {
        $inv = array_fill_keys([
            'total', 'active', 'disabled', 'admins', 'activeAdmins', 'nonAdmins',
            'twoFactor', 'noTwoFactor', 'adminsWithoutTwoFactor', 'staleAdmins', 'neverLoggedIn',
        ], 0);

        foreach ($accounts as $a) {
            ++$inv['total'];
            $a->isActive ? ++$inv['active'] : null;
            $a->isDisabled ? ++$inv['disabled'] : null;

            if ($a->isAdmin) {
                ++$inv['admins'];
                $a->isActive ? ++$inv['activeAdmins'] : null;
                if ($a->isActive && !$a->hasTwoFactor) {
                    ++$inv['adminsWithoutTwoFactor'];
                }
                if ($a->isActive && $a->dormantSince($dormantCutoff)) {
                    ++$inv['staleAdmins'];
                }
            } else {
                ++$inv['nonAdmins'];
            }

            $a->hasTwoFactor ? ++$inv['twoFactor'] : ++$inv['noTwoFactor'];

            if ($a->neverLoggedIn()) {
                ++$inv['neverLoggedIn'];
            }
        }

        return $inv;
    }

    /**
     * @param list<BackendAccount> $accounts
     *
     * @return list<BackendAccount>
     */
    private function filter(array $accounts, UserListCriteria $c): array
    {
        return array_values(array_filter($accounts, static function (BackendAccount $a) use ($c): bool {
            if ('admin' === $c->role && !$a->isAdmin) {
                return false;
            }
            if ('user' === $c->role && $a->isAdmin) {
                return false;
            }
            if ('with' === $c->twoFactor && !$a->hasTwoFactor) {
                return false;
            }
            if ('without' === $c->twoFactor && $a->hasTwoFactor) {
                return false;
            }
            if ('active' === $c->state && !$a->isActive) {
                return false;
            }
            if ('disabled' === $c->state && !$a->isDisabled) {
                return false;
            }
            if (null !== $c->groupId && !\in_array($c->groupId, $a->groupIds, true)) {
                return false;
            }
            if (null !== $c->search) {
                $needle = mb_strtolower($c->search);
                if (!str_contains(mb_strtolower($a->username), $needle) && !str_contains(mb_strtolower($a->name), $needle)) {
                    return false;
                }
            }

            return true;
        }));
    }

    /**
     * @param list<BackendAccount> $accounts
     *
     * @return list<BackendAccount>
     */
    private function sort(array $accounts, UserListCriteria $c, \DateTimeImmutable $dormantCutoff): array
    {
        usort($accounts, function (BackendAccount $a, BackendAccount $b) use ($c, $dormantCutoff): int {
            return match ($c->sort) {
                'last_login' => ($b->lastLogin?->getTimestamp() ?? 0) <=> ($a->lastLogin?->getTimestamp() ?? 0),
                'created' => ($b->createdAt?->getTimestamp() ?? 0) <=> ($a->createdAt?->getTimestamp() ?? 0),
                'attention' => $this->attentionScore($b, $dormantCutoff) <=> $this->attentionScore($a, $dormantCutoff),
                default => strcasecmp($a->username, $b->username),
            };
        });

        return $accounts;
    }

    private function attentionScore(BackendAccount $a, \DateTimeImmutable $dormantCutoff): int
    {
        $score = 0;
        if ($a->isActive && $a->isAdmin && !$a->hasTwoFactor) {
            $score += 4;
        }
        if ($a->isActive && !$a->hasTwoFactor) {
            $score += 2;
        }
        if ($a->isActive && $a->isAdmin && $a->dormantSince($dormantCutoff)) {
            $score += 2;
        }
        if ($a->isDisabled && $a->isAdmin) {
            ++$score;
        }

        return $score;
    }

    /**
     * @param list<BackendAccount> $accounts
     * @param list<BackendGroup>   $groups
     *
     * @return list<AccountConcern>
     */
    private function concerns(array $accounts, array $groups, bool $enforce2fa, \DateTimeImmutable $dormantCutoff): array
    {
        $concerns = [];
        $activeAdmins = array_values(array_filter($accounts, static fn (BackendAccount $a): bool => $a->isAdmin && $a->isActive));
        $targeted = [];
        foreach ($this->events->topTargetedUsernames($this->clock->now()->modify('-30 days'), 20) as $row) {
            $targeted[mb_strtolower((string) $row['username'])] = (int) $row['attempts'];
        }

        foreach ($accounts as $a) {
            $username = mb_strtolower($a->username);
            if ($a->isAdmin && $a->isActive && \in_array($username, self::PREDICTABLE_ADMIN_NAMES, true)) {
                $isTargeted = ($targeted[$username] ?? 0) >= 20;
                $severity = (!$a->hasTwoFactor || $isTargeted) ? Severity::High : Severity::Medium;
                $concerns[] = new AccountConcern('predictable_admin', $severity, $a->displayName(),
                    'Predictable administrator username “'.$a->username.'” is a common attack target. Consider renaming it; this is hardening guidance, not a claim that the account is compromised.', $a->id);
            }

            if ($a->isAdmin && $a->isActive && !$a->hasTwoFactor && !$enforce2fa) {
                $concerns[] = new AccountConcern('admin_no_2fa', Severity::High, $a->displayName(),
                    'Active administrator account without two-factor authentication.', $a->id);
            }

            if ($a->isAdmin && $a->isActive && $a->dormantSince($dormantCutoff)) {
                $concerns[] = new AccountConcern('dormant_admin', Severity::Medium, $a->displayName(),
                    \sprintf('Administrator, last login %s — review whether this account is still needed.', $a->lastLogin?->format('d.m.Y') ?? 'unknown'), $a->id);
            }

            if ($a->isAdmin && $a->isDisabled) {
                $concerns[] = new AccountConcern('disabled_admin', Severity::Low, $a->displayName(),
                    'Disabled account that still holds administrator status. Remove admin, or delete the account if it is no longer needed.', $a->id);
            }
        }

        if (\count($activeAdmins) > self::ADMIN_COUNT_THRESHOLD) {
            $concerns[] = new AccountConcern('high_admin_count', Severity::Medium, \sprintf('%d active administrators', \count($activeAdmins)),
                \sprintf('More than %d accounts have full administrator access. Give each person the least privilege they need through groups instead.', self::ADMIN_COUNT_THRESHOLD));
        }

        // Correlate with recorded failed-login telemetry (reuse Login Security data).
        $adminUsernames = array_map(static fn (BackendAccount $a): string => mb_strtolower($a->username), $activeAdmins);
        foreach ($this->events->topTargetedUsernames($this->clock->now()->modify('-30 days'), 20) as $row) {
            if ($row['attempts'] >= 20 && \in_array(mb_strtolower($row['username']), $adminUsernames, true)) {
                $concerns[] = new AccountConcern('targeted_admin', Severity::Medium, $row['username'],
                    \sprintf('%d failed backend logins against this administrator username in the last 30 days. Confirm 2FA is on and consider renaming the account.', $row['attempts']));
            }
        }

        foreach ($groups as $group) {
            if (!$group->isDisabled && $group->isBroadlyPrivileged() && $group->memberCount > 0) {
                $concerns[] = new AccountConcern('broad_group', Severity::Low, $group->name,
                    'Broad administrative access — review recommended: '.implode('; ', $group->reviewFlags()).'.', $group->id);
            }
        }

        usort($concerns, static fn (AccountConcern $a, AccountConcern $b): int => $b->severity->rank() <=> $a->severity->rank());

        return $concerns;
    }
}
