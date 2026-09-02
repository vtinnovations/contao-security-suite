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

namespace Vtinnovations\ContaoSecuritySuite\Security;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;

/**
 * Row-level backend account inventory for the Login Security screen's "accounts
 * requiring attention" list. Reads only non-sensitive columns from tl_user and
 * fails safe to an empty list.
 *
 * "Active" uses the same rule Contao applies at authentication: not disabled and
 * within any start/stop window.
 */
final class BackendUserDirectory
{
    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * @return list<BackendUserProfile>
     */
    public function profiles(): array
    {
        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT id, username, admin, disable, useTwoFactor, start, stop, lastLogin, dateAdded FROM tl_user',
            );
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not read the backend user directory.', ['message' => $e->getMessage()]);

            return [];
        }

        $now = $this->clock->now()->getTimestamp();

        return array_map(function (array $row) use ($now): BackendUserProfile {
            return new BackendUserProfile(
                id: (int) $row['id'],
                username: (string) $row['username'],
                isAdmin: (bool) $row['admin'],
                isDisabled: (bool) $row['disable'],
                hasTwoFactor: (bool) $row['useTwoFactor'],
                isActive: !(bool) $row['disable'] && $this->withinWindow($row['start'] ?? null, $row['stop'] ?? null, $now),
                lastLogin: $this->timestamp($row['lastLogin'] ?? null),
                createdAt: $this->timestamp($row['dateAdded'] ?? null),
            );
        }, $rows);
    }

    private function withinWindow(mixed $start, mixed $stop, int $now): bool
    {
        $start = is_numeric($start) ? (int) $start : 0;
        $stop = is_numeric($stop) ? (int) $stop : 0;

        return !($start > 0 && $start > $now) && !($stop > 0 && $stop <= $now);
    }

    private function timestamp(mixed $value): ?\DateTimeImmutable
    {
        $value = is_numeric($value) ? (int) $value : 0;

        return $value > 0 ? (new \DateTimeImmutable())->setTimestamp($value) : null;
    }
}
