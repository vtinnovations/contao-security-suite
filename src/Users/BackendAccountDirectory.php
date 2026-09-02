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

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;

/**
 * Reads the full backend-account inventory from tl_user for the Users & Access
 * audit. Non-sensitive columns only; fails safe to an empty list.
 */
final class BackendAccountDirectory
{
    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * @return list<BackendAccount>
     */
    public function accounts(): array
    {
        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT id, username, name, admin, disable, useTwoFactor, start, stop, inherit, groups,
                        lastLogin, currentLogin, dateAdded, pwChange, locked
                 FROM tl_user ORDER BY username',
            );
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not read the backend account directory.', ['message' => $e->getMessage()]);

            return [];
        }

        $now = $this->clock->now()->getTimestamp();

        return array_map(function (array $row) use ($now): BackendAccount {
            return new BackendAccount(
                id: (int) $row['id'],
                username: (string) $row['username'],
                name: (string) ($row['name'] ?? ''),
                isAdmin: (bool) $row['admin'],
                isDisabled: (bool) $row['disable'],
                hasTwoFactor: (bool) $row['useTwoFactor'],
                isActive: !(bool) $row['disable'] && $this->withinWindow($row['start'] ?? null, $row['stop'] ?? null, $now),
                inherit: (string) ($row['inherit'] ?? 'group'),
                groupIds: $this->ids($row['groups'] ?? null),
                lastLogin: $this->timestamp($row['lastLogin'] ?? null),
                createdAt: $this->timestamp($row['dateAdded'] ?? null),
                passwordChangeRequested: (bool) ($row['pwChange'] ?? false),
                locked: is_numeric($row['locked'] ?? null) && (int) $row['locked'] > $now,
            );
        }, $rows);
    }

    /**
     * @return list<int>
     */
    private function ids(mixed $serialized): array
    {
        if (!\is_string($serialized) || '' === $serialized) {
            return [];
        }

        $decoded = @unserialize($serialized, ['allowed_classes' => false]);

        if (!\is_array($decoded)) {
            return [];
        }

        return array_values(array_filter(array_map('intval', $decoded), static fn (int $id): bool => $id > 0));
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
