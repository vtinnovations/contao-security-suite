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

use Contao\StringUtil;
use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;

/**
 * Reads the full backend-account inventory from Contao's tl_user table for the
 * Users & Access audit. Non-sensitive Contao columns only; fails safe to an
 * unavailable inventory.
 */
final class BackendAccountDirectory
{
    private bool $lastReadAvailable = true;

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
                        lastLogin, dateAdded, pwChange
                 FROM tl_user ORDER BY username',
            );
        } catch (\Throwable $e) {
            $this->lastReadAvailable = false;
            $this->logger?->warning('Security Suite could not read the backend account directory.', ['message' => $e->getMessage()]);

            return [];
        }

        $this->lastReadAvailable = true;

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
            );
        }, $rows);
    }

    /**
     * Distinguishes a genuinely empty tl_user table from a read failure.
     * Contao installations can legitimately have no backend accounts during
     * setup, so callers must not infer availability from accounts() alone.
     */
    public function lastReadAvailable(): bool
    {
        return $this->lastReadAvailable;
    }

    /**
     * @return list<int>
     */
    private function ids(mixed $serialized): array
    {
        $decoded = StringUtil::deserialize($serialized, true);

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
