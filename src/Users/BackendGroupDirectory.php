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

/**
 * Reads tl_user_group and parses the serialized permission blobs into
 * {@see BackendGroup} value objects. Fails safe to an empty list.
 */
final class BackendGroupDirectory
{
    public function __construct(
        private readonly Connection $connection,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * @param array<int, int> $memberCounts group id => number of members, for context
     *
     * @return list<BackendGroup>
     */
    public function groups(array $memberCounts = []): array
    {
        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT id, name, modules, fop, filemounts, pagemounts, alexf, disable FROM tl_user_group ORDER BY name',
            );
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not read the backend user groups.', ['message' => $e->getMessage()]);

            return [];
        }

        return array_map(fn (array $row): BackendGroup => new BackendGroup(
            id: (int) $row['id'],
            name: (string) $row['name'],
            modules: $this->values($row['modules'] ?? null),
            fileOperations: $this->values($row['fop'] ?? null),
            fileMounts: $this->values($row['filemounts'] ?? null),
            pageMounts: $this->values($row['pagemounts'] ?? null),
            allowedFields: $this->values($row['alexf'] ?? null),
            isDisabled: (bool) ($row['disable'] ?? false),
            memberCount: $memberCounts[(int) $row['id']] ?? 0,
        ), $rows);
    }

    /**
     * @return list<string>
     */
    private function values(mixed $serialized): array
    {
        if (!\is_string($serialized) || '' === $serialized) {
            return [];
        }

        $decoded = @unserialize($serialized, ['allowed_classes' => false]);

        if (!\is_array($decoded)) {
            return [];
        }

        return array_values(array_filter(array_map('strval', $decoded), static fn (string $v): bool => '' !== $v));
    }
}
