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

namespace Vtinnovations\ContaoSecuritySuite\Protection;

final readonly class ExternalEnforcementRecord
{
    public function __construct(
        public int $id,
        public string $ip,
        public string $provider,
        public string $operation,
        public string $status,
        public ?string $externalId,
        public ?int $expiresAt,
        public string $reason,
        public int $attempts,
        public ?string $lastError,
        public int $updatedAt,
    ) {
    }

    /** @param array<string,mixed> $row */
    public static function fromRow(array $row): self
    {
        return new self(
            (int) $row['id'], (string) $row['ip'], (string) $row['provider'], (string) $row['operation'],
            (string) $row['status'], null !== ($row['externalId'] ?? null) ? (string) $row['externalId'] : null,
            null !== ($row['expiresAt'] ?? null) ? (int) $row['expiresAt'] : null, (string) ($row['reason'] ?? ''),
            (int) ($row['attempts'] ?? 0), null !== ($row['lastError'] ?? null) ? (string) $row['lastError'] : null,
            (int) ($row['updatedAt'] ?? 0),
        );
    }
}
