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

final readonly class BackendSessionRecord
{
    public function __construct(
        public int $id,
        public int $userId,
        public string $username,
        public string $sessionHash,
        public string $ip,
        public int $loginAt,
        public int $lastActivityAt,
        public string $userAgentHash,
        public bool $challengeRequired,
        public bool $challengePassed,
        public bool $suspicious,
        public int $riskScore,
        public bool $active,
        public ?int $terminatedAt,
        public ?string $terminatedBy,
        public ?string $lastReason,
    ) {
    }

    /** @param array<string,mixed> $row */
    public static function fromRow(array $row): self
    {
        return new self(
            (int) $row['id'],
            (int) $row['userId'],
            (string) $row['username'],
            (string) $row['sessionHash'],
            (string) $row['ip'],
            (int) $row['loginAt'],
            (int) $row['lastActivityAt'],
            (string) $row['userAgentHash'],
            (bool) $row['challengeRequired'],
            (bool) $row['challengePassed'],
            (bool) $row['suspicious'],
            (int) $row['riskScore'],
            (bool) $row['active'],
            null !== ($row['terminatedAt'] ?? null) ? (int) $row['terminatedAt'] : null,
            null !== ($row['terminatedBy'] ?? null) ? (string) $row['terminatedBy'] : null,
            null !== ($row['lastReason'] ?? null) ? (string) $row['lastReason'] : null,
        );
    }

    public function status(): string
    {
        return !$this->active ? 'terminated' : ($this->suspicious ? 'suspicious' : 'active');
    }
}
