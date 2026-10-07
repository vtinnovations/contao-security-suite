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

/**
 * One row from tl_secsuite_ip_block. `expiresAt === null` means a permanent
 * manual block; a block is only enforced while {@see self::isEnforced()}.
 */
final readonly class IpBlockRecord
{
    public const STATUS_ACTIVE = 'active';
    public const STATUS_LIFTED = 'lifted';
    public const STATUS_EXPIRED = 'expired';

    public const RULE_SOURCE_IP = 'source_ip';
    public const RULE_IP_USERNAME = 'ip_username';
    public const RULE_PASSWORD_SPRAY = 'password_spray';
    public const RULE_PATH_PROBE = 'malicious_path_probe';
    public const RULE_FRONTEND_ABUSE = 'frontend_abuse';
    public const RULE_CHALLENGE_FAILURE = 'challenge_failure';
    public const RULE_MANUAL = 'manual';

    public function __construct(
        public int $id,
        public string $ip,
        public ?string $cidr,
        public string $scope,
        public string $ruleKey,
        public string $reason,
        public string $source,
        public ?string $actor,
        public ?string $username,
        public bool $attackModeAtCreation,
        public string $status,
        public int $createdAt,
        public ?int $expiresAt,
        public int $lastActivityAt,
        public ?int $liftedAt,
        public ?string $liftedBy,
        public ?string $liftReason,
        public int $attemptCount,
        public int $hitCount,
        public int $priorAutoBlocks,
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        return new self(
            id: (int) $row['id'],
            ip: (string) $row['ip'],
            cidr: null !== ($row['cidr'] ?? null) ? (string) $row['cidr'] : null,
            scope: (string) ($row['scope'] ?? 'ip'),
            ruleKey: (string) ($row['ruleKey'] ?? self::RULE_MANUAL),
            reason: (string) ($row['reason'] ?? ''),
            source: (string) ($row['source'] ?? 'auto'),
            actor: null !== ($row['actor'] ?? null) ? (string) $row['actor'] : null,
            username: null !== ($row['username'] ?? null) ? (string) $row['username'] : null,
            attackModeAtCreation: (bool) ($row['attackModeAtCreation'] ?? false),
            status: (string) ($row['status'] ?? self::STATUS_ACTIVE),
            createdAt: (int) ($row['createdAt'] ?? 0),
            expiresAt: null !== ($row['expiresAt'] ?? null) ? (int) $row['expiresAt'] : null,
            lastActivityAt: (int) ($row['lastActivityAt'] ?? 0),
            liftedAt: null !== ($row['liftedAt'] ?? null) ? (int) $row['liftedAt'] : null,
            liftedBy: null !== ($row['liftedBy'] ?? null) ? (string) $row['liftedBy'] : null,
            liftReason: null !== ($row['liftReason'] ?? null) ? (string) $row['liftReason'] : null,
            attemptCount: (int) ($row['attemptCount'] ?? 0),
            hitCount: (int) ($row['hitCount'] ?? 0),
            priorAutoBlocks: (int) ($row['priorAutoBlocks'] ?? 0),
        );
    }

    public function isPermanent(): bool
    {
        return null === $this->expiresAt;
    }

    public function isManual(): bool
    {
        return 'manual' === $this->source;
    }

    public function isNetwork(): bool
    {
        return 'network' === $this->scope;
    }

    /** The target string an administrator sees / an action refers to. */
    public function target(): string
    {
        return $this->isNetwork() && null !== $this->cidr ? $this->cidr : $this->ip;
    }

    /**
     * Whether this block should still stop a request right now. An expired block
     * stops enforcing immediately, before the retention cron sweeps it (#38).
     */
    public function isEnforced(int $now): bool
    {
        if (self::STATUS_ACTIVE !== $this->status) {
            return false;
        }

        return null === $this->expiresAt || $this->expiresAt > $now;
    }

    public function remainingSeconds(int $now): int
    {
        if (null === $this->expiresAt) {
            return 0; // permanent — no meaningful Retry-After
        }

        return max(0, $this->expiresAt - $now);
    }

    /** Total attempts represented by the initiating count and later rejected hits. */
    public function totalAttempts(): int
    {
        return $this->attemptCount + $this->hitCount;
    }
}
