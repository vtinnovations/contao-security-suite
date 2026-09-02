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

namespace Vtinnovations\ContaoSecuritySuite\Persistence;

use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * One persisted row from tl_secsuite_event.
 */
final readonly class EventRecord
{
    /**
     * @param array<string, mixed> $metadata
     */
    public function __construct(
        public int $id,
        public EventType $type,
        public Severity $severity,
        public string $outcome,
        public string $source,
        public \DateTimeImmutable $firstSeen,
        public \DateTimeImmutable $lastSeen,
        public int $occurrences,
        public ?string $username,
        public ?int $userId,
        public bool $targetExists,
        public bool $targetIsAdmin,
        public ?string $ip,
        public ?string $userAgent,
        public ?string $context,
        public string $title,
        public ?int $scanId,
        public array $metadata = [],
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        return new self(
            id: (int) $row['id'],
            type: EventType::tryFrom((string) $row['eventType']) ?? EventType::SuspiciousRequest,
            severity: Severity::tryFrom((string) $row['severity']) ?? Severity::Info,
            outcome: (string) $row['outcome'],
            source: (string) $row['source'],
            firstSeen: (new \DateTimeImmutable())->setTimestamp((int) $row['firstSeen']),
            lastSeen: (new \DateTimeImmutable())->setTimestamp((int) $row['lastSeen']),
            occurrences: (int) $row['occurrences'],
            username: null !== $row['username'] ? (string) $row['username'] : null,
            userId: null !== $row['userId'] ? (int) $row['userId'] : null,
            targetExists: (bool) $row['targetExists'],
            targetIsAdmin: (bool) $row['targetIsAdmin'],
            ip: null !== $row['ip'] ? (string) $row['ip'] : null,
            userAgent: null !== $row['userAgent'] ? (string) $row['userAgent'] : null,
            context: null !== $row['context'] ? (string) $row['context'] : null,
            title: (string) $row['title'],
            scanId: null !== $row['scanId'] ? (int) $row['scanId'] : null,
            metadata: self::decodeMetadata($row['metadata'] ?? null),
        );
    }

    /**
     * @return array<string, mixed>
     */
    private static function decodeMetadata(mixed $raw): array
    {
        if (!\is_string($raw) || '' === $raw) {
            return [];
        }

        try {
            $decoded = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [];
        }

        return \is_array($decoded) ? $decoded : [];
    }
}
