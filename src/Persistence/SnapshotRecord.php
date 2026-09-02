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

/**
 * One cached result of an expensive audit step (effective-header probe,
 * filesystem scan, dependency audit), read from tl_secsuite_snapshot.
 */
final readonly class SnapshotRecord
{
    /**
     * @param array<string, mixed> $payload
     */
    public function __construct(
        public string $kind,
        public string $scope,
        public \DateTimeImmutable $capturedAt,
        public string $status,
        public string $summary,
        public array $payload,
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        $decoded = json_decode((string) ($row['payload'] ?? ''), true);

        return new self(
            kind: (string) $row['kind'],
            scope: (string) $row['scope'],
            capturedAt: (new \DateTimeImmutable())->setTimestamp((int) ($row['capturedAt'] ?? 0)),
            status: (string) ($row['status'] ?? ''),
            summary: (string) ($row['summary'] ?? ''),
            payload: \is_array($decoded) ? $decoded : [],
        );
    }
}
