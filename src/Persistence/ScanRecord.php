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

use Vtinnovations\ContaoSecuritySuite\Enum\ScanTrigger;

/**
 * One persisted row from tl_secsuite_scan.
 */
final readonly class ScanRecord
{
    public function __construct(
        public int $id,
        public \DateTimeImmutable $startedAt,
        public ?\DateTimeImmutable $completedAt,
        public string $status,
        public ScanTrigger $triggeredBy,
        public ?int $score,
        public ?int $durationMs,
        public int $totalChecks,
        public int $passedChecks,
        public int $erroredChecks,
        public int $countInfo,
        public int $countLow,
        public int $countMedium,
        public int $countHigh,
        public int $countCritical,
        public array $categoryScores = [],
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        return new self(
            id: (int) $row['id'],
            startedAt: (new \DateTimeImmutable())->setTimestamp((int) $row['startedAt']),
            completedAt: null !== $row['completedAt'] ? (new \DateTimeImmutable())->setTimestamp((int) $row['completedAt']) : null,
            status: (string) $row['status'],
            triggeredBy: ScanTrigger::tryFrom((string) $row['triggeredBy']) ?? ScanTrigger::System,
            score: null !== $row['score'] ? (int) $row['score'] : null,
            durationMs: null !== $row['durationMs'] ? (int) $row['durationMs'] : null,
            totalChecks: (int) $row['totalChecks'],
            passedChecks: (int) $row['passedChecks'],
            erroredChecks: (int) $row['erroredChecks'],
            countInfo: (int) $row['countInfo'],
            countLow: (int) $row['countLow'],
            countMedium: (int) $row['countMedium'],
            countHigh: (int) $row['countHigh'],
            countCritical: (int) $row['countCritical'],
            categoryScores: self::decodeScores($row['categoryScores'] ?? null),
        );
    }

    /**
     * @return array<string, int|null>
     */
    private static function decodeScores(mixed $raw): array
    {
        if (!\is_string($raw) || '' === $raw) {
            return [];
        }

        try {
            $decoded = json_decode($raw, true, 4, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [];
        }

        if (!\is_array($decoded)) {
            return [];
        }

        $scores = [];
        foreach ($decoded as $key => $value) {
            $scores[(string) $key] = null === $value ? null : (int) $value;
        }

        return $scores;
    }

    public function isComplete(): bool
    {
        return 'completed' === $this->status;
    }
}
