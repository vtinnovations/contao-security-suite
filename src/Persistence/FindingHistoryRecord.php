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

use Vtinnovations\ContaoSecuritySuite\Enum\FindingHistoryAction;

/**
 * One persisted row from tl_secsuite_finding_history.
 */
final readonly class FindingHistoryRecord
{
    public function __construct(
        public int $id,
        public int $findingId,
        public string $checkKey,
        public FindingHistoryAction $action,
        public ?string $fromStatus,
        public ?string $toStatus,
        public ?string $severity,
        public ?string $actor,
        public ?string $reason,
        public ?int $scanId,
        public \DateTimeImmutable $createdAt,
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        return new self(
            id: (int) $row['id'],
            findingId: (int) $row['findingId'],
            checkKey: (string) $row['checkKey'],
            action: FindingHistoryAction::tryFrom((string) $row['action']) ?? FindingHistoryAction::Detected,
            fromStatus: null !== $row['fromStatus'] ? (string) $row['fromStatus'] : null,
            toStatus: null !== $row['toStatus'] ? (string) $row['toStatus'] : null,
            severity: null !== $row['severity'] ? (string) $row['severity'] : null,
            actor: null !== $row['actor'] ? (string) $row['actor'] : null,
            reason: null !== $row['reason'] ? (string) $row['reason'] : null,
            scanId: null !== $row['scanId'] ? (int) $row['scanId'] : null,
            createdAt: (new \DateTimeImmutable())->setTimestamp((int) $row['createdAt']),
        );
    }
}
