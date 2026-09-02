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

use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * One persisted row from tl_secsuite_finding.
 */
final readonly class FindingRecord
{
    /**
     * @param list<string> $evidence
     */
    public function __construct(
        public int $id,
        public string $checkKey,
        public string $category,
        public Severity $severity,
        public FindingStatus $status,
        public string $title,
        public string $summary,
        public array $evidence,
        public ?string $affectedComponent,
        public RemediationType $remediationType,
        public int $scoreWeight,
        public \DateTimeImmutable $firstDetected,
        public \DateTimeImmutable $lastDetected,
        public ?\DateTimeImmutable $resolvedAt,
        public ?string $statusActor = null,
        public ?string $statusReason = null,
        public ?\DateTimeImmutable $statusChangedAt = null,
        public ?\DateTimeImmutable $riskAcceptedUntil = null,
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        return new self(
            id: (int) $row['id'],
            checkKey: (string) $row['checkKey'],
            category: (string) $row['category'],
            severity: Severity::tryFrom((string) $row['severity']) ?? Severity::Info,
            status: FindingStatus::tryFrom((string) $row['status']) ?? FindingStatus::Open,
            title: (string) $row['title'],
            summary: (string) ($row['summary'] ?? ''),
            evidence: self::decodeEvidence($row['evidence'] ?? null),
            affectedComponent: null !== $row['affectedComponent'] ? (string) $row['affectedComponent'] : null,
            remediationType: RemediationType::tryFrom((string) $row['remediationType']) ?? RemediationType::Manual,
            scoreWeight: (int) $row['scoreWeight'],
            firstDetected: (new \DateTimeImmutable())->setTimestamp((int) $row['firstDetected']),
            lastDetected: (new \DateTimeImmutable())->setTimestamp((int) $row['lastDetected']),
            resolvedAt: null !== $row['resolvedAt'] ? (new \DateTimeImmutable())->setTimestamp((int) $row['resolvedAt']) : null,
            statusActor: null !== ($row['statusActor'] ?? null) ? (string) $row['statusActor'] : null,
            statusReason: null !== ($row['statusReason'] ?? null) ? (string) $row['statusReason'] : null,
            statusChangedAt: null !== ($row['statusChangedAt'] ?? null) ? (new \DateTimeImmutable())->setTimestamp((int) $row['statusChangedAt']) : null,
            riskAcceptedUntil: null !== ($row['riskAcceptedUntil'] ?? null) ? (new \DateTimeImmutable())->setTimestamp((int) $row['riskAcceptedUntil']) : null,
        );
    }

    public function isOpen(): bool
    {
        return FindingStatus::Open === $this->status || FindingStatus::RemediationPending === $this->status;
    }

    /** A risk acceptance with an expiry date that has already passed. */
    public function riskAcceptanceLapsed(\DateTimeImmutable $now): bool
    {
        return FindingStatus::RiskAccepted === $this->status
            && null !== $this->riskAcceptedUntil
            && $this->riskAcceptedUntil <= $now;
    }

    /**
     * @return list<string>
     */
    private static function decodeEvidence(mixed $raw): array
    {
        if (!\is_string($raw) || '' === $raw) {
            return [];
        }

        try {
            $decoded = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [];
        }

        return \is_array($decoded) ? array_values(array_map(strval(...), $decoded)) : [];
    }
}
