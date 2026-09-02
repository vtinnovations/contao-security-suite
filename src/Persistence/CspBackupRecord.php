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
 * A snapshot of a website root's native Contao CSP state taken before the
 * Security Suite changed it (tl_secsuite_csp_backup).
 */
final readonly class CspBackupRecord
{
    public const REASON_BEFORE_APPLY = 'before_apply';
    public const REASON_BEFORE_DISABLE = 'before_disable';
    public const REASON_BEFORE_RESTORE = 'before_restore';

    public function __construct(
        public int $id,
        public int $pageId,
        public \DateTimeImmutable $takenAt,
        public ?string $takenBy,
        public string $reason,
        public bool $wasSecuritySuiteManaged,
        public bool $prevEnableCsp,
        public bool $prevReportOnly,
        public bool $prevReportLog,
        public string $prevCsp,
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        return new self(
            id: (int) $row['id'],
            pageId: (int) $row['pageId'],
            takenAt: (new \DateTimeImmutable())->setTimestamp((int) $row['takenAt']),
            takenBy: null !== ($row['takenBy'] ?? null) ? (string) $row['takenBy'] : null,
            reason: (string) $row['reason'],
            wasSecuritySuiteManaged: (bool) $row['wasSecuritySuiteManaged'],
            prevEnableCsp: (bool) $row['prevEnableCsp'],
            prevReportOnly: (bool) $row['prevReportOnly'],
            prevReportLog: (bool) $row['prevReportLog'],
            prevCsp: (string) ($row['prevCsp'] ?? ''),
        );
    }
}
