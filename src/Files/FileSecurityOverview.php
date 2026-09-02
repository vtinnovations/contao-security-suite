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

namespace Vtinnovations\ContaoSecuritySuite\Files;

/**
 * Read-only view model for the Files screen. It never triggers a scan — it shows
 * the cached result of the last audit and the current baseline status.
 */
final class FileSecurityOverview
{
    private const FILTERS = ['all', FileFinding::KIND_SENSITIVE, FileFinding::KIND_SUSPICIOUS, FileFinding::KIND_MIME_MISMATCH, FileFinding::KIND_PERMISSION];

    public function __construct(
        private readonly FileSecurityScanner $scanner,
        private readonly FileBaselineRepository $baseline,
    ) {
    }

    public function build(?string $filter): FileSecurityView
    {
        $filter = \in_array($filter, self::FILTERS, true) ? (string) $filter : 'all';
        $last = $this->scanner->cached();

        return new FileSecurityView(
            lastScan: $last,
            baselineEstablished: $this->baseline->isEstablished(),
            baselineFileCount: $this->baseline->count(),
            baselineAt: $this->baseline->establishedAt(),
            lastScanAt: null !== $last && $last->scannedAt > 0 ? (new \DateTimeImmutable())->setTimestamp($last->scannedAt) : null,
            filter: $filter,
        );
    }
}
