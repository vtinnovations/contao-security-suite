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
 * Everything the Files screen renders. It reflects the last completed audit
 * scan (there is no scan on page load) plus the current baseline status.
 */
final readonly class FileSecurityView
{
    public function __construct(
        public ?FileScanResult $lastScan,
        public bool $baselineEstablished,
        public int $baselineFileCount,
        public ?\DateTimeImmutable $baselineAt,
        public ?\DateTimeImmutable $lastScanAt,
        public string $filter,
    ) {
    }

    public function hasScan(): bool
    {
        return null !== $this->lastScan;
    }

    /**
     * @return list<FileFinding>
     */
    public function findings(): array
    {
        if (null === $this->lastScan) {
            return [];
        }

        if ('all' === $this->filter || '' === $this->filter) {
            return $this->lastScan->findings;
        }

        return $this->lastScan->findingsOfKind($this->filter);
    }

    public function findingCount(string $kind): int
    {
        return null === $this->lastScan ? 0 : \count($this->lastScan->findingsOfKind($kind));
    }

    /**
     * @return list<FileChange>
     */
    public function changes(): array
    {
        return $this->lastScan?->changes ?? [];
    }

    /**
     * @return list<array{path: string, modifiedAt: int, classification: string}>
     */
    public function recentChanges(): array
    {
        return $this->lastScan?->recentChanges ?? [];
    }
}
