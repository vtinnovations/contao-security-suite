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
 * One row of the file-integrity baseline (tl_secsuite_file_baseline).
 */
final readonly class FileBaselineEntry
{
    public function __construct(
        public string $path,
        public string $hash,
        public int $size,
        public int $modifiedAt,
        public string $classification,
        public int $baselineAt,
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        return new self(
            path: (string) $row['path'],
            hash: (string) $row['hash'],
            size: (int) $row['size'],
            modifiedAt: (int) $row['modifiedAt'],
            classification: (string) $row['classification'],
            baselineAt: (int) $row['baselineAt'],
        );
    }
}
