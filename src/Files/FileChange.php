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
 * One difference between the current filesystem state and the recorded
 * integrity baseline. Phrased as a filesystem fact ("modification time",
 * "content hash changed"), never as an attribution.
 */
final readonly class FileChange
{
    public const ADDED = 'added';
    public const CHANGED = 'changed';
    public const REMOVED = 'removed';

    public function __construct(
        public string $type,
        public string $path,
        public string $classification,
        public ?int $modifiedAt = null,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return ['type' => $this->type, 'path' => $this->path, 'classification' => $this->classification, 'modifiedAt' => $this->modifiedAt];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            (string) ($data['type'] ?? ''),
            (string) ($data['path'] ?? ''),
            (string) ($data['classification'] ?? ''),
            isset($data['modifiedAt']) ? (int) $data['modifiedAt'] : null,
        );
    }
}
