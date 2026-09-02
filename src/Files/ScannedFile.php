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
 * One file examined by the bounded filesystem scan. `hash` is null when the file
 * was too large to hash or unreadable.
 */
final readonly class ScannedFile
{
    public function __construct(
        public string $path,
        public int $size,
        public int $modifiedAt,
        public int $permissions,
        public ?string $hash,
        public bool $executable,
        public bool $readable,
        public bool $public,
        public bool $uploadArea,
    ) {
    }

    public function basename(): string
    {
        return basename($this->path);
    }

    public function extension(): string
    {
        return strtolower(pathinfo($this->path, PATHINFO_EXTENSION));
    }

    public function worldWritable(): bool
    {
        return 0 !== ($this->permissions & 0o002);
    }

    public function permissionString(): string
    {
        return substr(sprintf('%04o', $this->permissions), -4);
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'path' => $this->path,
            'size' => $this->size,
            'modifiedAt' => $this->modifiedAt,
            'permissions' => $this->permissions,
            'hash' => $this->hash,
            'executable' => $this->executable,
            'readable' => $this->readable,
            'public' => $this->public,
            'uploadArea' => $this->uploadArea,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            path: (string) ($data['path'] ?? ''),
            size: (int) ($data['size'] ?? 0),
            modifiedAt: (int) ($data['modifiedAt'] ?? 0),
            permissions: (int) ($data['permissions'] ?? 0),
            hash: isset($data['hash']) ? (string) $data['hash'] : null,
            executable: (bool) ($data['executable'] ?? false),
            readable: (bool) ($data['readable'] ?? true),
            public: (bool) ($data['public'] ?? false),
            uploadArea: (bool) ($data['uploadArea'] ?? false),
        );
    }
}
