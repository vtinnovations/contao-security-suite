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

use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * One thing the filesystem audit flagged about a file. Wording is cautious —
 * "suspicious", "review recommended" — never "malware".
 */
final readonly class FileFinding
{
    public const KIND_SENSITIVE = 'sensitive_exposure';
    public const KIND_SUSPICIOUS = 'suspicious_file';
    public const KIND_MIME_MISMATCH = 'mime_mismatch';
    public const KIND_PERMISSION = 'permission';

    public function __construct(
        public string $kind,
        public Severity $severity,
        public string $path,
        public string $detail,
        public ?bool $httpAccessible = null,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return ['kind' => $this->kind, 'severity' => $this->severity->value, 'path' => $this->path, 'detail' => $this->detail, 'httpAccessible' => $this->httpAccessible];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            (string) ($data['kind'] ?? ''),
            Severity::tryFrom((string) ($data['severity'] ?? 'medium')) ?? Severity::Medium,
            (string) ($data['path'] ?? ''),
            (string) ($data['detail'] ?? ''),
            \array_key_exists('httpAccessible', $data) ? (null === $data['httpAccessible'] ? null : (bool) $data['httpAccessible']) : null,
        );
    }
}
