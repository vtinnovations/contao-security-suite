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

namespace Vtinnovations\ContaoSecuritySuite\Headers;

/**
 * The persisted header configuration for one website root
 * (tl_secsuite_header_config).
 */
final readonly class HeaderConfigRecord
{
    public function __construct(
        public int $pageId,
        public bool $managed,
        public string $preset,
        public AppHeaderPolicy $policy,
        public ?string $updatedBy,
        public ?\DateTimeImmutable $appliedAt,
    ) {
    }

    public static function empty(int $pageId): self
    {
        return new self($pageId, false, 'recommended', AppHeaderPolicy::empty(), null, null);
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        $permissions = json_decode((string) ($row['permissionsPolicy'] ?? ''), true);
        $custom = json_decode((string) ($row['customHeaders'] ?? ''), true);

        $policy = new AppHeaderPolicy(
            contentTypeOptions: (bool) ($row['contentTypeOptions'] ?? true),
            referrerPolicy: self::nullableString($row['referrerPolicy'] ?? null),
            frameOptions: self::nullableString($row['frameOptions'] ?? null),
            permissionsPolicy: \is_array($permissions) ? array_map('strval', $permissions) : [],
            crossOriginOpenerPolicy: self::nullableString($row['crossOriginOpenerPolicy'] ?? null),
            crossOriginResourcePolicy: self::nullableString($row['crossOriginResourcePolicy'] ?? null),
            crossOriginEmbedderPolicy: self::nullableString($row['crossOriginEmbedderPolicy'] ?? null),
            customHeaders: \is_array($custom) ? array_map('strval', $custom) : [],
        );

        return new self(
            pageId: (int) $row['pageId'],
            managed: (bool) ($row['managed'] ?? false),
            preset: (string) ($row['preset'] ?? 'custom'),
            policy: $policy,
            updatedBy: self::nullableString($row['updatedBy'] ?? null),
            appliedAt: isset($row['appliedAt']) && $row['appliedAt'] > 0
                ? (new \DateTimeImmutable())->setTimestamp((int) $row['appliedAt'])
                : null,
        );
    }

    private static function nullableString(mixed $value): ?string
    {
        $value = null !== $value ? trim((string) $value) : '';

        return '' === $value ? null : $value;
    }
}
