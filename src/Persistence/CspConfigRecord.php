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

use Vtinnovations\ContaoSecuritySuite\Csp\CspBuildRequest;

/**
 * The Security Suite CSP editor state for one website root (tl_secsuite_csp_config).
 */
final readonly class CspConfigRecord
{
    /**
     * @param list<array{id: string, options: array<string, string>}> $presets
     */
    public function __construct(
        public ?int $id,
        public int $pageId,
        public bool $managed,
        public bool $includeBaseline,
        public bool $allowUnsafeInlineScript,
        public bool $allowUnsafeInlineStyle,
        public array $presets,
        public ?string $customRules,
        public ?string $compiledPolicy,
        public ?string $updatedBy,
        public ?\DateTimeImmutable $appliedAt,
    ) {
    }

    public static function empty(int $pageId): self
    {
        return new self($pageId > 0 ? null : null, $pageId, false, true, false, false, [], null, null, null, null);
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        return new self(
            id: (int) $row['id'],
            pageId: (int) $row['pageId'],
            managed: (bool) $row['managed'],
            includeBaseline: (bool) $row['includeBaseline'],
            allowUnsafeInlineScript: (bool) $row['allowUnsafeInlineScript'],
            allowUnsafeInlineStyle: (bool) $row['allowUnsafeInlineStyle'],
            presets: self::decodePresets($row['presets'] ?? null),
            customRules: null !== ($row['customRules'] ?? null) && '' !== $row['customRules'] ? (string) $row['customRules'] : null,
            compiledPolicy: null !== ($row['compiledPolicy'] ?? null) && '' !== $row['compiledPolicy'] ? (string) $row['compiledPolicy'] : null,
            updatedBy: null !== ($row['updatedBy'] ?? null) ? (string) $row['updatedBy'] : null,
            appliedAt: null !== ($row['appliedAt'] ?? null) ? (new \DateTimeImmutable())->setTimestamp((int) $row['appliedAt']) : null,
        );
    }

    /**
     * @return list<string>
     */
    public function selectedPresetIds(): array
    {
        return array_values(array_map(static fn (array $p): string => $p['id'], $this->presets));
    }

    /**
     * @return array<string, string>
     */
    public function optionsFor(string $presetId): array
    {
        foreach ($this->presets as $preset) {
            if ($preset['id'] === $presetId) {
                return $preset['options'];
            }
        }

        return [];
    }

    public function hasCustomRules(): bool
    {
        return null !== $this->customRules && '' !== trim($this->customRules);
    }

    public function toBuildRequest(?string $preservedPolicy = null): CspBuildRequest
    {
        return new CspBuildRequest(
            selectedPresets: $this->presets,
            customRules: $this->customRules,
            includeBaseline: $this->includeBaseline,
            allowUnsafeInlineScript: $this->allowUnsafeInlineScript,
            allowUnsafeInlineStyle: $this->allowUnsafeInlineStyle,
            preservedPolicy: $preservedPolicy,
        );
    }

    /**
     * @return list<array{id: string, options: array<string, string>}>
     */
    private static function decodePresets(mixed $raw): array
    {
        if (!\is_string($raw) || '' === $raw) {
            return [];
        }

        try {
            $decoded = json_decode($raw, true, 6, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [];
        }

        if (!\is_array($decoded)) {
            return [];
        }

        $out = [];

        foreach ($decoded as $entry) {
            if (!\is_array($entry) || !isset($entry['id'])) {
                continue;
            }

            $options = [];

            foreach ((array) ($entry['options'] ?? []) as $name => $value) {
                if (\is_scalar($value)) {
                    $options[(string) $name] = (string) $value;
                }
            }

            $out[] = ['id' => (string) $entry['id'], 'options' => $options];
        }

        return $out;
    }
}
