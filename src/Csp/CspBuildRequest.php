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

namespace Vtinnovations\ContaoSecuritySuite\Csp;

/**
 * The inputs to {@see CspPolicyBuilder::build()}: which presets are selected
 * (with their option values), the advanced custom rules, the explicit
 * unsafe-inline opt-ins, whether to fold in an existing native policy, and
 * whether to include the safe baseline.
 */
final readonly class CspBuildRequest
{
    /**
     * @param list<array{id: string, options: array<string, string>}> $selectedPresets
     */
    public function __construct(
        public array $selectedPresets = [],
        public ?string $customRules = null,
        public bool $includeBaseline = true,
        public bool $allowUnsafeInlineScript = false,
        public bool $allowUnsafeInlineStyle = false,
        public ?string $preservedPolicy = null,
    ) {
    }

    /**
     * @return list<string>
     */
    public function presetIds(): array
    {
        return array_values(array_map(static fn (array $p): string => $p['id'], $this->selectedPresets));
    }

    /**
     * @param array<string, mixed> $request raw POST/GET data
     * @param list<string>         $knownPresetIds
     */
    public static function fromRequest(array $request, array $knownPresetIds): self
    {
        $rawPresets = $request['presets'] ?? [];
        $rawPresets = \is_array($rawPresets) ? $rawPresets : [];
        $rawOptions = \is_array($request['presetOptions'] ?? null) ? $request['presetOptions'] : [];

        $selected = [];

        foreach ($rawPresets as $id) {
            $id = (string) $id;

            if (!\in_array($id, $knownPresetIds, true) || isset($selected[$id])) {
                continue;
            }

            $options = [];

            foreach ((array) ($rawOptions[$id] ?? []) as $name => $value) {
                if (\is_scalar($value)) {
                    $options[(string) $name] = mb_substr((string) $value, 0, 2000);
                }
            }

            $selected[$id] = ['id' => $id, 'options' => $options];
        }

        $custom = $request['customRules'] ?? null;
        $custom = \is_string($custom) ? mb_substr($custom, 0, 8000) : null;

        $preserved = null;

        if (!empty($request['preserveExisting']) && \is_string($request['preservedPolicy'] ?? null)) {
            $preserved = mb_substr($request['preservedPolicy'], 0, 8000);
        }

        return new self(
            selectedPresets: array_values($selected),
            customRules: $custom,
            includeBaseline: !empty($request['baseline']),
            allowUnsafeInlineScript: !empty($request['allowUnsafeInlineScript']),
            allowUnsafeInlineStyle: !empty($request['allowUnsafeInlineStyle']),
            preservedPolicy: $preserved,
        );
    }
}
