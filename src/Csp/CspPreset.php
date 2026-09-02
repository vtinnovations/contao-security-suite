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
 * One selectable CSP requirement. Presets are data, not Twig fragments: each
 * declares which directives/sources it contributes (the *minimum* reasonably
 * required), an optional user input field, and a category. Labels and
 * descriptions live in the translation files under `csp.preset.<id>`.
 *
 * @see CspPresetRegistry for the concrete set
 */
final readonly class CspPreset
{
    /**
     * @param list<CspPresetOption>                       $options
     * @param \Closure(array<string, string>): CspDirectiveSet $contribution receives the raw option values keyed by option name
     */
    public function __construct(
        public string $id,
        public string $category,
        public \Closure $contribution,
        public array $options = [],
        public bool $broad = false,
        public bool $compatibility = false,
    ) {
    }

    public function requiresInput(): bool
    {
        return [] !== $this->options;
    }

    /**
     * @param array<string, string> $optionValues
     */
    public function contribute(array $optionValues): CspDirectiveSet
    {
        return ($this->contribution)($optionValues);
    }

    /**
     * Whether this preset produces nothing for the given input (an
     * input-requiring preset with an empty field).
     *
     * @param array<string, string> $optionValues
     */
    public function isInert(array $optionValues): bool
    {
        return $this->contribute($optionValues)->isEmpty();
    }
}
