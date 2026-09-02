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

namespace Vtinnovations\ContaoSecuritySuite\Settings;

/**
 * The outcome of {@see SecuritySuiteSettings::update()}.
 */
final readonly class SettingsUpdateResult
{
    /**
     * @param list<string> $changedKeys
     * @param list<string> $securityRelevantChanges keys whose change was logged + evented
     * @param list<string> $errors                  human-readable validation failures
     */
    public function __construct(
        public array $changedKeys,
        public array $securityRelevantChanges,
        public array $errors,
    ) {
    }

    public function hasChanges(): bool
    {
        return [] !== $this->changedKeys;
    }

    public function hasErrors(): bool
    {
        return [] !== $this->errors;
    }
}
