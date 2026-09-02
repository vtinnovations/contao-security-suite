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

namespace Vtinnovations\ContaoSecuritySuite\Extensions;

/**
 * Composer integrity signals: is composer.json readable and valid JSON, is
 * composer.lock present, is the installed metadata present, and does the lock
 * file match what is installed (where that is reliably detectable).
 */
final readonly class IntegrityReport
{
    /**
     * @param list<string> $issues
     */
    public function __construct(
        public bool $composerJsonValid,
        public bool $composerLockPresent,
        public bool $installedMetadataPresent,
        public bool $lockMatchesInstalled,
        public array $issues,
    ) {
    }

    public function isHealthy(): bool
    {
        return [] === $this->issues;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'composerJsonValid' => $this->composerJsonValid,
            'composerLockPresent' => $this->composerLockPresent,
            'installedMetadataPresent' => $this->installedMetadataPresent,
            'lockMatchesInstalled' => $this->lockMatchesInstalled,
            'issues' => $this->issues,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            composerJsonValid: (bool) ($data['composerJsonValid'] ?? false),
            composerLockPresent: (bool) ($data['composerLockPresent'] ?? false),
            installedMetadataPresent: (bool) ($data['installedMetadataPresent'] ?? false),
            lockMatchesInstalled: (bool) ($data['lockMatchesInstalled'] ?? true),
            issues: array_values(array_map('strval', (array) ($data['issues'] ?? []))),
        );
    }
}
