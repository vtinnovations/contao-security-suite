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
 * Checks the local Composer metadata for consistency. It reads only — it never
 * runs `composer update` or `composer install`.
 */
final class ComposerIntegrityAnalyzer
{
    public function __construct(private readonly string $projectDir)
    {
    }

    public function analyze(): IntegrityReport
    {
        $dir = rtrim($this->projectDir, '/');
        $issues = [];

        $composerJson = $dir.'/composer.json';
        $composerJsonValid = false;
        $rootRequire = [];

        if (!is_file($composerJson)) {
            $issues[] = 'composer.json is missing from the project root.';
        } elseif (!is_readable($composerJson)) {
            $issues[] = 'composer.json is present but not readable.';
        } else {
            $decoded = json_decode((string) file_get_contents($composerJson), true);
            if (!\is_array($decoded)) {
                $issues[] = 'composer.json is not valid JSON.';
            } else {
                $composerJsonValid = true;
                $rootRequire = array_keys((array) ($decoded['require'] ?? []));
            }
        }

        $lockPresent = is_file($dir.'/composer.lock');
        if (!$lockPresent) {
            $issues[] = 'composer.lock is missing — dependency versions are not pinned and a locked security audit cannot run.';
        }

        $installedPresent = is_file($dir.'/vendor/composer/installed.json');
        if (!$installedPresent) {
            $issues[] = 'vendor/composer/installed.json is missing — dependencies do not appear to be installed.';
        }

        $lockMatches = true;
        if ($lockPresent && $installedPresent) {
            $lockMatches = $this->lockMatchesInstalled($dir);
            if (!$lockMatches) {
                $issues[] = 'composer.lock and the installed packages differ (different package set). Run "composer install" to align them.';
            }
        }

        // Every direct requirement should actually be installed.
        if ($composerJsonValid && $installedPresent) {
            $installedNames = $this->installedNames($dir);
            foreach ($rootRequire as $name) {
                if (\is_string($name) && str_contains($name, '/') && !\in_array($name, $installedNames, true)) {
                    $issues[] = \sprintf('Direct requirement "%s" is declared in composer.json but not installed.', $name);
                }
            }
        }

        return new IntegrityReport($composerJsonValid, $lockPresent, $installedPresent, $lockMatches, $issues);
    }

    private function lockMatchesInstalled(string $dir): bool
    {
        $lock = json_decode((string) @file_get_contents($dir.'/composer.lock'), true);
        $installed = json_decode((string) @file_get_contents($dir.'/vendor/composer/installed.json'), true);

        if (!\is_array($lock) || !\is_array($installed)) {
            return true; // cannot tell — do not raise a false alarm
        }

        $lockNames = $this->names((array) ($lock['packages'] ?? []), (array) ($lock['packages-dev'] ?? []));
        $installedNames = $this->names((array) ($installed['packages'] ?? (array_is_list($installed) ? $installed : [])));

        sort($lockNames);
        sort($installedNames);

        return $lockNames === $installedNames;
    }

    /**
     * @return list<string>
     */
    private function installedNames(string $dir): array
    {
        $installed = json_decode((string) @file_get_contents($dir.'/vendor/composer/installed.json'), true);

        if (!\is_array($installed)) {
            return [];
        }

        return $this->names((array) ($installed['packages'] ?? (array_is_list($installed) ? $installed : [])));
    }

    /**
     * @param array<mixed> ...$lists
     *
     * @return list<string>
     */
    private function names(array ...$lists): array
    {
        $names = [];

        foreach ($lists as $list) {
            foreach ($list as $package) {
                if (\is_array($package) && isset($package['name'])) {
                    $names[] = (string) $package['name'];
                }
            }
        }

        return array_values(array_unique($names));
    }
}
