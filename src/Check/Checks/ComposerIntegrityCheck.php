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

namespace Vtinnovations\ContaoSecuritySuite\Check\Checks;

use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Check\CheckResult;
use Vtinnovations\ContaoSecuritySuite\Check\SecurityCheck;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Extensions\ComposerIntegrityAnalyzer;

/**
 * Consistency of the local Composer metadata: composer.json valid, composer.lock
 * present, installed metadata present, and the lock file in sync with what is
 * installed. Read-only — it never runs composer install / update.
 */
final class ComposerIntegrityCheck implements SecurityCheck
{
    private const WEIGHT = 8;

    public function __construct(private readonly ComposerIntegrityAnalyzer $analyzer)
    {
    }

    public function key(): string
    {
        return 'extensions.composer_integrity';
    }

    public function category(): string
    {
        return CheckCategory::EXTENSIONS;
    }

    public function run(): CheckResult
    {
        $report = $this->analyzer->analyze();

        if ($report->isHealthy()) {
            return CheckResult::passed(
                $this->key(),
                CheckCategory::EXTENSIONS,
                self::WEIGHT,
                'Composer metadata is consistent',
                'composer.json is valid, composer.lock is present, dependencies are installed and the lock file matches the installed packages.',
            );
        }

        $blocking = !$report->composerLockPresent || !$report->installedMetadataPresent || !$report->composerJsonValid;

        return $blocking
            ? CheckResult::failed(
                $this->key(),
                CheckCategory::EXTENSIONS,
                self::WEIGHT,
                Severity::Medium,
                'Composer metadata is incomplete',
                'Core Composer files are missing or invalid. A locked dependency audit cannot run reliably until this is fixed.',
                $report->issues,
                'composer.json / composer.lock',
                RemediationType::Manual,
            )
            : CheckResult::warning(
                $this->key(),
                CheckCategory::EXTENSIONS,
                self::WEIGHT,
                Severity::Low,
                'Composer metadata is out of sync',
                'The lock file and the installed packages differ, or a declared requirement is not installed. Run "composer install" to realign them.',
                $report->issues,
                'composer.lock',
                RemediationType::Manual,
            );
    }
}
