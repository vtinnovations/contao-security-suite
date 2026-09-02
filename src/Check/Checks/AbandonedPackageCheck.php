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
use Vtinnovations\ContaoSecuritySuite\Extensions\ComposerInventory;
use Vtinnovations\ContaoSecuritySuite\Extensions\PackageRecord;

/**
 * Reports installed packages Composer marks as abandoned. Abandoned is not the
 * same as vulnerable — an abandoned package will simply not receive a fix if a
 * vulnerability is later found — so this is informational / low severity, with
 * the suggested replacement where the metadata provides one.
 */
final class AbandonedPackageCheck implements SecurityCheck
{
    private const WEIGHT = 4;

    public function __construct(
        private readonly ComposerInventory $inventory,
        private readonly \Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings $settings,
    ) {
    }

    public function key(): string
    {
        return 'extensions.abandoned';
    }

    public function category(): string
    {
        return CheckCategory::EXTENSIONS;
    }

    public function run(): CheckResult
    {
        if (!$this->settings->reportAbandonedPackages()) {
            return CheckResult::info($this->key(), CheckCategory::EXTENSIONS, 'Abandoned-package reporting is disabled',
                'Reporting of abandoned Composer packages is switched off in the Security Suite settings.');
        }

        if (!$this->inventory->isAvailable()) {
            return CheckResult::info($this->key(), CheckCategory::EXTENSIONS, 'Abandoned packages', 'The Composer metadata could not be read.');
        }

        $abandoned = $this->inventory->abandoned();

        if ([] === $abandoned) {
            return CheckResult::passed(
                $this->key(),
                CheckCategory::EXTENSIONS,
                self::WEIGHT,
                'No abandoned packages installed',
                'None of the installed packages are marked abandoned in the local Composer metadata.',
            );
        }

        $direct = array_filter($abandoned, static fn (PackageRecord $p): bool => $p->direct);

        return CheckResult::warning(
            $this->key(),
            CheckCategory::EXTENSIONS,
            self::WEIGHT,
            [] !== $direct ? Severity::Low : Severity::Info,
            \sprintf('%d installed package(s) are abandoned', \count($abandoned)),
            'Abandoned packages no longer receive maintenance. They are not vulnerable today, but plan to replace the ones you depend on directly.',
            array_map(static fn (PackageRecord $p): string => \sprintf(
                '%s %s%s%s',
                $p->name,
                $p->version,
                $p->direct ? ' (direct dependency)' : ' (transitive)',
                null !== $p->replacement ? ' — suggested replacement: '.$p->replacement : '',
            ), $abandoned),
            'composer.lock',
            RemediationType::Manual,
        );
    }
}
