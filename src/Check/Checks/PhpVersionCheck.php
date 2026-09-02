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
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * Reports the running PHP version. Informational: without a maintained
 * end-of-life policy source, this stage does not declare a PHP version
 * "insecure" from hard-coded dates. It only flags a version below the minimum
 * the bundle and Contao require, which should be unreachable in practice.
 */
final class PhpVersionCheck implements SecurityCheck
{
    private const MINIMUM_ID = 80100;

    public function key(): string
    {
        return 'server.php_version';
    }

    public function category(): string
    {
        return CheckCategory::SERVER_CONFIGURATION;
    }

    public function run(): CheckResult
    {
        $version = \PHP_VERSION;
        $line = \PHP_MAJOR_VERSION.'.'.\PHP_MINOR_VERSION;

        if (\PHP_VERSION_ID < self::MINIMUM_ID) {
            return CheckResult::warning(
                $this->key(),
                CheckCategory::SERVER_CONFIGURATION,
                8,
                Severity::Medium,
                'PHP version below the supported minimum',
                \sprintf('PHP %s is older than the minimum (8.1) this Contao installation supports. Upgrade PHP.', $version),
                ['Running PHP version: '.$version, 'Minimum supported: 8.1'],
                'PHP runtime',
            );
        }

        return CheckResult::info(
            $this->key(),
            CheckCategory::SERVER_CONFIGURATION,
            'PHP version',
            \sprintf('PHP %s (%s series) is in use. End-of-life comparison against a maintained policy source is added in a later stage.', $version, $line),
            ['Running PHP version: '.$version],
        );
    }
}
