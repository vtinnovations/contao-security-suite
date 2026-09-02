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
 * Checks the application environment and debug mode.
 *
 *  - production + debug on  -> failed (high): debug pages leak stack traces,
 *    configuration and file paths.
 *  - non-production          -> informational, flagged as a dev/staging copy
 *    rather than a finding, since a local development installation is legitimate.
 */
final class AppEnvironmentCheck implements SecurityCheck
{
    private const WEIGHT = 15;

    public function __construct(
        private readonly string $environment,
        private readonly bool $debug,
    ) {
    }

    public function key(): string
    {
        return 'server.app_debug';
    }

    public function category(): string
    {
        return CheckCategory::SERVER_CONFIGURATION;
    }

    public function run(): CheckResult
    {
        $isProd = 'prod' === $this->environment;
        $evidence = [
            'APP_ENV: '.$this->environment,
            'Debug mode (kernel.debug): '.($this->debug ? 'enabled' : 'disabled'),
        ];

        if ($isProd && $this->debug) {
            return CheckResult::failed(
                $this->key(),
                CheckCategory::SERVER_CONFIGURATION,
                self::WEIGHT,
                Severity::High,
                'Debug mode is enabled in production',
                'The application runs in the "prod" environment with debug mode on. Error pages then expose stack traces, configuration values and file paths. Set APP_DEBUG=0.',
                $evidence,
                'APP_DEBUG',
            );
        }

        if (!$isProd) {
            return CheckResult::info(
                $this->key(),
                CheckCategory::SERVER_CONFIGURATION,
                'Non-production environment',
                \sprintf('This installation runs in the "%s" environment%s. That is expected for a development or staging copy; verify it is not the public production site.', $this->environment, $this->debug ? ' with debug enabled' : ''),
                $evidence,
            );
        }

        return CheckResult::passed(
            $this->key(),
            CheckCategory::SERVER_CONFIGURATION,
            self::WEIGHT,
            'Production environment, debug off',
            'The application runs in production with debug mode disabled.',
            $evidence,
        );
    }
}
