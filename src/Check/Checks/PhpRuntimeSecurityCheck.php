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
use Vtinnovations\ContaoSecuritySuite\System\SystemInspector;

/**
 * PHP runtime configuration with a real security impact. Severity is
 * contextual, not "every ini option is a vulnerability":
 *
 *  - allow_url_include on                     -> failed (high): enables RFI
 *  - production + display(_startup)_errors on -> failed (high): error output leaks
 *  - expose_php on                            -> warning (low): version disclosure
 *  - allow_url_fopen on                       -> not flagged (many libs need it)
 */
final class PhpRuntimeSecurityCheck implements SecurityCheck
{
    private const WEIGHT = 12;

    public function __construct(
        private readonly SystemInspector $system,
        private readonly ?\Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings $settings = null,
    ) {
    }

    /**
     * expose_php is PHP_INI_SYSTEM (no project-local file can change it); what is observable is the
     * X-Powered-By header. When the Security Suite removes that header, the disclosure is mitigated.
     */
    private function exposePhpMitigated(): bool
    {
        return true === $this->settings?->hidePhpVersionHeader();
    }

    public function key(): string
    {
        return 'system.php_runtime';
    }

    public function category(): string
    {
        return CheckCategory::SERVER_CONFIGURATION;
    }

    public function run(): CheckResult
    {
        $prod = $this->system->isProduction();
        $evidence = [
            'APP_ENV: '.$this->system->environment(),
            'allow_url_include: '.($this->system->iniBool('allow_url_include') ? 'On' : 'Off'),
            'display_errors: '.($this->system->iniBool('display_errors') ? 'On' : 'Off'),
            'display_startup_errors: '.($this->system->iniBool('display_startup_errors') ? 'On' : 'Off'),
            'expose_php: '.($this->system->iniBool('expose_php') ? 'On' : 'Off').($this->system->iniBool('expose_php') && $this->exposePhpMitigated() ? ' (X-Powered-By header removed by the Security Suite)' : ''),
            'allow_url_fopen: '.($this->system->iniBool('allow_url_fopen') ? 'On' : 'Off'),
        ];

        $serious = [];

        if ($this->system->iniBool('allow_url_include')) {
            $serious[] = 'allow_url_include is On — this permits remote file inclusion.';
        }

        if ($prod && $this->system->iniBool('display_errors')) {
            $serious[] = 'display_errors is On in production — error output is sent to visitors.';
        }

        if ($prod && $this->system->iniBool('display_startup_errors')) {
            $serious[] = 'display_startup_errors is On in production.';
        }

        if ([] !== $serious) {
            return CheckResult::failed(
                $this->key(),
                CheckCategory::SERVER_CONFIGURATION,
                self::WEIGHT,
                Severity::High,
                'PHP runtime has an insecure setting',
                'Fix the following in php.ini: '.implode(' ', $serious),
                $evidence,
                'php.ini',
                RemediationType::Manual,
            );
        }

        if ($this->system->iniBool('expose_php') && !$this->exposePhpMitigated()) {
            return CheckResult::warning(
                $this->key(),
                CheckCategory::SERVER_CONFIGURATION,
                self::WEIGHT,
                Severity::Low,
                'expose_php is enabled',
                'PHP adds an X-Powered-By header disclosing that PHP is in use and its version. Set expose_php = Off. This is minor information disclosure, not a vulnerability on its own.',
                $evidence,
                'php.ini',
                RemediationType::Manual,
            );
        }

        return CheckResult::passed(
            $this->key(),
            CheckCategory::SERVER_CONFIGURATION,
            self::WEIGHT,
            'PHP runtime configuration looks sound',
            'No dangerous PHP runtime setting was detected (no remote inclusion, no error output in production, no version disclosure).',
            $evidence,
        );
    }
}
