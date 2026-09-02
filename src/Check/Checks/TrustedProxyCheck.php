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
 * Trusted-proxy configuration. A catch-all trusted range (0.0.0.0/0, ::/0, *)
 * lets any client spoof its source IP and the request scheme through
 * X-Forwarded-* headers, which undermines IP-based rate limiting and the HTTPS
 * checks. Wording is "review recommended" — a wide range is sometimes a
 * deliberate platform choice.
 */
final class TrustedProxyCheck implements SecurityCheck
{
    private const WEIGHT = 6;

    public function __construct(private readonly SystemInspector $system)
    {
    }

    public function key(): string
    {
        return 'system.trusted_proxies';
    }

    public function category(): string
    {
        return CheckCategory::SERVER_CONFIGURATION;
    }

    public function run(): CheckResult
    {
        $trusted = $this->system->trustedInfrastructure();
        $evidence = [
            'Trusted proxies: '.([] === $trusted['proxies'] ? 'none' : implode(', ', $trusted['proxies'])),
            'Trusted header set: '.(null !== $trusted['headers'] ? (string) $trusted['headers'] : 'default'),
        ];

        if ([] === $trusted['proxies']) {
            return CheckResult::passed(
                $this->key(),
                CheckCategory::SERVER_CONFIGURATION,
                self::WEIGHT,
                'No catch-all trusted proxy configured',
                'No trusted-proxy range is configured, so forwarded headers are not trusted from arbitrary clients. If your site runs behind a load balancer or CDN, configure its specific addresses.',
                $evidence,
            );
        }

        if ($this->system->trustsAnyProxy()) {
            return CheckResult::warning(
                $this->key(),
                CheckCategory::SERVER_CONFIGURATION,
                self::WEIGHT,
                Severity::Medium,
                'Trusted proxies include a catch-all range',
                'The trusted-proxy configuration accepts forwarded headers from any client. This lets a request spoof its source IP and scheme. Review recommended — restrict trusted proxies to the actual addresses of your load balancer / reverse proxy / CDN.',
                $evidence,
                'framework.trusted_proxies',
                RemediationType::Manual,
            );
        }

        return CheckResult::passed(
            $this->key(),
            CheckCategory::SERVER_CONFIGURATION,
            self::WEIGHT,
            'Trusted proxies are restricted',
            'Forwarded headers are trusted only from the specifically configured proxy addresses.',
            $evidence,
        );
    }
}
