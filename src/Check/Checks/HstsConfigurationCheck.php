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
use Vtinnovations\ContaoSecuritySuite\Site\HstsState;

/**
 * HTTP Strict Transport Security state, read from Contao's own configuration:
 * Contao removes the transport-security response listener when
 * contao.security.hsts.enabled is false, so the presence of that service is the
 * reliable signal. State is reported only; HSTS is never changed here.
 */
final class HstsConfigurationCheck implements SecurityCheck
{
    private const WEIGHT = 10;

    public function __construct(private readonly HstsState $hsts)
    {
    }

    public function key(): string
    {
        return 'headers.hsts';
    }

    public function category(): string
    {
        return CheckCategory::HTTP_HEADERS;
    }

    public function run(): CheckResult
    {
        if ($this->hsts->isEnabled()) {
            return CheckResult::passed(
                $this->key(),
                CheckCategory::HTTP_HEADERS,
                self::WEIGHT,
                'HSTS is enabled',
                'Contao is configured to send the Strict-Transport-Security header on secure responses, so browsers refuse to fall back to http:// for this host.',
                ['contao.security.hsts.enabled: true (transport-security response listener registered)'],
            );
        }

        return CheckResult::warning(
            $this->key(),
            CheckCategory::HTTP_HEADERS,
            self::WEIGHT,
            Severity::Low,
            'HSTS is disabled',
            'The Strict-Transport-Security header is not sent (contao.security.hsts is disabled). Without it a browser can be downgraded to http:// on the first request or by an active network attacker.',
            ['contao.security.hsts.enabled: false (transport-security response listener not registered)'],
            'contao.security.hsts',
            RemediationType::Guided,
        );
    }
}
