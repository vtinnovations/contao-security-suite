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
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Headers\EffectiveHeaderAudit;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Headers\HstsHeader;
use Vtinnovations\ContaoSecuritySuite\Site\HstsState;

/**
 * HTTP Strict Transport Security state, read from Contao's own configuration:
 * Contao removes the transport-security response listener when
 * contao.security.hsts.enabled is false, so the presence of that service is the
 * reliable signal. The check itself never changes anything.
 *
 * HSTS is also satisfied when the Security Suite sends it for every website root (a managed
 * Strict-Transport-Security header in the root's application-header policy). In that case, when a
 * live response was observed it must actually carry the header — a configured-but-not-observed
 * header is reported, not assumed.
 */
final class HstsConfigurationCheck implements SecurityCheck
{
    private const WEIGHT = 10;

    public function __construct(
        private readonly HstsState $hsts,
        private readonly ?SiteRootProvider $roots = null,
        private readonly ?HeaderConfigRepository $configs = null,
        private readonly ?EffectiveHeaderAudit $audit = null,
    ) {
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

        $suite = $this->suiteManaged();

        if (null !== $suite) {
            if ([] === $suite['unobserved']) {
                return CheckResult::passed(
                    $this->key(),
                    CheckCategory::HTTP_HEADERS,
                    self::WEIGHT,
                    'HSTS is sent by the Security Suite',
                    'Contao\'s own HSTS header is disabled, but the Security Suite sends Strict-Transport-Security on every secure response of every website root.',
                    $suite['evidence'],
                );
            }

            return CheckResult::warning(
                $this->key(),
                CheckCategory::HTTP_HEADERS,
                self::WEIGHT,
                Severity::Low,
                'HSTS is configured but was not observed on the live response',
                'The Security Suite is configured to send Strict-Transport-Security, but the live response of '.implode(', ', $suite['unobserved']).' does not carry it. A cache, CDN or proxy may still be serving an older response, or another layer strips the header.',
                $suite['evidence'],
                'Security Suite header policy',
                RemediationType::Guided,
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

    /**
     * @return array{unobserved: list<string>, evidence: list<string>}|null null when the Suite does not send HSTS for every root
     */
    private function suiteManaged(): ?array
    {
        if (null === $this->roots || null === $this->configs) {
            return null;
        }

        $roots = $this->roots->roots();

        if ([] === $roots) {
            return null;
        }

        $observed = null !== $this->audit ? $this->audit->results() : [];
        $evidence = [];
        $unobserved = [];

        foreach ($roots as $root) {
            $config = $this->configs->forPage($root->id);

            if (!HstsHeader::isManaged($config)) {
                return null;
            }

            $evidence[] = \sprintf('%s: Strict-Transport-Security: %s (Security Suite)', $root->label(), (string) HstsHeader::valueIn($config->policy));
            $response = $observed[$root->id] ?? null;

            if (null !== $response && $response->available && !$response->has(HstsHeader::NAME)) {
                $unobserved[] = $root->label();
                $evidence[] = \sprintf('%s: header not present on the observed live response', $root->label());
            }
        }

        return ['unobserved' => $unobserved, 'evidence' => $evidence];
    }
}
