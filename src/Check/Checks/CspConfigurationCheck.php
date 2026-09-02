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

/**
 * Per-website-root Content Security Policy state, read from the native Contao
 * `tl_page` fields. Reports whether CSP is enabled and enforced on every root.
 * Policy quality is a separate check ({@see CspPolicyQualityCheck}).
 */
final class CspConfigurationCheck implements SecurityCheck
{
    private const WEIGHT = 15;

    public function __construct(private readonly SiteRootProvider $roots)
    {
    }

    public function key(): string
    {
        return 'csp.configuration';
    }

    public function category(): string
    {
        return CheckCategory::CSP;
    }

    public function run(): CheckResult
    {
        $roots = $this->roots->roots();

        if ([] === $roots) {
            return CheckResult::info($this->key(), CheckCategory::CSP, 'Content Security Policy', 'No website roots are configured yet, so there is no CSP configuration to assess.');
        }

        $enforcing = $reportOnly = $off = 0;
        $evidence = [];

        foreach ($roots as $root) {
            match ($root->modeKey()) {
                'enforce' => ++$enforcing,
                'reportOnly' => ++$reportOnly,
                default => ++$off,
            };
            $evidence[] = \sprintf('%s: CSP %s', $root->label(), match ($root->modeKey()) {
                'enforce' => 'enforcing',
                'reportOnly' => 'report-only',
                default => 'not configured',
            });
        }

        $total = \count($roots);

        if ($enforcing === $total) {
            return CheckResult::passed($this->key(), CheckCategory::CSP, self::WEIGHT, 'Content Security Policy is enforced', \sprintf('All %d website root(s) send an enforcing Content-Security-Policy header.', $total), $evidence);
        }

        if ($off === $total) {
            return CheckResult::warning(
                $this->key(),
                CheckCategory::CSP,
                self::WEIGHT,
                Severity::Low,
                'No Content Security Policy is configured',
                'None of the configured website roots has a Content Security Policy. The Security Suite CSP module can configure one per root from presets in a few clicks.',
                $evidence,
                'tl_page (enableCsp)',
                RemediationType::Guided,
            );
        }

        return CheckResult::warning(
            $this->key(),
            CheckCategory::CSP,
            self::WEIGHT,
            Severity::Medium,
            \sprintf('Content Security Policy is not enforced on %d of %d website roots', $reportOnly + $off, $total),
            \sprintf('%d root(s) enforce CSP, %d run it in Report-Only mode (measured, not enforced) and %d have none. The Security Suite CSP module applies an enforcing policy.', $enforcing, $reportOnly, $off),
            $evidence,
            'tl_page (cspReportOnly)',
            RemediationType::Guided,
        );
    }
}
