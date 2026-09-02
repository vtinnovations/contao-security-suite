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
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyValidator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Csp\CspValidationIssue;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRoot;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;

/**
 * Evaluates the *content* of each enabled website root's CSP policy: invalid
 * syntax, a bare wildcard source, `'unsafe-eval'`, `'unsafe-inline'` that is
 * not a deliberate Security Suite opt-in, an over-broad frame-src / script-src,
 * and the reporting/logging state on a Security-Suite-managed root.
 *
 * Wording is evidence-based, and a deliberate advanced opt-in (recorded in the
 * Security Suite CSP config) is not flagged as an unexpected weakness.
 */
final class CspPolicyQualityCheck implements SecurityCheck
{
    private const WEIGHT = 12;

    public function __construct(
        private readonly SiteRootProvider $roots,
        private readonly CspPolicyValidator $validator,
        private readonly CspConfigRepository $configs,
    ) {
    }

    public function key(): string
    {
        return 'csp.policy_quality';
    }

    public function category(): string
    {
        return CheckCategory::CSP;
    }

    public function run(): CheckResult
    {
        $enabled = array_values(array_filter($this->roots->roots(), static fn (SiteRoot $r): bool => $r->enableCsp));

        if ([] === $enabled) {
            return CheckResult::info($this->key(), CheckCategory::CSP, 'CSP policy quality', 'No website root has CSP enabled, so there is no policy to evaluate.');
        }

        $evidence = [];
        $worst = Severity::Info;
        $problemRoots = 0;

        foreach ($enabled as $root) {
            $config = $this->configs->forPage($root->id);
            $inlineStyleAttrCompat = \in_array(CspPresetRegistry::INLINE_STYLE_ATTRIBUTES, $config->selectedPresetIds(), true);
            $issues = $this->validator->validate($root->csp, $config->allowUnsafeInlineScript, $config->allowUnsafeInlineStyle, $inlineStyleAttrCompat);

            // Low/Info issues (incl. the graded inline-style-attribute advisories)
            // do not escalate this check — they are reported by CspInlineStyleCheck.
            $notable = array_values(array_filter($issues, static fn (CspValidationIssue $i): bool => Severity::Info !== $i->severity && Severity::Low !== $i->severity));

            if ($config->managed && ($root->cspReportOnly || $root->cspReportLog)) {
                $notable[] = new CspValidationIssue(CspValidationIssue::UNSAFE_EVAL, Severity::Medium, detail: 'reporting');
                $evidence[] = \sprintf('%s: CSP reporting/logging is on although the Security Suite manages this root and keeps it off', $root->label());
            }

            if ([] === $notable) {
                continue;
            }

            ++$problemRoots;

            foreach ($notable as $issue) {
                $evidence[] = \sprintf('%s: %s%s', $root->label(), $issue->code, null !== $issue->directive ? ' ('.$issue->directive.')' : '');
                if ($issue->severity->rank() > $worst->rank()) {
                    $worst = $issue->severity;
                }
            }
        }

        if (0 === $problemRoots) {
            return CheckResult::passed(
                $this->key(),
                CheckCategory::CSP,
                self::WEIGHT,
                'CSP policies look sound',
                \sprintf('The %d enabled CSP policy/policies parse cleanly and contain no wildcard, unsafe-eval or unexpected unsafe-inline sources.', \count($enabled)),
                array_map(static fn (SiteRoot $r): string => $r->label().': policy OK', $enabled),
            );
        }

        return CheckResult::warning(
            $this->key(),
            CheckCategory::CSP,
            self::WEIGHT,
            $worst->rank() >= Severity::High->rank() ? Severity::High : Severity::Medium,
            \sprintf('%d CSP policy/policies contain weakening sources', $problemRoots),
            'One or more enabled CSP policies contain a wildcard source, unsafe-eval, an unexpected unsafe-inline, an over-broad directive, or have reporting enabled contrary to the Security Suite configuration. Tighten them in the CSP module.',
            $evidence,
            'tl_page (csp)',
            RemediationType::Guided,
        );
    }
}
