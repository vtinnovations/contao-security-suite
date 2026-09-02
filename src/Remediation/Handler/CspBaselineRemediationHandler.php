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

namespace Vtinnovations\ContaoSecuritySuite\Remediation\Handler;

use Vtinnovations\ContaoSecuritySuite\Csp\CspApplicator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspBuildRequest;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyBuilder;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRoot;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationApplication;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationEligibility;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationPreview;

/**
 * AUTO_CONFIRM: turn on an enforcing Content Security Policy for the website
 * root(s) that do not have one, using the Security Suite's own per-root CSP
 * architecture — never an arbitrary hard-coded header (#13).
 *
 * For a root the Suite already manages, its saved presets and custom rules are
 * re-compiled and written back in enforced mode with reporting off. For a root
 * with no policy at all, the safe Security Suite baseline is applied. Every
 * write goes through {@see CspApplicator}, so a `tl_page` backup is captured and
 * `rollback()` can restore the previous native state. Site-root isolation is
 * preserved — each root is handled independently.
 *
 * It refuses ({@see self::canRun()}) the moment a non-enforcing root carries an
 * existing substantive policy that the Suite did not write: replacing that
 * blindly could drop a required third-party origin, so it must be reviewed in
 * the CSP module first.
 */
final class CspBaselineRemediationHandler implements RemediationHandler
{
    public function __construct(
        private readonly SiteRootProvider $roots,
        private readonly CspConfigRepository $configs,
        private readonly CspApplicator $applicator,
        private readonly CspPolicyBuilder $builder,
    ) {
    }

    public function key(): string
    {
        return 'csp.apply_baseline';
    }

    public function class(): RemediationClass
    {
        return RemediationClass::AutoConfirm;
    }

    public function supports(FindingRecord $finding): bool
    {
        return 'csp.configuration' === $finding->checkKey;
    }

    public function labelKey(): string
    {
        return 'applyFix';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        $assessment = $this->assess();
        $targets = array_map(static fn (SiteRoot $r): string => $r->label(), $assessment['targets']);

        return new RemediationPreview(
            class: RemediationClass::AutoConfirm,
            currentState: [] === $targets
                ? 'Every website root already enforces a Content Security Policy.'
                : \sprintf('%d website root(s) do not enforce a Content Security Policy: %s', \count($targets), implode(', ', $targets)),
            proposedState: 'The Security Suite enables an enforcing CSP for these roots — the safe Security Suite baseline for a root with no policy, or the root\'s own saved Security Suite configuration re-compiled in enforced mode. Report-only mode and violation logging are switched off.',
            whyItHelps: 'A Content Security Policy is the strongest defence against cross-site scripting and content injection. Report-only mode measures but does not block; an enforcing policy actually stops disallowed resources.',
            compatibilityImpact: 'Moderate. A strict policy can block an inline script or a third-party widget that was not declared. The Security Suite baseline allows the sources a stock Contao site needs; review each root in the CSP module and add any extra origins your site uses.',
            rollbackAvailable: true,
            changes: array_map(
                static fn (SiteRoot $r): string => \sprintf('%s: enable and enforce a Content Security Policy', $r->label()),
                $assessment['targets'],
            ),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        if ([] === $this->roots->roots()) {
            return RemediationEligibility::no('There are no website roots to configure a CSP for.');
        }

        $assessment = $this->assess();

        if ([] !== $assessment['review']) {
            return RemediationEligibility::no(
                'These website roots already send a Content Security Policy the Security Suite did not write — review them in the CSP module first: '.implode(', ', $assessment['review']),
            );
        }

        if ([] === $assessment['targets']) {
            return RemediationEligibility::no('Every website root already enforces a Content Security Policy.');
        }

        return RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $assessment = $this->assess();

        if ([] !== $assessment['review'] || [] === $assessment['targets']) {
            return RemediationApplication::noop('Nothing could be applied automatically.');
        }

        $changes = [];
        $applied = [];

        foreach ($assessment['targets'] as $root) {
            $config = $this->configs->forPage($root->id);

            $request = $config->managed
                ? $config->toBuildRequest()
                : new CspBuildRequest(selectedPresets: [], customRules: null, includeBaseline: true);

            // The baseline must compile to a valid policy before we touch tl_page.
            if (!$this->builder->build($request)->isValid()) {
                throw new \RuntimeException(\sprintf('The Security Suite baseline CSP does not compile for "%s".', $root->label()));
            }

            $this->applicator->saveDraft($root->id, $request, $actor);
            $this->applicator->apply($root->id, $actor);

            $applied[] = ['pageId' => $root->id, 'wasEnabled' => $root->enableCsp];
            $changes[] = \sprintf('%s: enforcing Content Security Policy enabled', $root->label());
        }

        return new RemediationApplication(
            summary: \sprintf('Enabled an enforcing Content Security Policy on %d website root(s).', \count($applied)),
            changes: $changes,
            rollbackAvailable: true,
            snapshot: ['roots' => $applied],
        );
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
        $roots = $snapshot['roots'] ?? [];

        if (!\is_array($roots) || [] === $roots) {
            throw new \RuntimeException('No previous CSP configuration was recorded.');
        }

        foreach ($roots as $root) {
            if (!\is_array($root) || !isset($root['pageId'])) {
                continue;
            }

            $this->applicator->restore((int) $root['pageId'], $actor);
        }
    }

    /**
     * Split the roots into the ones the Suite can safely enforce a CSP on and
     * the ones with an existing non-Suite policy that a person must review.
     *
     * @return array{targets: list<SiteRoot>, review: list<string>}
     */
    private function assess(): array
    {
        $targets = [];
        $review = [];

        foreach ($this->roots->roots() as $root) {
            if ('enforce' === $root->modeKey()) {
                continue;
            }

            $config = $this->configs->forPage($root->id);

            // A substantive policy the Suite did not write is off-limits for an automatic replace.
            if (!$config->managed && $root->hasSubstantivePolicy()) {
                $review[] = $root->label();

                continue;
            }

            $targets[] = $root;
        }

        return ['targets' => $targets, 'review' => $review];
    }
}
