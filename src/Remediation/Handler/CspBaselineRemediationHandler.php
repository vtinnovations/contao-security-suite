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
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;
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
final class CspBaselineRemediationHandler extends AbstractRemediationHandler
{
    public function __construct(
        private readonly SiteRootProvider $roots,
        private readonly CspConfigRepository $configs,
        private readonly CspApplicator $applicator,
        private readonly CspPolicyBuilder $builder,
        ?RemediationText $text = null,
    ) {
        $this->useText($text);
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
                ? $this->t('cspBaseline.currentNone')
                : $this->t('cspBaseline.current', [\count($targets), implode(', ', $targets)]),
            proposedState: $this->t('cspBaseline.proposed'),
            whyItHelps: $this->t('cspBaseline.why'),
            compatibilityImpact: $this->t('cspBaseline.compat'),
            rollbackAvailable: true,
            changes: array_map(
                fn (SiteRoot $r): string => $this->t('cspBaseline.change', [$r->label()]),
                $assessment['targets'],
            ),
            verification: $this->t('cspBaseline.verify'),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        if ([] === $this->roots->roots()) {
            return RemediationEligibility::no($this->t('cspBaseline.noRoots'));
        }

        $assessment = $this->assess();

        if ([] !== $assessment['review']) {
            return RemediationEligibility::no(
                $this->t('cspBaseline.review', [implode(', ', $assessment['review'])]),
            );
        }

        if ([] === $assessment['targets']) {
            return RemediationEligibility::no($this->t('cspBaseline.currentNone'));
        }

        return RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $assessment = $this->assess();

        if ([] !== $assessment['review'] || [] === $assessment['targets']) {
            return RemediationApplication::noop($this->t('cspBaseline.nothing'));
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
            $changes[] = $this->t('cspBaseline.applied', [$root->label()]);
        }

        return new RemediationApplication(
            summary: $this->t('cspBaseline.summary', [\count($applied)]),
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
