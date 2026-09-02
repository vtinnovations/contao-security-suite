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
use Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyValidator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspValidationIssue;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRoot;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationApplication;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationEligibility;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationPreview;

/**
 * AUTO_CONFIRM, but only for the one part of `csp.policy_quality` that is safe
 * to fix mechanically: a Security-Suite-managed root that has CSP
 * reporting/logging switched on even though the Suite keeps it off.
 *
 * Re-applying the root's *own saved* Security Suite policy with reporting
 * disabled changes nothing about which sources are allowed — it only stops the
 * browser sending violation reports. It is refused ({@see self::canRun()}) the
 * moment the finding also involves a wildcard source, `'unsafe-eval'`,
 * `'unsafe-inline'` or an over-broad directive: those must be tightened by hand
 * in the CSP module so a required third-party origin is never dropped (#38).
 */
final class CspReportingRemediationHandler implements RemediationHandler
{
    public function __construct(
        private readonly SiteRootProvider $roots,
        private readonly CspConfigRepository $configs,
        private readonly CspPolicyValidator $validator,
        private readonly CspApplicator $applicator,
    ) {
    }

    public function key(): string
    {
        return 'csp.disable_reporting';
    }

    public function class(): RemediationClass
    {
        return RemediationClass::AutoConfirm;
    }

    public function supports(FindingRecord $finding): bool
    {
        return 'csp.policy_quality' === $finding->checkKey;
    }

    public function labelKey(): string
    {
        return 'applyFix';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        $assessment = $this->assess();
        $labels = array_map(static fn (SiteRoot $r): string => $r->label(), $assessment['reportingRoots']);

        return new RemediationPreview(
            class: RemediationClass::AutoConfirm,
            currentState: [] === $labels
                ? 'No Security-Suite-managed root has CSP reporting enabled against the configuration.'
                : \sprintf('These managed root(s) have CSP reporting/logging on: %s', implode(', ', $labels)),
            proposedState: 'The Security Suite re-applies each root\'s saved policy with report-only mode and violation logging switched off, so the policy is enforced as configured.',
            whyItHelps: 'Report-only mode does not actually block anything; leaving it on means a misconfigured policy provides no protection. Enforced mode closes that gap.',
            compatibilityImpact: 'The set of allowed sources does not change — only reporting is turned off. If a policy was left in report-only mode because it is still being tuned, verify it in the CSP module first.',
            rollbackAvailable: false,
            changes: array_map(
                static fn (SiteRoot $r): string => \sprintf('%s: enforce the configured CSP (reporting off)', $r->label()),
                $assessment['reportingRoots'],
            ),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        $assessment = $this->assess();

        if ([] !== $assessment['manualRoots']) {
            return RemediationEligibility::no(
                'This CSP finding also involves sources that must be tightened by hand in the CSP module: '.implode(', ', $assessment['manualRoots']),
            );
        }

        if ([] === $assessment['reportingRoots']) {
            return RemediationEligibility::no('There is nothing here that can be fixed automatically.');
        }

        return RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $assessment = $this->assess();

        if ([] !== $assessment['manualRoots'] || [] === $assessment['reportingRoots']) {
            return RemediationApplication::noop('Nothing to enforce automatically.');
        }

        $changes = [];
        $ids = [];

        foreach ($assessment['reportingRoots'] as $root) {
            $this->applicator->apply($root->id, $actor);
            $changes[] = \sprintf('%s: CSP enforced, reporting disabled', $root->label());
            $ids[] = $root->id;
        }

        return new RemediationApplication(
            summary: \sprintf('Enforced the configured CSP (reporting off) on %d root(s).', \count($ids)),
            changes: $changes,
            rollbackAvailable: false,
            snapshot: ['roots' => $ids],
        );
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
        throw new \RuntimeException('CSP reporting changes are not rolled back automatically — adjust the policy in the CSP module.');
    }

    /**
     * Split the enabled CSP roots into the ones whose only quality problem is
     * reporting-against-config (safe to fix here) and the ones that also carry a
     * real weakening source (must be done by hand).
     *
     * @return array{reportingRoots: list<SiteRoot>, manualRoots: list<string>}
     */
    private function assess(): array
    {
        $reportingRoots = [];
        $manualRoots = [];

        foreach ($this->roots->roots() as $root) {
            if (!$root->enableCsp) {
                continue;
            }

            $config = $this->configs->forPage($root->id);
            $inlineStyleAttrCompat = \in_array(CspPresetRegistry::INLINE_STYLE_ATTRIBUTES, $config->selectedPresetIds(), true);
            $issues = $this->validator->validate(
                $root->csp,
                $config->allowUnsafeInlineScript,
                $config->allowUnsafeInlineStyle,
                $inlineStyleAttrCompat,
            );

            $notable = array_values(array_filter(
                $issues,
                static fn (CspValidationIssue $i): bool => Severity::Info !== $i->severity && Severity::Low !== $i->severity,
            ));

            $reportingOn = $config->managed && ($root->cspReportOnly || $root->cspReportLog);

            if ([] !== $notable) {
                $manualRoots[] = $root->label();

                continue;
            }

            if ($reportingOn) {
                $reportingRoots[] = $root;
            }
        }

        return ['reportingRoots' => $reportingRoots, 'manualRoots' => $manualRoots];
    }
}
