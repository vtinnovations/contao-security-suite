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
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyBuilder;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyValidator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Csp\CspStateSnapshot;
use Vtinnovations\ContaoSecuritySuite\Csp\CspValidationIssue;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRoot;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationApplication;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationEligibility;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationPreview;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;

/**
 * AUTO_CONFIRM: bring a Security-Suite-managed website root back to the policy the Suite itself
 * configured, when the policy actually stored in `tl_page` has drifted from it — reporting or
 * logging switched on against the configuration, or a weakening source (wildcard, unsafe-eval,
 * unexpected unsafe-inline, over-broad directive) that is not in the Suite configuration.
 *
 * The replacement is deterministic: the root's own saved presets and rules, re-compiled and
 * enforced. It is only offered when that compiled policy is itself clean — a weakness the
 * administrator put into the *configuration* (a custom rule) is a deliberate decision and stays
 * manual. A root the Suite does not manage is never rewritten: replacing a foreign policy could
 * drop a required third-party origin.
 *
 * Because replacing the stored policy can also drop an origin someone added by hand, the
 * preview lists exactly which sources will disappear. Rollback restores the exact previous
 * native policy and editor configuration.
 */
final class CspReportingRemediationHandler extends AbstractRemediationHandler
{
    public function __construct(
        private readonly SiteRootProvider $roots,
        private readonly CspConfigRepository $configs,
        private readonly CspPolicyValidator $validator,
        private readonly CspApplicator $applicator,
        private readonly ?CspPolicyBuilder $builder = null,
        ?RemediationText $text = null,
    ) {
        $this->useText($text);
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
        return 'applyCsp';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        $assessment = $this->assess();
        $labels = array_map(static fn (SiteRoot $r): string => $r->label(), $assessment['fixable']);
        $changes = [];

        foreach ($assessment['fixable'] as $root) {
            $changes[] = $this->t('cspQuality.change', [$root->label()]);

            foreach (\array_slice($assessment['removed'][$root->id] ?? [], 0, 8) as $removed) {
                $changes[] = $this->t('cspQuality.removes', [$root->label(), $removed]);
            }
        }

        return new RemediationPreview(
            class: RemediationClass::AutoConfirm,
            currentState: $this->t('cspQuality.current', [implode(', ', $labels)]),
            proposedState: $this->t('cspQuality.proposed'),
            whyItHelps: $this->t('cspQuality.why'),
            compatibilityImpact: $this->t('cspQuality.compat'),
            rollbackAvailable: true,
            changes: $changes,
            verification: $this->t('cspQuality.verify'),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        $assessment = $this->assess();

        if ([] !== $assessment['manual']) {
            return RemediationEligibility::no($this->t('cspQuality.manual', [implode(', ', $assessment['manual'])]));
        }

        if ([] === $assessment['fixable']) {
            return RemediationEligibility::no($this->t('cspQuality.nothing'));
        }

        return RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $assessment = $this->assess();

        if ([] !== $assessment['manual'] || [] === $assessment['fixable']) {
            return RemediationApplication::noop($this->t('cspQuality.nothing'));
        }

        $changes = [];
        $snapshots = [];

        foreach ($assessment['fixable'] as $root) {
            $config = $this->configs->forPage($root->id);
            $snapshots[] = CspStateSnapshot::capture($root, $config);

            $this->applicator->saveDraft($root->id, $config->toBuildRequest(), $actor);
            $this->applicator->apply($root->id, $actor);
            $changes[] = $this->t('cspQuality.change', [$root->label()]);
        }

        return new RemediationApplication($this->t('cspQuality.summary', [\count($snapshots)]), $changes, true, ['roots' => $snapshots]);
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
        $roots = $snapshot['roots'] ?? [];

        if (!\is_array($roots) || [] === $roots) {
            throw new \RuntimeException('No previous CSP state was recorded.');
        }

        foreach ($roots as $state) {
            if (\is_array($state)) {
                CspStateSnapshot::revert($this->applicator, $state, $actor);
            }
        }
    }

    /**
     * Split the enabled roots into the ones this handler can safely correct, the ones whose
     * problem is a deliberate or foreign choice (manual), and — per fixable root — the sources
     * that would disappear.
     *
     * @return array{fixable: list<SiteRoot>, manual: list<string>, removed: array<int, list<string>>}
     */
    private function assess(): array
    {
        $fixable = [];
        $manual = [];
        $removed = [];

        foreach ($this->roots->roots() as $root) {
            if (!$root->enableCsp) {
                continue;
            }

            $config = $this->configs->forPage($root->id);
            $compat = \in_array(CspPresetRegistry::INLINE_STYLE_ATTRIBUTES, $config->selectedPresetIds(), true);
            $issues = $this->validator->validate($root->csp, $config->allowUnsafeInlineScript, $config->allowUnsafeInlineStyle, $compat);

            $notable = array_values(array_filter(
                $issues,
                static fn (CspValidationIssue $i): bool => Severity::Info !== $i->severity && Severity::Low !== $i->severity,
            ));

            $reportingOn = $config->managed && ($root->cspReportOnly || $root->cspReportLog);

            if ([] === $notable && !$reportingOn) {
                continue;
            }

            if (!$config->managed) {
                $manual[] = $root->label();

                continue;
            }

            // A managed root: the replacement is its own compiled configuration — only when that is clean.
            $build = $this->builder?->build($config->toBuildRequest());

            if ([] !== $notable && (null === $build || !$build->isValid() || $this->hasNotable($build->headerString, $config, $compat))) {
                $manual[] = $root->label();

                continue;
            }

            $fixable[] = $root;
            $removed[$root->id] = null !== $build ? CspStateSnapshot::removedSources($root->csp, $build->headerString) : [];
        }

        return ['fixable' => $fixable, 'manual' => $manual, 'removed' => $removed];
    }

    private function hasNotable(string $policy, \Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRecord $config, bool $compat): bool
    {
        foreach ($this->validator->validate($policy, $config->allowUnsafeInlineScript, $config->allowUnsafeInlineStyle, $compat) as $issue) {
            if (Severity::Info !== $issue->severity && Severity::Low !== $issue->severity) {
                return true;
            }
        }

        return false;
    }
}
