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
use Vtinnovations\ContaoSecuritySuite\Csp\CspCapabilities;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Csp\CspStateSnapshot;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRoot;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationApplication;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationEligibility;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationPreview;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;

/**
 * AUTO_CONFIRM: replace the legacy blanket `style-src 'unsafe-inline'` opt-in with the scoped
 * "Inline style attributes" preset — `style-src-attr 'unsafe-inline'` — on every managed root
 * that still uses the legacy opt-in.
 *
 * It only touches the *style* allowance; `script-src` is never read or changed. It is offered
 * only when the installed Contao / Nelmio CSP parser actually accepts `style-src-attr`: on a
 * version that cannot express it, the preset would compile to the same `style-src 'unsafe-inline'`
 * fallback — a relabelling, not a security change — so the handler refuses and the guidance
 * explains the two real options. Third-party origins are untouched.
 *
 * Rollback restores the exact previous policy and editor configuration.
 */
final class CspInlineStyleRemediationHandler extends AbstractRemediationHandler
{
    public function __construct(
        private readonly SiteRootProvider $roots,
        private readonly CspConfigRepository $configs,
        private readonly CspApplicator $applicator,
        private readonly CspCapabilities $capabilities,
        ?RemediationText $text = null,
    ) {
        $this->useText($text);
    }

    public function key(): string
    {
        return 'csp.inline_style_attributes';
    }

    public function class(): RemediationClass
    {
        return RemediationClass::AutoConfirm;
    }

    public function supports(FindingRecord $finding): bool
    {
        return 'csp.inline_styles' === $finding->checkKey;
    }

    public function labelKey(): string
    {
        return 'applyCsp';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        $targets = $this->targets();

        return new RemediationPreview(
            class: RemediationClass::AutoConfirm,
            currentState: $this->t('cspInline.current', [implode(', ', array_map(static fn (SiteRoot $r): string => $r->label(), $targets))]),
            proposedState: $this->t('cspInline.proposed'),
            whyItHelps: $this->t('cspInline.why'),
            compatibilityImpact: $this->t('cspInline.compat'),
            rollbackAvailable: true,
            changes: array_map(fn (SiteRoot $r): string => $this->t('cspInline.change', [$r->label()]), $targets),
            verification: $this->t('cspInline.verify'),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        if ([] === $this->targets()) {
            return RemediationEligibility::no($this->t('cspInline.nothing'));
        }

        if (!$this->capabilities->supportsStyleSrcAttr()) {
            return RemediationEligibility::no($this->t('cspInline.unsupported'));
        }

        return RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $targets = $this->targets();

        if ([] === $targets || !$this->capabilities->supportsStyleSrcAttr()) {
            return RemediationApplication::noop($this->t('cspInline.nothing'));
        }

        $snapshots = [];
        $changes = [];

        foreach ($targets as $root) {
            $config = $this->configs->forPage($root->id);
            $snapshots[] = CspStateSnapshot::capture($root, $config);

            $presets = $config->presets;
            $presets[] = ['id' => CspPresetRegistry::INLINE_STYLE_ATTRIBUTES, 'options' => []];

            $this->applicator->saveDraft($root->id, new CspBuildRequest(
                selectedPresets: $presets,
                customRules: $config->customRules,
                includeBaseline: $config->includeBaseline,
                allowUnsafeInlineScript: $config->allowUnsafeInlineScript,
                allowUnsafeInlineStyle: false,
            ), $actor);
            $this->applicator->apply($root->id, $actor);
            $changes[] = $this->t('cspInline.change', [$root->label()]);
        }

        return new RemediationApplication($this->t('cspInline.summary', [\count($targets)]), $changes, true, ['roots' => $snapshots]);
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
     * Managed roots whose policy still carries the legacy `style-src 'unsafe-inline'` opt-in.
     *
     * @return list<SiteRoot>
     */
    private function targets(): array
    {
        $targets = [];

        foreach ($this->roots->roots() as $root) {
            if (!$root->enableCsp) {
                continue;
            }

            $config = $this->configs->forPage($root->id);

            if ($config->managed && $config->allowUnsafeInlineStyle) {
                $targets[] = $root;
            }
        }

        return $targets;
    }
}
