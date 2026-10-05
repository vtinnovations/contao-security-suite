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

use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderApplicator;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationApplication;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationEligibility;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderPolicySnapshot;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationPreview;

/**
 * AUTO_CONFIRM: apply the "recommended" application-level security-header preset
 * to every website root that is not already Security-Suite-managed with an
 * equal-or-stronger preset.
 *
 * The recommended preset (X-Content-Type-Options, Referrer-Policy,
 * X-Frame-Options: SAMEORIGIN, a conservative Permissions-Policy) is safe for
 * virtually every site, and the response listener only ever *adds* a header that
 * the response does not already carry — it never overrides the server or the
 * proxy. It still needs confirmation because it changes what every site sends.
 *
 * It never touches .htaccess, the web-server config, HSTS or CSP.
 */
final class HeaderRemediationHandler extends AbstractRemediationHandler
{
    /** Presets that already satisfy the recommended baseline, so we leave them. */
    private const AT_LEAST_RECOMMENDED = [HeaderPresetRegistry::RECOMMENDED, HeaderPresetRegistry::STRICT];

    public function __construct(
        private readonly SiteRootProvider $roots,
        private readonly HeaderConfigRepository $configs,
        private readonly HeaderApplicator $applicator,
        private readonly HeaderPresetRegistry $presets,
        ?RemediationText $text = null,
    ) {
        $this->useText($text);
    }

    public function key(): string
    {
        return 'headers.recommended_preset';
    }

    public function class(): RemediationClass
    {
        return RemediationClass::AutoConfirm;
    }

    public function supports(FindingRecord $finding): bool
    {
        return 'headers.security_headers' === $finding->checkKey;
    }

    public function labelKey(): string
    {
        return 'applyFix';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        $targets = $this->targetRoots();
        $labels = array_map(static fn (array $t): string => $t['label'], $targets);

        return new RemediationPreview(
            class: RemediationClass::AutoConfirm,
            currentState: [] === $labels
                ? $this->t('headers.currentNone')
                : $this->t('headers.current', [\count($labels), implode(', ', $labels)]),
            proposedState: $this->t('headers.proposed'),
            whyItHelps: $this->t('headers.why'),
            compatibilityImpact: $this->t('headers.compat'),
            rollbackAvailable: true,
            changes: array_map(
                fn (array $t): string => $this->t('headers.change', [$t['label']]),
                $targets,
            ),
            verification: $this->t('headers.verify'),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        if ([] === $this->roots->roots()) {
            return RemediationEligibility::no($this->t('headers.noRoots'));
        }

        if ([] === $this->targetRoots()) {
            return RemediationEligibility::no($this->t('headers.covered'));
        }

        return RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $targets = $this->targetRoots();

        if ([] === $targets) {
            return RemediationApplication::noop($this->t('headers.covered'));
        }

        $snapshot = [];
        $changes = [];

        foreach ($targets as $target) {
            $pageId = $target['pageId'];
            $before = $this->configs->forPage($pageId);

            $snapshot[(string) $pageId] = HeaderPolicySnapshot::capture($before);

            $this->applicator->apply(
                $pageId,
                HeaderPresetRegistry::RECOMMENDED,
                $before->policy,
                $actor,
            );

            $changes[] = $this->t('headers.applied', [$target['label']]);
        }

        return new RemediationApplication(
            summary: $this->t('headers.summary', [\count($targets)]),
            changes: $changes,
            rollbackAvailable: true,
            snapshot: ['roots' => $snapshot],
        );
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
        $roots = $snapshot['roots'] ?? [];

        if (!\is_array($roots) || [] === $roots) {
            throw new \RuntimeException('No previous header configuration was recorded.');
        }

        foreach ($roots as $pageId => $state) {
            $pageId = (int) $pageId;

            if (!\is_array($state) || !($state['managed'] ?? false)) {
                $this->applicator->disable($pageId, $actor);

                continue;
            }

            $this->applicator->apply(
                $pageId,
                (string) ($state['preset'] ?? HeaderPresetRegistry::CUSTOM),
                HeaderPolicySnapshot::policyFromArray((array) ($state['policy'] ?? [])),
                $actor,
            );
        }
    }

    /**
     * @return list<array{pageId: int, label: string}>
     */
    private function targetRoots(): array
    {
        $targets = [];

        foreach ($this->roots->roots() as $root) {
            $config = $this->configs->forPage($root->id);

            if ($config->managed && \in_array($config->preset, self::AT_LEAST_RECOMMENDED, true)) {
                continue;
            }

            $targets[] = ['pageId' => $root->id, 'label' => $root->label()];
        }

        return $targets;
    }
}
