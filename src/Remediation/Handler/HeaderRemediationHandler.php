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
use Vtinnovations\ContaoSecuritySuite\Headers\AppHeaderPolicy;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderApplicator;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationApplication;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationEligibility;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationHandler;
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
final class HeaderRemediationHandler implements RemediationHandler
{
    /** Presets that already satisfy the recommended baseline, so we leave them. */
    private const AT_LEAST_RECOMMENDED = [HeaderPresetRegistry::RECOMMENDED, HeaderPresetRegistry::STRICT];

    public function __construct(
        private readonly SiteRootProvider $roots,
        private readonly HeaderConfigRepository $configs,
        private readonly HeaderApplicator $applicator,
        private readonly HeaderPresetRegistry $presets,
    ) {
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
                ? 'Every website root already has the recommended security headers managed by the Security Suite.'
                : \sprintf('%d website root(s) do not send the recommended security headers at the application level: %s', \count($labels), implode(', ', $labels)),
            proposedState: 'The Security Suite will send X-Content-Type-Options, Referrer-Policy, X-Frame-Options (SAMEORIGIN) and a conservative Permissions-Policy for these roots — added only when the response does not already carry them.',
            whyItHelps: 'These headers block MIME-type sniffing, limit referrer leakage and provide a clickjacking fallback, with no impact on normal page rendering.',
            compatibilityImpact: 'Low. X-Frame-Options: SAMEORIGIN can stop the site being embedded in a third-party iframe; if you rely on that, choose the CSP module instead. Nothing else affects functionality.',
            rollbackAvailable: true,
            changes: array_map(
                static fn (array $t): string => \sprintf('%s: apply the "recommended" header preset', $t['label']),
                $targets,
            ),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        if ([] === $this->roots->roots()) {
            return RemediationEligibility::no('There are no website roots to apply headers to.');
        }

        if ([] === $this->targetRoots()) {
            return RemediationEligibility::no('Every website root is already covered by the recommended headers.');
        }

        return RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $targets = $this->targetRoots();

        if ([] === $targets) {
            return RemediationApplication::noop('Every website root is already covered by the recommended headers.');
        }

        $snapshot = [];
        $changes = [];

        foreach ($targets as $target) {
            $pageId = $target['pageId'];
            $before = $this->configs->forPage($pageId);

            $snapshot[(string) $pageId] = [
                'managed' => $before->managed,
                'preset' => $before->preset,
                'policy' => $this->policyToArray($before->policy),
            ];

            $this->applicator->apply(
                $pageId,
                HeaderPresetRegistry::RECOMMENDED,
                $before->policy,
                $actor,
            );

            $changes[] = \sprintf('%s: recommended security headers applied', $target['label']);
        }

        return new RemediationApplication(
            summary: \sprintf('Applied the recommended security-header preset to %d website root(s).', \count($targets)),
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
                $this->policyFromArray((array) ($state['policy'] ?? [])),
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

    /**
     * @return array<string, mixed>
     */
    private function policyToArray(AppHeaderPolicy $policy): array
    {
        return [
            'contentTypeOptions' => $policy->contentTypeOptions,
            'referrerPolicy' => $policy->referrerPolicy,
            'frameOptions' => $policy->frameOptions,
            'permissionsPolicy' => $policy->permissionsPolicy,
            'crossOriginOpenerPolicy' => $policy->crossOriginOpenerPolicy,
            'crossOriginResourcePolicy' => $policy->crossOriginResourcePolicy,
            'crossOriginEmbedderPolicy' => $policy->crossOriginEmbedderPolicy,
            'customHeaders' => $policy->customHeaders,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    private function policyFromArray(array $data): AppHeaderPolicy
    {
        return new AppHeaderPolicy(
            contentTypeOptions: (bool) ($data['contentTypeOptions'] ?? true),
            referrerPolicy: self::nullableString($data['referrerPolicy'] ?? null),
            frameOptions: self::nullableString($data['frameOptions'] ?? null),
            permissionsPolicy: array_map('strval', (array) ($data['permissionsPolicy'] ?? [])),
            crossOriginOpenerPolicy: self::nullableString($data['crossOriginOpenerPolicy'] ?? null),
            crossOriginResourcePolicy: self::nullableString($data['crossOriginResourcePolicy'] ?? null),
            crossOriginEmbedderPolicy: self::nullableString($data['crossOriginEmbedderPolicy'] ?? null),
            customHeaders: array_map('strval', (array) ($data['customHeaders'] ?? [])),
        );
    }

    private static function nullableString(mixed $value): ?string
    {
        $value = null !== $value ? trim((string) $value) : '';

        return '' === $value ? null : $value;
    }
}
