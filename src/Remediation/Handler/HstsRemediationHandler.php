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

use Vtinnovations\ContaoSecuritySuite\Check\Checks\HstsConfigurationCheck;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRoot;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Headers\AppHeaderPolicy;
use Vtinnovations\ContaoSecuritySuite\Headers\EffectiveHeaderAudit;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderApplicator;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderPolicySnapshot;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Headers\HstsHeader;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationApplication;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationEligibility;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationPreview;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationVerification;
use Vtinnovations\ContaoSecuritySuite\Remediation\VerifiesRemediation;

/**
 * AUTO_CONFIRM: send a Strict-Transport-Security header from the Security Suite for every
 * website root, when Contao's own HSTS header is disabled.
 *
 * It does NOT enable maximum HSTS. The proposal is `max-age=15552000` (six months) with no
 * includeSubDomains and no preload — both are hard-to-reverse commitments the Suite never makes
 * on its own. The prerequisite is evidence that HTTPS actually works: the last audit scan must
 * have fetched the root's live `https://` response. Without that proof the handler refuses
 * and the guidance explains what to do — enabling HSTS on a site whose HTTPS is broken locks
 * visitors out for the whole max-age.
 *
 * The header is sent by the application-level response listener, only on secure requests and
 * only when the response does not already carry one. Verification refreshes the live probe and
 * re-runs the HSTS check; a header that is configured but not (yet) visible on the effective
 * response is PENDING, never resolved.
 */
final class HstsRemediationHandler extends AbstractRemediationHandler implements VerifiesRemediation
{
    public function __construct(
        private readonly SiteRootProvider $roots,
        private readonly HeaderConfigRepository $configs,
        private readonly HeaderApplicator $applicator,
        private readonly EffectiveHeaderAudit $audit,
        private readonly HstsConfigurationCheck $check,
        ?RemediationText $text = null,
    ) {
        $this->useText($text);
    }

    public function key(): string
    {
        return 'headers.hsts';
    }

    public function class(): RemediationClass
    {
        return RemediationClass::AutoConfirm;
    }

    public function supports(FindingRecord $finding): bool
    {
        return 'headers.hsts' === $finding->checkKey;
    }

    public function labelKey(): string
    {
        return 'fixHeaders';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        $targets = $this->targets();

        return new RemediationPreview(
            class: RemediationClass::AutoConfirm,
            currentState: $this->t('hsts.current'),
            proposedState: $this->t('hsts.proposed', [HstsHeader::recommendedValue(), HstsHeader::RECOMMENDED_MAX_AGE / 86400]),
            whyItHelps: $this->t('hsts.why'),
            compatibilityImpact: $this->t('hsts.compat'),
            rollbackAvailable: true,
            changes: [
                ...array_map(fn (SiteRoot $r): string => $this->t('hsts.change', [$r->label(), HstsHeader::recommendedValue()]), $targets),
                $this->t('hsts.noSubdomains'),
                $this->t('hsts.noPreload'),
            ],
            verification: $this->t('hsts.verify'),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        $roots = $this->roots->roots();

        if ([] === $roots) {
            return RemediationEligibility::no($this->t('hsts.noRoots'));
        }

        if ([] === $this->targets()) {
            return RemediationEligibility::no($this->t('hsts.nothing'));
        }

        $unproven = $this->unproven();

        if ([] !== $unproven) {
            return RemediationEligibility::no($this->t('hsts.noHttpsProof', [implode(', ', $unproven)]));
        }

        return RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $targets = $this->targets();

        if ([] === $targets || [] !== $this->unproven()) {
            return RemediationApplication::noop($this->t('hsts.nothing'));
        }

        $snapshot = [];
        $changes = [];

        foreach ($targets as $root) {
            $before = $this->configs->forPage($root->id);
            $snapshot[(string) $root->id] = HeaderPolicySnapshot::capture($before);

            $base = $before->managed ? $before->policy : AppHeaderPolicy::empty();
            $policy = new AppHeaderPolicy(
                contentTypeOptions: $base->contentTypeOptions,
                referrerPolicy: $base->referrerPolicy,
                frameOptions: $base->frameOptions,
                permissionsPolicy: $base->permissionsPolicy,
                crossOriginOpenerPolicy: $base->crossOriginOpenerPolicy,
                crossOriginResourcePolicy: $base->crossOriginResourcePolicy,
                crossOriginEmbedderPolicy: $base->crossOriginEmbedderPolicy,
                customHeaders: [...$base->customHeaders, HstsHeader::NAME => HstsHeader::recommendedValue()],
            );

            $this->applicator->apply($root->id, $before->managed ? $before->preset : HeaderPresetRegistry::CUSTOM, $policy, $actor);
            $changes[] = $this->t('hsts.change', [$root->label(), HstsHeader::recommendedValue()]);
        }

        return new RemediationApplication($this->t('hsts.summary', [\count($targets)]), $changes, true, ['roots' => $snapshot]);
    }

    public function verify(FindingRecord $finding): RemediationVerification
    {
        $this->audit->refresh();

        if (!$this->check->run()->producesFinding()) {
            return RemediationVerification::verified();
        }

        foreach ($this->roots->roots() as $root) {
            if (!HstsHeader::isManaged($this->configs->forPage($root->id))) {
                return RemediationVerification::failed('HSTS is not configured for every website root');
            }
        }

        return RemediationVerification::pending($this->t('hsts.notObserved'));
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
        $roots = $snapshot['roots'] ?? [];

        if (!\is_array($roots) || [] === $roots) {
            throw new \RuntimeException('No previous header configuration was recorded.');
        }

        foreach ($roots as $pageId => $state) {
            if (!\is_array($state) || !($state['managed'] ?? false)) {
                $this->applicator->disable((int) $pageId, $actor);

                continue;
            }

            $this->applicator->apply(
                (int) $pageId,
                (string) ($state['preset'] ?? HeaderPresetRegistry::CUSTOM),
                HeaderPolicySnapshot::policyFromArray((array) ($state['policy'] ?? [])),
                $actor,
            );
        }
    }

    /**
     * @return list<SiteRoot> roots that do not yet send HSTS from the Security Suite
     */
    private function targets(): array
    {
        return array_values(array_filter(
            $this->roots->roots(),
            fn (SiteRoot $r): bool => !HstsHeader::isManaged($this->configs->forPage($r->id)),
        ));
    }

    /**
     * The roots for which there is no evidence that HTTPS works (no domain, or the last audit scan
     * could not fetch the live https:// response). Uses stored observations only — no network.
     *
     * @return list<string>
     */
    private function unproven(): array
    {
        $cached = $this->audit->cachedResults();
        $out = [];

        foreach ($this->targets() as $root) {
            $observed = $cached[$root->id] ?? null;
            $finalUrl = (string) ($observed?->finalUrl ?? $observed?->url ?? '');

            if ('' === $root->dns || null === $observed || !$observed->available || !str_starts_with(strtolower($finalUrl), 'https://')) {
                $out[] = $root->label();
            }
        }

        return $out;
    }
}
