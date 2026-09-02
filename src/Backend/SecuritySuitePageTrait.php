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

namespace Vtinnovations\ContaoSecuritySuite\Backend;

use Contao\BackendTemplate;
use Contao\System;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Edition\SessionEntryNotice;
use Vtinnovations\ContaoSecuritySuite\Edition\UsageSignal;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCoordinator;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationInsight;

/**
 * Shared page setup for the Security Suite backend modules: the persistent top
 * tab navigation and the Free/Pro entitlement gate.
 *
 * The active section is passed in as a {@see SecuritySuiteModule} — the reliable
 * identifier the backend module already knows — never inferred from the URL.
 *
 * Only the Dashboard is available on the Free edition. Every other module calls
 * {@see self::guardPro()} first: on Free it swaps in the "Pro required" screen
 * and the module returns without doing any work, so a direct `do=` URL cannot
 * reach a Pro module. The entitlement check itself is fail-safe — a licence
 * problem resolves to Free, never to a broken backend.
 */
trait SecuritySuitePageTrait
{
    /**
     * @return list<array{key: string, icon: string, label: string, active: bool, locked: bool}>
     */
    private function suiteTabs(SecuritySuiteModule $current): array
    {
        $tabs = [];
        $tabLabels = $GLOBALS['TL_LANG']['MSC']['securitySuite']['tabs'] ?? [];
        $isPro = $this->suiteEntitlement()->isPro();

        foreach (SecuritySuiteModule::cases() as $module) {
            // The left-navigation label for the entry point is "Security Suite";
            // inside the suite the Dashboard tab must still read "Dashboard", so
            // tab captions come from a dedicated label map, falling back to the
            // module label and finally the key.
            $label = $tabLabels[$module->value]
                ?? ($GLOBALS['TL_LANG']['MOD'][$module->value][0] ?? null);

            $tabs[] = [
                'key' => $module->value,
                'icon' => $module->icon(),
                'label' => \is_string($label) && '' !== $label ? $label : $module->value,
                'active' => $module === $current,
                'locked' => !$module->isDashboard() && !$isPro,
            ];
        }

        return $tabs;
    }

    /**
     * The central entitlement service, resolved once per request. Fail-safe: any
     * failure resolving it yields a "Free" policy so the backend keeps working.
     */
    private function suiteEntitlement(): EntitlementPolicy
    {
        static $policy = null;

        if (null !== $policy) {
            return $policy;
        }

        try {
            $policy = System::getContainer()->get(EntitlementPolicy::class);
        } catch (\Throwable) {
            $policy = EntitlementPolicy::free();
        }

        return $policy;
    }

    /**
     * The Free/Pro gate for a Security Suite backend module.
     *
     * Returns true and the module renders normally. Returns false when the
     * installation is Free and this section is Pro-only: the template is swapped
     * for the "Pro required" screen and the caller must return immediately. The
     * per-invocation and once-per-session signals are armed either way, on the
     * first Security Suite screen opened in this backend request.
     */
    private function guardPro(SecuritySuiteModule $current): bool
    {
        $this->armSuiteSignals();

        $entitlement = $this->suiteEntitlement();

        if ($current->isDashboard() || $entitlement->isPro()) {
            return true;
        }

        System::loadLanguageFile('default');
        System::loadLanguageFile('modules');

        $labels = $GLOBALS['TL_LANG']['MSC']['securitySuite'] ?? [];
        $licence = \is_array($labels['licence'] ?? null) ? $labels['licence'] : [];
        $statusKey = $entitlement->statusKey();

        $settingsUrl = null;

        try {
            $settingsUrl = System::getContainer()->get('router')->generate('contao_backend', ['do' => 'settings']);
        } catch (\Throwable) {
            $settingsUrl = null;
        }

        $tabLabels = $labels['tabs'] ?? [];
        $sectionName = (string) ($tabLabels[$current->value] ?? ($GLOBALS['TL_LANG']['MOD'][$current->value][0] ?? $current->value));

        $this->Template = new BackendTemplate('be_security_suite_locked');
        $this->Template->labels = $labels;
        $this->Template->licence = $licence;
        $this->Template->tabs = $this->suiteTabs($current);
        $this->Template->moduleKey = $current->value;
        $this->Template->sectionName = $sectionName;
        $this->Template->statusKey = $statusKey;
        $this->Template->statusLabel = (string) ($licence['status'][$statusKey] ?? $licence['edition']['free'] ?? 'Free');
        $this->Template->settingsUrl = $settingsUrl;
        $this->Template->pageTitle = $sectionName;
        $this->Template->pageSubtitle = (string) ($licence['lockedSubtitle'] ?? 'This section is part of Contao Security Suite Pro.');
        $this->Template->pageBadges = [
            ['label' => $sectionName, 'icon' => $current->icon(), 'token' => null],
            ['label' => (string) ($licence['proTag'] ?? 'Pro'), 'icon' => 'discipline-protect', 'token' => 'warn'],
        ];

        return false;
    }

    /**
     * Arms the per-invocation signal and claims the once-per-session entry
     * signal. Both are sent on kernel.terminate, after the page has gone out,
     * and neither can affect what the module does.
     */
    private function armSuiteSignals(): void
    {
        static $armed = false;

        if ($armed) {
            return;
        }

        $armed = true;

        try {
            $container = System::getContainer();
            $container->get(UsageSignal::class)->arm();
            $container->get(SessionEntryNotice::class)->claim();
        } catch (\Throwable) {
            // A signal is never a reason to fail a backend page.
        }
    }

    /**
     * The one-shot post-"Fix all" result flash (#12), read once and cleared. Null when there is
     * nothing to show. Used by the Security Issues and Dashboard screens.
     *
     * @return array<string, mixed>|null
     */
    private function remediationResultFlash(): ?array
    {
        try {
            $request = System::getContainer()->get('request_stack')->getCurrentRequest();

            if (null === $request || !$request->hasSession() || !$request->getSession()->isStarted()) {
                return null;
            }

            $flashes = $request->getSession()->getFlashBag()->get('secsuite_remediation_result');
            $result = \is_array($flashes) ? ($flashes[0] ?? null) : null;

            return \is_array($result) ? $result : null;
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * The whole-suite "Fix all" dialog payload (#7, #21): what would be fixed automatically, what
     * still needs a person. Best-effort; returns null when the remediation services are unavailable.
     *
     * @return array<string, mixed>|null
     */
    private function globalRemediationSummary(): ?array
    {
        try {
            $plan = System::getContainer()->get(RemediationCoordinator::class)->buildPlan('global');

            $titles = static fn (array $items): array => array_values(array_map(
                static fn ($item): string => (string) $item->finding->title,
                $items,
            ));

            // "Requires review" = a manual item that is a compatibility / dependency decision
            // (abandoned or vulnerable Composer packages), shown apart from plain manual action (#19).
            $isReview = static fn ($item): bool => str_starts_with((string) $item->finding->checkKey, 'extensions.');
            $review = array_values(array_filter($plan->manual, $isReview));
            $manual = array_values(array_filter($plan->manual, static fn ($item): bool => !$isReview($item)));

            return [
                'autoFixable' => \count($plan->safe) + \count($plan->confirm),
                'manual' => \count($plan->manual),
                'hasConfirm' => [] !== $plan->confirm,
                'fixTitles' => array_slice([...$titles($plan->safe), ...$titles($plan->confirm)], 0, 8),
                'manualTitles' => array_slice($titles($manual), 0, 8),
                'reviewTitles' => array_slice($titles($review), 0, 8),
            ];
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * Populates the shared "open issues + Fix all" context for a section that owns findings (#6,
     * #22), plus a one-shot post-remediation result flash (#12). Best-effort — a resolver failure
     * never breaks the section screen. The template partials render nothing when the data is absent.
     */
    private function prepareSectionRemediation(SecuritySuiteModule $module): void
    {
        $this->Template->sectionKey = $module->value;
        $this->Template->sectionCounts = null;
        $this->Template->sectionPlan = null;
        $this->Template->sectionPlanCategory = $module->findingCategories()[0] ?? null;
        $this->Template->remediationResult = null;

        try {
            $container = System::getContainer();

            if ($module->ownsFindings()) {
                $this->Template->sectionCounts = $container->get(RemediationInsight::class)->forSection($module);
                $this->Template->sectionPlan = $container->get(RemediationCoordinator::class)->buildSectionPlan($module);
            }

            $request = $container->get('request_stack')->getCurrentRequest();

            if (null !== $request && $request->hasSession() && $request->getSession()->isStarted()) {
                $flashes = $request->getSession()->getFlashBag()->get('secsuite_remediation_result');
                $result = \is_array($flashes) ? ($flashes[0] ?? null) : null;

                if (\is_array($result)) {
                    $this->Template->remediationResult = $result;
                }
            }
        } catch (\Throwable) {
            // Section remediation UI is an enhancement, never a hard dependency.
        }
    }
}
