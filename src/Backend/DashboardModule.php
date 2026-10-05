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

use Contao\BackendModule;
use Contao\System;
use Vtinnovations\ContaoSecuritySuite\Dashboard\DashboardDataProviderInterface;
use Vtinnovations\ContaoSecuritySuite\Dashboard\DashboardPresenter;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;

/**
 * The Security Dashboard backend module.
 *
 * Contao instantiates this class directly (not through the container), so it
 * stays a thin adapter: it resolves the data provider and presenter from the
 * container, hands the view model to the Twig template and does nothing else.
 * All collection, correlation and presentation logic lives in services.
 */
class DashboardModule extends BackendModule
{
    use SecuritySuitePageTrait;

    protected $strTemplate = 'be_security_suite_dashboard';

    protected function compile(): void
    {
        $container = System::getContainer();

        System::loadLanguageFile('default');
        System::loadLanguageFile('modules');

        $request = $container->get('request_stack')->getCurrentRequest();
        $siteId = $request?->query->get('site');
        $siteId = \is_string($siteId) && '' !== $siteId ? $siteId : null;

        $range = $request?->query->get('range');
        $range = \is_string($range) ? $range : null;

        /** @var DashboardDataProviderInterface $provider */
        $provider = $container->get(DashboardDataProviderInterface::class);
        /** @var DashboardPresenter $presenter */
        $presenter = $container->get(DashboardPresenter::class);

        $view = $presenter->present($provider->getDashboardData($siteId));

        $labels = $GLOBALS['TL_LANG']['MSC']['securitySuite'] ?? [];

        $this->Template->securitySuite = $view;
        $this->Template->data = $view->data;
        $this->Template->charts = $view->charts;
        $this->Template->labels = $labels;
        $this->Template->moduleKey = SecuritySuiteModule::Dashboard->value;
        $this->Template->tabs = $this->suiteTabs(SecuritySuiteModule::Dashboard);
        $this->Template->pageTitle = (string) ($labels['dashboard']['title'] ?? 'Security Dashboard');
        $this->Template->pageSubtitle = (string) ($labels['dashboard']['subtitle'] ?? 'Security posture and security activity for this Contao installation.');
        $this->Template->selectedRange = \in_array($range, ['24h', '7d', '30d'], true) ? $range : '7d';
        $this->Template->isDemoData = $view->data->isDemoData;

        // Free/Pro state for the dashboard badge and the locked "Fix all" control.
        // The dashboard itself is never gated; this only decides what is shown.
        $this->armSuiteSignals();
        $entitlement = $this->suiteEntitlement();
        $licence = \is_array($labels['licence'] ?? null) ? $labels['licence'] : [];
        $statusKey = $entitlement->statusKey();

        $this->Template->licencePro = $entitlement->isPro();
        // Unlicensed is NOT Free: without a valid signed Free or Pro licence no audit scan may be started.
        $this->Template->licenceCanAnalyse = $entitlement->canAnalyse();
        $this->Template->licence = $licence;
        $this->Template->licenceStatusKey = $statusKey;
        $this->Template->licenceStatusLabel = (string) (
            $licence['status'][$statusKey]
            ?? ($entitlement->isPro() ? ($licence['edition']['pro'] ?? 'Pro') : ($licence['edition']['free'] ?? 'Free'))
        );

        try {
            $this->Template->settingsUrl = $container->get('router')->generate('contao_backend', ['do' => 'settings']);
        } catch (\Throwable) {
            $this->Template->settingsUrl = null;
        }

        // Global "Fix all issues" dialog payload + one-shot result flash (#7, #12).
        $this->Template->remediationSummary = $entitlement->isPro() ? $this->globalRemediationSummary() : null;
        $this->Template->remediationResult = $this->remediationResultFlash();

        try {
            $this->Template->protection = $container->get(\Vtinnovations\ContaoSecuritySuite\Protection\ProtectionOverview::class)->build();
        } catch (\Throwable) {
            $this->Template->protection = null;
        }
    }
}
