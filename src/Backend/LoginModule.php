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
use Vtinnovations\ContaoSecuritySuite\LoginSecurity\LoginSecurityOverview;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;
use Vtinnovations\ContaoSecuritySuite\Protection\ProtectionOverview;

/**
 * The Login Security backend module: real backend authentication statistics and
 * attack intelligence, from recorded login events and current tl_user data.
 *
 * A thin adapter over {@see LoginSecurityOverview}; it renders and links, it
 * does not block or enforce (this stage is MONITOR + AUDIT only).
 */
class LoginModule extends BackendModule
{
    use SecuritySuitePageTrait;

    protected $strTemplate = 'be_security_suite_login';

    protected function compile(): void
    {
        if (!$this->guardPro(SecuritySuiteModule::Login)) {
            return;
        }

        $container = System::getContainer();

        System::loadLanguageFile('default');
        System::loadLanguageFile('modules');

        /** @var LoginSecurityOverview $overview */
        $overview = $container->get(LoginSecurityOverview::class);
        $view = $overview->build();

        $requestedRange = $container->get('request_stack')->getCurrentRequest()?->query->get('trend');
        $trendRange = \in_array($requestedRange, ['24h', '7d', '30d'], true) ? $requestedRange : '7d';
        $this->prepareSectionRemediation(SecuritySuiteModule::Login);

        $labels = $GLOBALS['TL_LANG']['MSC']['securitySuite'] ?? [];

        try {
            $this->Template->protection = $container->get(ProtectionOverview::class)->build();
        } catch (\Throwable) {
            $this->Template->protection = null;
        }

        $this->Template->view = $view;
        $this->Template->trendRange = $trendRange;
        $this->Template->labels = $labels;
        $this->Template->moduleKey = SecuritySuiteModule::Login->value;
        $this->Template->tabs = $this->suiteTabs(SecuritySuiteModule::Login);
        $this->Template->pageTitle = (string) ($labels['loginPage']['title'] ?? 'Login Security');
        $this->Template->pageSubtitle = (string) ($labels['loginPage']['subtitle'] ?? 'Backend authentication activity, attack intelligence and account security.');
    }
}
