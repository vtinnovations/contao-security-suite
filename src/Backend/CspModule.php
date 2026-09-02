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
use Vtinnovations\ContaoSecuritySuite\Csp\CspOverview;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;

/**
 * The CSP configuration backend module. A thin adapter: it resolves the read
 * service from the container, works out which website root is selected and
 * hands the view model to Twig.
 *
 * All state changes go through {@see \Vtinnovations\ContaoSecuritySuite\Controller\Backend\CspController}
 * (POST + request token + module permission + website-root validation). No CSP
 * compilation happens here or in the template.
 */
class CspModule extends BackendModule
{
    use SecuritySuitePageTrait;

    protected $strTemplate = 'be_security_suite_csp';

    protected function compile(): void
    {
        if (!$this->guardPro(SecuritySuiteModule::Csp)) {
            return;
        }

        $container = System::getContainer();

        System::loadLanguageFile('default');
        System::loadLanguageFile('modules');

        $request = $container->get('request_stack')->getCurrentRequest();
        $site = $request?->query->get('site');
        $site = \is_string($site) && ctype_digit($site) ? (int) $site : null;

        /** @var CspOverview $overview */
        $overview = $container->get(CspOverview::class);
        $view = $overview->build($site);
        $this->prepareSectionRemediation(SecuritySuiteModule::Csp);

        $labels = $GLOBALS['TL_LANG']['MSC']['securitySuite'] ?? [];

        $this->Template->view = $view;
        $this->Template->labels = $labels;
        $this->Template->moduleKey = SecuritySuiteModule::Csp->value;
        $this->Template->tabs = $this->suiteTabs(SecuritySuiteModule::Csp);
        $this->Template->pageTitle = (string) ($labels['cspPage']['title'] ?? 'Content Security Policy');
        $this->Template->pageSubtitle = (string) ($labels['cspPage']['subtitle'] ?? 'Configure a Content Security Policy per website root and write it into Contao\'s native CSP fields.');
    }
}
