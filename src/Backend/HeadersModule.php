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
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderOverview;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;

/**
 * The HTTP Headers backend module. A thin adapter: it resolves the read service
 * from the container, works out which website root is selected and hands the
 * view model to Twig. All state changes go through {@see \Vtinnovations\ContaoSecuritySuite\Controller\Backend\HeaderController}.
 */
class HeadersModule extends BackendModule
{
    use SecuritySuitePageTrait;

    protected $strTemplate = 'be_security_suite_headers';

    protected function compile(): void
    {
        if (!$this->guardPro(SecuritySuiteModule::Headers)) {
            return;
        }

        $container = System::getContainer();

        System::loadLanguageFile('default');
        System::loadLanguageFile('modules');

        $request = $container->get('request_stack')->getCurrentRequest();
        $site = $request?->query->get('site');
        $site = \is_string($site) && ctype_digit($site) ? (int) $site : null;

        /** @var HeaderOverview $overview */
        $overview = $container->get(HeaderOverview::class);
        $view = $overview->build($site);
        $this->prepareSectionRemediation(SecuritySuiteModule::Headers);

        $labels = $GLOBALS['TL_LANG']['MSC']['securitySuite'] ?? [];

        $this->Template->view = $view;
        $this->Template->labels = $labels;
        $this->Template->moduleKey = SecuritySuiteModule::Headers->value;
        $this->Template->tabs = $this->suiteTabs(SecuritySuiteModule::Headers);
        $this->Template->pageTitle = (string) ($labels['headersPage']['title'] ?? 'HTTP Headers');
        $this->Template->pageSubtitle = (string) ($labels['headersPage']['subtitle'] ?? 'Audit and configure application-level security response headers per website root.');
    }
}
