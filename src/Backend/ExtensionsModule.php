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
use Vtinnovations\ContaoSecuritySuite\Extensions\ExtensionSecurityOverview;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;

/**
 * The Extensions backend module: a Composer / Contao-extension security
 * analysis. The package inventory and integrity signals are read from local
 * files; the vulnerability report shown is the cached result of the last audit
 * scan. Opening this screen never runs `composer audit` or touches the network.
 */
class ExtensionsModule extends BackendModule
{
    use SecuritySuitePageTrait;

    protected $strTemplate = 'be_security_suite_extensions';

    protected function compile(): void
    {
        if (!$this->guardPro(SecuritySuiteModule::Extensions)) {
            return;
        }

        $container = System::getContainer();

        System::loadLanguageFile('default');
        System::loadLanguageFile('modules');

        $request = $container->get('request_stack')->getCurrentRequest();
        $tab = $request?->query->get('tab');
        $tab = \is_string($tab) ? $tab : null;

        /** @var ExtensionSecurityOverview $overview */
        $overview = $container->get(ExtensionSecurityOverview::class);
        $this->prepareSectionRemediation(SecuritySuiteModule::Extensions);

        $labels = $GLOBALS['TL_LANG']['MSC']['securitySuite'] ?? [];

        $this->Template->view = $overview->build($tab);
        $this->Template->labels = $labels;
        $this->Template->moduleKey = SecuritySuiteModule::Extensions->value;
        $this->Template->tabs = $this->suiteTabs(SecuritySuiteModule::Extensions);
        $this->Template->pageTitle = (string) ($labels['extensionsPage']['title'] ?? 'Extensions');
        $this->Template->pageSubtitle = (string) ($labels['extensionsPage']['subtitle'] ?? 'Composer dependency vulnerabilities, abandoned packages and extension inventory.');
    }
}
