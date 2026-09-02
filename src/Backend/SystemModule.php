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
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;
use Vtinnovations\ContaoSecuritySuite\System\SystemOverview;

/**
 * The System backend module: a security-oriented audit of the current Contao,
 * PHP, environment, session, web-server and database configuration. Read-only,
 * cheap (all values are local reads) and it never displays a secret or
 * phpinfo().
 */
class SystemModule extends BackendModule
{
    use SecuritySuitePageTrait;

    protected $strTemplate = 'be_security_suite_system';

    protected function compile(): void
    {
        if (!$this->guardPro(SecuritySuiteModule::System)) {
            return;
        }

        $container = System::getContainer();

        System::loadLanguageFile('default');
        System::loadLanguageFile('modules');

        /** @var SystemOverview $overview */
        $overview = $container->get(SystemOverview::class);
        $this->prepareSectionRemediation(SecuritySuiteModule::System);

        $labels = $GLOBALS['TL_LANG']['MSC']['securitySuite'] ?? [];

        $this->Template->view = $overview->build();
        $this->Template->labels = $labels;
        $this->Template->moduleKey = SecuritySuiteModule::System->value;
        $this->Template->tabs = $this->suiteTabs(SecuritySuiteModule::System);
        $this->Template->pageTitle = (string) ($labels['systemPage']['title'] ?? 'System');
        $this->Template->pageSubtitle = (string) ($labels['systemPage']['subtitle'] ?? 'Security-oriented audit of the current environment, PHP runtime, sessions, web server and database.');
    }
}
