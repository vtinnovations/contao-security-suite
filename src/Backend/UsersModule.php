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
use Vtinnovations\ContaoSecuritySuite\Users\UserAccessOverview;
use Vtinnovations\ContaoSecuritySuite\Users\UserListCriteria;

/**
 * The Users & Access backend module: an audit of Contao backend accounts,
 * groups and permissions. Read-only — it has no action links that change an
 * account's state.
 */
class UsersModule extends BackendModule
{
    use SecuritySuitePageTrait;

    protected $strTemplate = 'be_security_suite_users';

    protected function compile(): void
    {
        if (!$this->guardPro(SecuritySuiteModule::Users)) {
            return;
        }

        $container = System::getContainer();

        System::loadLanguageFile('default');
        System::loadLanguageFile('modules');

        $request = $container->get('request_stack')->getCurrentRequest();
        $criteria = UserListCriteria::fromRequest($request?->query->all() ?? []);

        /** @var UserAccessOverview $overview */
        $overview = $container->get(UserAccessOverview::class);
        $this->prepareSectionRemediation(SecuritySuiteModule::Users);

        $labels = $GLOBALS['TL_LANG']['MSC']['securitySuite'] ?? [];

        $this->Template->view = $overview->build($criteria);
        $this->Template->labels = $labels;
        $this->Template->moduleKey = SecuritySuiteModule::Users->value;
        $this->Template->tabs = $this->suiteTabs(SecuritySuiteModule::Users);
        $this->Template->pageTitle = (string) ($labels['usersPage']['title'] ?? 'Users & Access');
        $this->Template->pageSubtitle = (string) ($labels['usersPage']['subtitle'] ?? 'Audit of Contao backend accounts, groups, permissions and two-factor coverage.');
    }
}
