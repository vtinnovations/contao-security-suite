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
use Vtinnovations\ContaoSecuritySuite\Settings\SettingsOverview;

/**
 * The Settings backend module: the persistent Security Suite configuration
 * interface. All state changes go through
 * {@see \Vtinnovations\ContaoSecuritySuite\Controller\Backend\SettingsController}
 * (POST + request token + module permission + per-field validation).
 */
class SettingsModule extends BackendModule
{
    use SecuritySuitePageTrait;

    protected $strTemplate = 'be_security_suite_settings';

    protected function compile(): void
    {
        if (!$this->guardPro(SecuritySuiteModule::Settings)) {
            return;
        }

        $container = System::getContainer();

        System::loadLanguageFile('default');
        System::loadLanguageFile('modules');

        /** @var SettingsOverview $overview */
        $overview = $container->get(SettingsOverview::class);
        $this->prepareSectionRemediation(SecuritySuiteModule::Settings);

        $labels = $GLOBALS['TL_LANG']['MSC']['securitySuite'] ?? [];

        $this->Template->view = $overview->build();
        $this->Template->labels = $labels;
        $this->Template->moduleKey = SecuritySuiteModule::Settings->value;
        $this->Template->tabs = $this->suiteTabs(SecuritySuiteModule::Settings);
        $this->Template->pageTitle = (string) ($labels['settingsPage']['title'] ?? 'Settings');
        $this->Template->pageSubtitle = (string) ($labels['settingsPage']['subtitle'] ?? 'Persistent Security Suite configuration. Changes take effect immediately and security-relevant changes are recorded.');
    }
}
