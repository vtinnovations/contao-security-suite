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
use Contao\Input;
use Contao\System;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;

/**
 * The shared screen for every Security Suite section other than the dashboard.
 *
 * Stage 1 ships these as honest "planned for a later stage" overview screens
 * rather than fake functionality. The section is derived from the active backend
 * module key, so all sections share one class and one template.
 */
class SectionModule extends BackendModule
{
    use SecuritySuitePageTrait;

    protected $strTemplate = 'be_security_suite_section';

    protected function compile(): void
    {
        System::loadLanguageFile('default');
        System::loadLanguageFile('modules');

        $module = SecuritySuiteModule::tryFrom((string) Input::get('do')) ?? SecuritySuiteModule::Dashboard;

        if (!$this->guardPro($module)) {
            return;
        }

        $labels = $GLOBALS['TL_LANG']['MSC']['securitySuite'] ?? [];
        $discipline = $module->discipline()->value;
        $sectionName = (string) ($labels['sections']['name'][$module->value] ?? ($GLOBALS['TL_LANG']['MOD'][$module->value][0] ?? $module->value));
        $meta = $labels['sections']['meta'][$module->value] ?? [];

        $this->Template->moduleKey = $module->value;
        $this->Template->icon = $module->icon();
        $this->Template->discipline = $discipline;
        $this->Template->labels = $labels;
        $this->Template->meta = $meta;
        $this->Template->tabs = $this->suiteTabs($module);
        $this->Template->pageTitle = (string) ($meta['title'] ?? $sectionName);
        $this->Template->pageSubtitle = (string) ($meta['summary'] ?? ($labels['sections']['plannedSummary'] ?? 'This section is part of the Security Suite roadmap.'));
        $this->Template->pageBadges = [
            ['label' => $sectionName, 'icon' => $module->icon(), 'token' => null],
            [
                'label' => (string) ($labels['discipline']['name'][$discipline] ?? $discipline),
                'icon' => 'discipline-'.$discipline,
                'token' => 'info',
            ],
        ];
    }
}
