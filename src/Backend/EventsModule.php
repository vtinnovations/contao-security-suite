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
use Vtinnovations\ContaoSecuritySuite\Events\EventFeedService;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;

/**
 * The Events backend module: a professional security-event monitor over the
 * persisted event store. Server-side filtered, searched and paginated; CSV
 * export goes through {@see \Vtinnovations\ContaoSecuritySuite\Controller\Backend\EventExportController}.
 */
class EventsModule extends BackendModule
{
    use SecuritySuitePageTrait;

    protected $strTemplate = 'be_security_suite_events';

    protected function compile(): void
    {
        if (!$this->guardPro(SecuritySuiteModule::Events)) {
            return;
        }

        $container = System::getContainer();

        System::loadLanguageFile('default');
        System::loadLanguageFile('modules');

        $request = $container->get('request_stack')->getCurrentRequest();

        /** @var EventFeedService $service */
        $service = $container->get(EventFeedService::class);

        $view = $service->feed($request?->query->all() ?? []);

        $labels = $GLOBALS['TL_LANG']['MSC']['securitySuite'] ?? [];

        $this->Template->view = $view;
        $this->Template->labels = $labels;
        $this->Template->moduleKey = SecuritySuiteModule::Events->value;
        $this->Template->tabs = $this->suiteTabs(SecuritySuiteModule::Events);
        $this->Template->pageTitle = (string) ($labels['eventsPage']['title'] ?? 'Security Events');
        $this->Template->pageSubtitle = (string) ($labels['eventsPage']['subtitle'] ?? 'Recorded security events — authentication activity, audit scans and finding changes.');
    }
}
