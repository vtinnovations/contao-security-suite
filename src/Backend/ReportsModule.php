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
use Vtinnovations\ContaoSecuritySuite\Reports\ReportRequest;
use Vtinnovations\ContaoSecuritySuite\Reports\ReportsOverview;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;

/**
 * The Reports backend module: a reporting centre over the persisted Security
 * Suite data (score, scans, findings, events, login intelligence). It runs no
 * scans and makes no network calls — every figure is read from the same stores
 * the Dashboard uses. Exports go through
 * {@see \Vtinnovations\ContaoSecuritySuite\Controller\Backend\ReportExportController}.
 */
class ReportsModule extends BackendModule
{
    use SecuritySuitePageTrait;

    protected $strTemplate = 'be_security_suite_reports';

    protected function compile(): void
    {
        if (!$this->guardPro(SecuritySuiteModule::Reports)) {
            return;
        }

        $container = System::getContainer();

        System::loadLanguageFile('default');
        System::loadLanguageFile('modules');

        $request = $container->get('request_stack')->getCurrentRequest();
        $query = $request?->query->all() ?? [];

        /** @var SecuritySuiteSettings $settings */
        $settings = $container->get(SecuritySuiteSettings::class);
        /** @var ReportsOverview $overview */
        $overview = $container->get(ReportsOverview::class);

        $reportRequest = ReportRequest::fromRequest($query, new \DateTimeImmutable(), $settings->reportDefaultRange());

        $labels = $GLOBALS['TL_LANG']['MSC']['securitySuite'] ?? [];

        $this->Template->view = $overview->build($reportRequest);
        $this->Template->labels = $labels;
        $this->Template->moduleKey = SecuritySuiteModule::Reports->value;
        $this->Template->tabs = $this->suiteTabs(SecuritySuiteModule::Reports);
        $this->Template->pageTitle = (string) ($labels['reportsPage']['title'] ?? 'Reports');
        $this->Template->pageSubtitle = (string) ($labels['reportsPage']['subtitle'] ?? 'Security reports built from the recorded audit, finding, event and login-security data.');
    }
}
