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
use Vtinnovations\ContaoSecuritySuite\Issues\FindingListService;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingCriteria;

/**
 * The Security Issues backend module: a real operational interface backed by
 * the persisted finding store (the same store the dashboard reads).
 *
 * A thin adapter — it resolves the read service from the container, turns the
 * request query into a validated {@see FindingCriteria} and hands the view model
 * to Twig. State-changing actions go through {@see \Vtinnovations\ContaoSecuritySuite\Controller\Backend\FindingActionController}.
 */
class IssuesModule extends BackendModule
{
    use SecuritySuitePageTrait;

    protected $strTemplate = 'be_security_suite_issues';

    protected function compile(): void
    {
        if (!$this->guardPro(SecuritySuiteModule::Issues)) {
            return;
        }

        $container = System::getContainer();

        System::loadLanguageFile('default');
        System::loadLanguageFile('modules');

        $request = $container->get('request_stack')->getCurrentRequest();
        $query = $request?->query->all() ?? [];

        /** @var FindingListService $service */
        $service = $container->get(FindingListService::class);
        $view = $service->list(FindingCriteria::fromRequest($query));

        $labels = $GLOBALS['TL_LANG']['MSC']['securitySuite'] ?? [];

        $this->Template->view = $view;
        $this->Template->labels = $labels;
        $this->Template->moduleKey = SecuritySuiteModule::Issues->value;
        $this->Template->tabs = $this->suiteTabs(SecuritySuiteModule::Issues);
        $this->Template->pageTitle = (string) ($labels['issuesPage']['title'] ?? 'Security Issues');
        $this->Template->pageSubtitle = (string) ($labels['issuesPage']['subtitle'] ?? 'Every finding produced by the Security Suite audit checks, with its lifecycle and evidence.');
        $this->Template->remediationResult = $this->remediationResultFlash();
        $this->Template->remediationSummary = $this->globalRemediationSummary();
    }
}
