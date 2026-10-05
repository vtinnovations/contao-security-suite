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
use Vtinnovations\ContaoSecuritySuite\Files\FileChange;
use Vtinnovations\ContaoSecuritySuite\Files\FileFinding;
use Vtinnovations\ContaoSecuritySuite\Files\FileRemediationService;
use Vtinnovations\ContaoSecuritySuite\Files\FileSecurityOverview;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;

/**
 * The Files backend module: a bounded filesystem security audit and the file
 * integrity baseline. Opening this screen never triggers a filesystem walk — it
 * shows the result of the last audit scan. Establishing / updating the baseline
 * goes through {@see \Vtinnovations\ContaoSecuritySuite\Controller\Backend\FileBaselineController}.
 */
class FilesModule extends BackendModule
{
    use SecuritySuitePageTrait;

    protected $strTemplate = 'be_security_suite_files';

    protected function compile(): void
    {
        if (!$this->guardPro(SecuritySuiteModule::Files)) {
            return;
        }

        $container = System::getContainer();

        System::loadLanguageFile('default');
        System::loadLanguageFile('modules');

        $request = $container->get('request_stack')->getCurrentRequest();
        $filter = $request?->query->get('filter');
        $filter = \is_string($filter) ? $filter : null;

        /** @var FileSecurityOverview $overview */
        $overview = $container->get(FileSecurityOverview::class);
        $this->prepareSectionRemediation(SecuritySuiteModule::Files);

        $labels = $GLOBALS['TL_LANG']['MSC']['securitySuite'] ?? [];

        $view = $overview->build($filter);

        // Which exposed files the Security Suite can act on directly (#4, #9). Best-effort:
        // a resolver failure just means the row shows the guided link instead of a Fix button.
        $fileActions = [];

        try {
            $svc = $container->get(FileRemediationService::class);

            foreach ($view->findings() as $ff) {
                if (FileFinding::KIND_SENSITIVE === $ff->kind) {
                    $fileActions[$ff->path] = $svc->isRemediable($ff->path);
                } elseif (\in_array($ff->kind, [FileFinding::KIND_SUSPICIOUS, FileFinding::KIND_MIME_MISMATCH], true)) {
                    $fileActions[$ff->path] = $svc->isRemediable($ff->path, FileRemediationService::SCOPE_CONTENT);
                }
            }

            // A file ADDED since the baseline can be quarantined too (never "accepted" implicitly).
            foreach ($view->changes() as $change) {
                if (FileChange::ADDED === $change->type) {
                    $fileActions[$change->path] = $svc->isRemediable($change->path, FileRemediationService::SCOPE_CONTENT);
                }
            }
        } catch (\Throwable) {
            $fileActions = [];
        }

        $this->Template->view = $view;
        $this->Template->fileActions = $fileActions;
        $this->Template->labels = $labels;
        $this->Template->moduleKey = SecuritySuiteModule::Files->value;
        $this->Template->tabs = $this->suiteTabs(SecuritySuiteModule::Files);
        $this->Template->pageTitle = (string) ($labels['filesPage']['title'] ?? 'Files');
        $this->Template->pageSubtitle = (string) ($labels['filesPage']['subtitle'] ?? 'A bounded filesystem security audit and file integrity monitoring.');
    }
}
