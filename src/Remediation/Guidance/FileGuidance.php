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

namespace Vtinnovations\ContaoSecuritySuite\Remediation\Guidance;

use Vtinnovations\ContaoSecuritySuite\Files\FileChange;
use Vtinnovations\ContaoSecuritySuite\Files\FileFinding;
use Vtinnovations\ContaoSecuritySuite\Files\FileRemediationService;
use Vtinnovations\ContaoSecuritySuite\Files\FileSecurityScanner;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\GuidanceSource;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationGuidance;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;

/**
 * Concrete steps for the file findings.
 *
 * The integrity finding is deliberately not a "fix": the baseline stores hashes, not copies, so
 * there is no trusted copy to restore, and accepting a change into the baseline would hide a
 * possibly malicious modification. The guidance lists what changed, what the administrator can do
 * per file (inspect, quarantine an added file, delete with confirmation) and says that accepting
 * the baseline is a separate, deliberate decision — never a way to silence the warning.
 */
final class FileGuidance implements GuidanceSource
{
    private const KEYS = ['files.integrity', 'files.permissions', 'files.suspicious', 'files.sensitive_exposure'];

    public function __construct(
        private readonly FileSecurityScanner $scanner,
        private readonly FileRemediationService $files,
        private readonly RemediationText $text = new RemediationText(),
    ) {
    }

    public function supports(string $checkKey): bool
    {
        return \in_array($checkKey, self::KEYS, true);
    }

    public function guide(FindingRecord $finding): RemediationGuidance
    {
        $scan = $this->scanner->scan();
        $steps = [];

        switch ($finding->checkKey) {
            case 'files.integrity':
                $by = ['added' => [], 'changed' => [], 'removed' => []];

                foreach ($scan->changes as $change) {
                    $by[$change->type][] = $change->path;
                }

                foreach (['changed', 'added', 'removed'] as $type) {
                    if ([] !== $by[$type]) {
                        $steps[] = $this->text->t('guide.integrityChange.'.$type, [\count($by[$type]), implode(', ', \array_slice($by[$type], 0, 6))]);
                    }
                }

                $steps[] = $this->text->t('guide.integrity.noRestore');
                $steps[] = $this->text->t('guide.integrity.quarantineAdded');
                $steps[] = $this->text->t('guide.integrity.baseline');

                return new RemediationGuidance($steps, '/contao?do=security_suite_files', 'openFiles', $this->text->t('guide.reason.integrity'));

            case 'files.permissions':
                foreach ($scan->findingsOfKind(FileFinding::KIND_PERMISSION) as $f) {
                    if (!$this->files->canHardenPermissions($f->path)) {
                        $steps[] = $this->text->t('guide.permissionsManual', [$f->path]);
                    }
                }

                $steps[] = $this->text->t('guide.permissionsHow');

                return new RemediationGuidance($steps, '/contao?do=security_suite_files', 'openFiles');

            case 'files.suspicious':
                foreach ([...$scan->findingsOfKind(FileFinding::KIND_SUSPICIOUS), ...$scan->findingsOfKind(FileFinding::KIND_MIME_MISMATCH)] as $f) {
                    if (!$this->files->isRemediable($f->path, FileRemediationService::SCOPE_CONTENT)) {
                        $steps[] = $this->text->t('guide.suspiciousManual', [$f->path]);
                    }
                }

                $steps[] = $this->text->t('guide.suspiciousHow');

                return new RemediationGuidance($steps, '/contao?do=security_suite_files', 'openFiles');
        }

        foreach ($scan->findingsOfKind(FileFinding::KIND_SENSITIVE) as $f) {
            if (!$this->files->isRemediable($f->path)) {
                $steps[] = $this->text->t('guide.sensitiveManual', [$f->path]);
            }
        }

        $steps[] = $this->text->t('guide.sensitiveHow');

        return new RemediationGuidance($steps, '/contao?do=security_suite_files', 'openFiles');
    }
}
