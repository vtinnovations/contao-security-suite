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

namespace Vtinnovations\ContaoSecuritySuite\Remediation\Handler;

use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Files\FileFinding;
use Vtinnovations\ContaoSecuritySuite\Files\FileRemediationService;
use Vtinnovations\ContaoSecuritySuite\Files\FileSecurityScanner;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationApplication;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationEligibility;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationPreview;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationVerification;
use Vtinnovations\ContaoSecuritySuite\Remediation\VerifiesRemediation;

/**
 * AUTO_CONFIRM: clear the world-writable bit (and only that bit) on each file the scan flagged.
 *
 * It needs confirmation because some shared hosts rely on loose modes. It changes exactly the
 * files named by the live scan — never a directory tree, never a symlink — keeps the owner and
 * group bits, records each previous mode for a rollback, and verifies by re-reading the mode
 * of every file.
 */
final class FilePermissionRemediationHandler extends AbstractRemediationHandler implements VerifiesRemediation
{
    public function __construct(
        private readonly FileSecurityScanner $scanner,
        private readonly FileRemediationService $files,
        ?RemediationText $text = null,
    ) {
        $this->useText($text);
    }

    public function key(): string
    {
        return 'files.fix_permissions';
    }

    public function class(): RemediationClass
    {
        return RemediationClass::AutoConfirm;
    }

    public function supports(FindingRecord $finding): bool
    {
        return 'files.permissions' === $finding->checkKey;
    }

    public function labelKey(): string
    {
        return 'fixPermissions';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        $targets = $this->targets();

        return new RemediationPreview(
            class: RemediationClass::AutoConfirm,
            currentState: $this->t('permissions.current', [\count($this->flagged()), implode(', ', array_slice($this->flagged(), 0, 8))]),
            proposedState: $this->t('permissions.proposed', [\count($targets)]),
            whyItHelps: $this->t('permissions.why'),
            compatibilityImpact: $this->t('permissions.compat'),
            rollbackAvailable: true,
            changes: array_map(fn (string $p): string => $this->t('permissions.change', [$p]), $targets),
            verification: $this->t('permissions.verify'),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        if ([] === $this->targets()) {
            return RemediationEligibility::no($this->t('permissions.none'));
        }

        return RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $changed = [];
        $changes = [];
        $failed = 0;

        foreach ($this->targets() as $path) {
            try {
                $entry = $this->files->hardenPermissions($path, $actor);
                $changed[] = $entry;
                $changes[] = $this->t('permissions.changed', [$path, $entry['from'], $entry['to']]);
            } catch (\Throwable) {
                ++$failed;
            }
        }

        $this->scanner->reset();

        if ([] === $changed) {
            throw new \RuntimeException('No file permission could be changed.');
        }

        $summary = $this->t('permissions.summary', [\count($changed)]);

        if ($failed > 0) {
            $summary .= ' '.$this->t('permissions.summaryFailed', [$failed]);
        }

        return new RemediationApplication($summary, $changes, true, ['files' => $changed]);
    }

    public function verify(FindingRecord $finding): RemediationVerification
    {
        $this->scanner->reset();

        $still = array_values(array_filter($this->flagged(), fn (string $p): bool => $this->files->isWorldWritable($p)));

        return [] === $still
            ? RemediationVerification::verified()
            : RemediationVerification::failed('still world-writable: '.implode(', ', array_slice($still, 0, 5)));
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
        $files = $snapshot['files'] ?? [];

        if (!\is_array($files) || [] === $files) {
            throw new \RuntimeException('There is no record of which permissions were changed.');
        }

        foreach ($files as $entry) {
            if (\is_array($entry) && isset($entry['path'], $entry['from'])) {
                $this->files->restorePermissions((string) $entry['path'], (string) $entry['from'], $actor);
            }
        }

        $this->scanner->reset();
    }

    /**
     * @return list<string>
     */
    private function flagged(): array
    {
        return array_values(array_unique(array_map(
            static fn (FileFinding $f): string => $f->path,
            $this->scanner->scan()->findingsOfKind(FileFinding::KIND_PERMISSION),
        )));
    }

    /**
     * @return list<string> flagged files the Suite may safely change
     */
    private function targets(): array
    {
        return array_values(array_filter($this->flagged(), fn (string $p): bool => $this->files->canHardenPermissions($p)));
    }
}
