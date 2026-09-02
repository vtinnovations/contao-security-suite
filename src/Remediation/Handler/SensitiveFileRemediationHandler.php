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
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationPreview;

/**
 * AUTO_CONFIRM: move every sensitive file the audit found below the document
 * root into the non-public quarantine area (#7 — the safe, reversible default
 * for bulk "Fix all").
 *
 * It never deletes: permanent deletion of a specific file stays an explicit,
 * per-file action on the Files screen. The targets come from the live scan (not
 * the finding text) and every one is re-validated by
 * {@see FileRemediationService} — a symlink, a directory, a file outside
 * `public/` / `web/` or a file the application needs is left alone.
 *
 * Rollback moves the files back from quarantine.
 */
final class SensitiveFileRemediationHandler implements RemediationHandler
{
    public function __construct(
        private readonly FileSecurityScanner $scanner,
        private readonly FileRemediationService $files,
    ) {
    }

    public function key(): string
    {
        return 'files.quarantine_exposed';
    }

    public function class(): RemediationClass
    {
        return RemediationClass::AutoConfirm;
    }

    public function supports(FindingRecord $finding): bool
    {
        return 'files.sensitive_exposure' === $finding->checkKey;
    }

    public function labelKey(): string
    {
        return 'secureFile';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        $targets = $this->targets();

        return new RemediationPreview(
            class: RemediationClass::AutoConfirm,
            currentState: [] === $targets
                ? 'There is no exposed file the Security Suite can move automatically. Handle the remaining files from the Files screen.'
                : \sprintf('%d sensitive file(s) are inside the web root: %s', \count($targets), implode(', ', $targets)),
            proposedState: \sprintf('Move %d file(s) into var/%s/ (outside every document root, not served over HTTP). The originals are kept there so the move can be undone.', \count($targets), 'contao_security_suite/quarantine'),
            whyItHelps: 'A backup, archive, dump or key that is reachable over HTTP is a direct disclosure of source, data or credentials. Moving it out of the web root removes the exposure immediately.',
            compatibilityImpact: 'Low for backups, archives, dumps and editor swap files — nothing serves them. If a file turns out to be needed at that URL, restore it from the Files screen. Rotate any secret that was already reachable.',
            rollbackAvailable: true,
            changes: array_map(static fn (string $p): string => \sprintf('Move %s to the quarantine area', $p), $targets),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        $targets = $this->targets();

        if ([] === $targets) {
            return RemediationEligibility::no('None of the exposed files can be moved automatically — resolve them from the Files screen.');
        }

        return RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $moved = [];
        $changes = [];
        $failed = [];

        foreach ($this->targets() as $path) {
            try {
                $moved[] = $this->files->quarantine($path, $actor);
                $changes[] = \sprintf('Moved %s out of the web root', $path);
            } catch (\Throwable $e) {
                $failed[] = $path;
            }
        }

        $this->scanner->reset();

        if ([] === $moved) {
            throw new \RuntimeException('No exposed file could be moved: '.implode(', ', $failed));
        }

        $summary = \sprintf('Moved %d exposed file(s) into the quarantine area.', \count($moved));

        if ([] !== $failed) {
            $summary .= \sprintf(' %d could not be moved and still need attention on the Files screen.', \count($failed));
        }

        return new RemediationApplication(
            summary: $summary,
            changes: $changes,
            rollbackAvailable: true,
            snapshot: ['moved' => $moved],
        );
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
        $moved = $snapshot['moved'] ?? [];

        if (!\is_array($moved) || [] === $moved) {
            throw new \RuntimeException('There is no record of which files were moved.');
        }

        foreach ($moved as $entry) {
            if (!\is_array($entry) || !isset($entry['stored'], $entry['original'])) {
                continue;
            }

            $this->files->restore((string) $entry['stored'], (string) $entry['original'], $actor);
        }

        $this->scanner->reset();
    }

    /**
     * The exposed files the Suite can safely move right now, from the live scan.
     *
     * @return list<string>
     */
    private function targets(): array
    {
        $paths = [];

        foreach ($this->scanner->scan()->findingsOfKind(FileFinding::KIND_SENSITIVE) as $finding) {
            if ($this->files->isRemediable($finding->path)) {
                $paths[] = $finding->path;
            }
        }

        return array_values(array_unique($paths));
    }
}
