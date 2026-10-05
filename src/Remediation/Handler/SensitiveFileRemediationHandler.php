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
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;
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
final class SensitiveFileRemediationHandler extends AbstractRemediationHandler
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
                ? $this->t('sensitive.currentNone')
                : $this->t('sensitive.current', [\count($targets), implode(', ', $targets)]),
            proposedState: $this->t('sensitive.proposed', [\count($targets), 'contao_security_suite/quarantine']),
            whyItHelps: $this->t('sensitive.why'),
            compatibilityImpact: $this->t('sensitive.compat'),
            rollbackAvailable: true,
            changes: array_map(fn (string $p): string => $this->t('sensitive.change', [$p]), $targets),
            verification: $this->t('sensitive.verify'),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        $targets = $this->targets();

        if ([] === $targets) {
            return RemediationEligibility::no($this->t('sensitive.none'));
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
                $changes[] = $this->t('sensitive.moved', [$path]);
            } catch (\Throwable $e) {
                $failed[] = $path;
            }
        }

        $this->scanner->reset();

        if ([] === $moved) {
            throw new \RuntimeException('No exposed file could be moved: '.implode(', ', $failed));
        }

        $summary = $this->t('sensitive.summary', [\count($moved)]);

        if ([] !== $failed) {
            $summary .= ' '.$this->t('sensitive.summaryFailed', [\count($failed)]);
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
