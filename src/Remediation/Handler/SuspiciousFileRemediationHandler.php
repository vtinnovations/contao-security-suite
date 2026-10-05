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

/**
 * AUTO_CONFIRM: move every suspicious or disguised upload the scan flagged into the
 * non-public quarantine area.
 *
 * It never executes, includes or otherwise runs the file — the scan only read its first
 * bytes — and it never deletes: permanent deletion stays an explicit, per-file, separately
 * confirmed action on the Files screen. Quarantine is fully reversible (the rollback moves
 * each file back). Targets come from the live scan (not the finding text) and each path is
 * re-validated by {@see FileRemediationService}.
 */
final class SuspiciousFileRemediationHandler extends AbstractRemediationHandler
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
        return 'files.quarantine_suspicious';
    }

    public function class(): RemediationClass
    {
        return RemediationClass::AutoConfirm;
    }

    public function supports(FindingRecord $finding): bool
    {
        return 'files.suspicious' === $finding->checkKey;
    }

    public function labelKey(): string
    {
        return 'secureFile';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        $targets = $this->targets();
        $unmovable = $this->unmovable();

        return new RemediationPreview(
            class: RemediationClass::AutoConfirm,
            currentState: $this->t('suspicious.current', [\count($targets) + \count($unmovable), implode(', ', array_slice([...$targets, ...$unmovable], 0, 8))]),
            proposedState: $this->t('suspicious.proposed', [\count($targets), FileRemediationService::QUARANTINE_DIR]),
            whyItHelps: $this->t('suspicious.why'),
            compatibilityImpact: $this->t('suspicious.compat'),
            rollbackAvailable: true,
            changes: array_map(fn (string $p): string => $this->t('suspicious.change', [$p]), $targets),
            verification: $this->t('suspicious.verify'),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        if ([] === $this->targets()) {
            return RemediationEligibility::no($this->t('suspicious.none'));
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
                $moved[] = $this->files->quarantine($path, $actor, FileRemediationService::SCOPE_CONTENT);
                $changes[] = $this->t('suspicious.change', [$path]);
            } catch (\Throwable) {
                $failed[] = $path;
            }
        }

        $this->scanner->reset();

        if ([] === $moved) {
            throw new \RuntimeException('No suspicious file could be moved: '.implode(', ', $failed));
        }

        $summary = $this->t('suspicious.summary', [\count($moved)]);

        if ([] !== $failed) {
            $summary .= ' '.$this->t('suspicious.summaryFailed', [\count($failed)]);
        }

        return new RemediationApplication($summary, $changes, true, ['moved' => $moved]);
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
        $moved = $snapshot['moved'] ?? [];

        if (!\is_array($moved) || [] === $moved) {
            throw new \RuntimeException('There is no record of which files were moved.');
        }

        foreach ($moved as $entry) {
            if (\is_array($entry) && isset($entry['stored'], $entry['original'])) {
                $this->files->restore((string) $entry['stored'], (string) $entry['original'], $actor);
            }
        }

        $this->scanner->reset();
    }

    /**
     * @return list<string> flagged files the Suite can safely move
     */
    private function targets(): array
    {
        $paths = [];

        foreach ($this->flagged() as $f) {
            if ($this->files->isRemediable($f->path, FileRemediationService::SCOPE_CONTENT)) {
                $paths[] = $f->path;
            }
        }

        return array_values(array_unique($paths));
    }

    /**
     * @return list<string> flagged files outside the Suite's safe scope (they stay for manual review)
     */
    private function unmovable(): array
    {
        $paths = [];

        foreach ($this->flagged() as $f) {
            if (!$this->files->isRemediable($f->path, FileRemediationService::SCOPE_CONTENT)) {
                $paths[] = $f->path;
            }
        }

        return array_values(array_unique($paths));
    }

    /**
     * @return list<FileFinding>
     */
    private function flagged(): array
    {
        $scan = $this->scanner->scan();

        return [...$scan->findingsOfKind(FileFinding::KIND_SUSPICIOUS), ...$scan->findingsOfKind(FileFinding::KIND_MIME_MISMATCH)];
    }
}
