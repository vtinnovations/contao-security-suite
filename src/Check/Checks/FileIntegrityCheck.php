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

namespace Vtinnovations\ContaoSecuritySuite\Check\Checks;

use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Check\CheckResult;
use Vtinnovations\ContaoSecuritySuite\Check\SecurityCheck;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Files\FileChange;
use Vtinnovations\ContaoSecuritySuite\Files\FileSecurityScanner;

/**
 * Compares the current application files against the recorded integrity
 * baseline. Informational until a baseline is established (from the Files
 * screen); after that, any added / changed / removed application file is a
 * finding. The wording stays factual ("content hash changed", "modification
 * time"), never an attribution.
 */
final class FileIntegrityCheck implements SecurityCheck
{
    private const WEIGHT = 10;

    public function __construct(
        private readonly FileSecurityScanner $scanner,
        private readonly \Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings $settings,
    ) {
    }

    public function key(): string
    {
        return 'files.integrity';
    }

    public function category(): string
    {
        return CheckCategory::FILE_SECURITY;
    }

    public function run(): CheckResult
    {
        $result = $this->scanner->scan();

        if ($result->disabled) {
            return CheckResult::info($this->key(), CheckCategory::FILE_SECURITY, 'File security scanning is disabled',
                'The bounded filesystem scan is switched off in the Security Suite settings, so file integrity is not being compared against the baseline.');
        }

        if (!$this->settings->fileIntegrityEnabled()) {
            return CheckResult::info($this->key(), CheckCategory::FILE_SECURITY, 'File integrity monitoring is disabled',
                'File integrity monitoring is switched off in the Security Suite settings. The baseline (if any) is kept but not compared.');
        }

        if (!$result->hasBaseline()) {
            return CheckResult::info(
                $this->key(),
                CheckCategory::FILE_SECURITY,
                'File integrity baseline',
                'No file-integrity baseline has been established yet. Open the Files screen and establish a baseline once you trust the current state; future scans then report any change to application files.',
            );
        }

        if ([] === $result->changes) {
            return CheckResult::passed(
                $this->key(),
                CheckCategory::FILE_SECURITY,
                self::WEIGHT,
                'Application files match the integrity baseline',
                \sprintf('None of the baselined application files have changed since the baseline was established%s.',
                    null !== $result->baselineAt ? ' on '.date('d.m.Y', $result->baselineAt) : ''),
            );
        }

        $added = \count($result->changesOfType(FileChange::ADDED));
        $changed = \count($result->changesOfType(FileChange::CHANGED));
        $removed = \count($result->changesOfType(FileChange::REMOVED));

        return CheckResult::warning(
            $this->key(),
            CheckCategory::FILE_SECURITY,
            self::WEIGHT,
            $changed > 0 ? Severity::Medium : Severity::Low,
            \sprintf('%d application file(s) differ from the integrity baseline', \count($result->changes)),
            \sprintf('%d added, %d changed, %d removed since the baseline. If this matches a deployment or update you performed, update the baseline on the Files screen. If not, investigate before doing so.', $added, $changed, $removed),
            array_map(static fn (FileChange $c): string => strtoupper($c->type).': '.$c->path.(null !== $c->modifiedAt ? ' (mtime '.date('d.m.Y H:i', $c->modifiedAt).')' : ''), $result->changes),
            'Filesystem integrity',
            RemediationType::Manual,
        );
    }
}
