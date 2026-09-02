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
use Vtinnovations\ContaoSecuritySuite\Files\FileFinding;
use Vtinnovations\ContaoSecuritySuite\Files\FileSecurityScanner;

/**
 * World-writable files inside the scan scope — worst when the file is
 * application code or configuration. Hosting-aware: an ambiguous permission is
 * reported as "review recommended", not Critical.
 */
final class FilePermissionCheck implements SecurityCheck
{
    private const WEIGHT = 10;

    public function __construct(private readonly FileSecurityScanner $scanner)
    {
    }

    public function key(): string
    {
        return 'files.permissions';
    }

    public function category(): string
    {
        return CheckCategory::FILE_SECURITY;
    }

    public function run(): CheckResult
    {
        $scan = $this->scanner->scan();

        if ($scan->disabled) {
            return CheckResult::info($this->key(), CheckCategory::FILE_SECURITY, 'File security scanning is disabled',
                'The bounded filesystem scan is switched off in the Security Suite settings, so file permissions are not being audited.');
        }

        $findings = $scan->findingsOfKind(FileFinding::KIND_PERMISSION);

        if ([] === $findings) {
            return CheckResult::passed(
                $this->key(),
                CheckCategory::FILE_SECURITY,
                self::WEIGHT,
                'No world-writable files in the scan scope',
                'No files in the audited directories are writable by every local user.',
            );
        }

        $highSeverity = array_filter($findings, static fn (FileFinding $f): bool => Severity::High === $f->severity);

        return CheckResult::warning(
            $this->key(),
            CheckCategory::FILE_SECURITY,
            self::WEIGHT,
            [] !== $highSeverity ? Severity::Medium : Severity::Low,
            \sprintf('%d world-writable file(s) found', \count($findings)),
            'Tighten these permissions to 0644 for files and 0755 for directories unless your hosting genuinely requires group/other write access. Application code and configuration should never be world-writable.',
            array_map(static fn (FileFinding $f): string => $f->path.' — '.$f->detail, $findings),
            'Filesystem permissions',
            RemediationType::Manual,
        );
    }
}
