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
 * Suspicious files in writable upload / content areas: server-executable
 * scripts, double file extensions (image.jpg.php), unexpected .htaccess files,
 * hidden executables, and image files whose first bytes contain PHP. Cautious
 * wording — "suspicious", "review recommended", never "malware".
 */
final class SuspiciousFileCheck implements SecurityCheck
{
    private const WEIGHT = 15;

    public function __construct(private readonly FileSecurityScanner $scanner)
    {
    }

    public function key(): string
    {
        return 'files.suspicious';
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
                'The bounded filesystem scan is switched off in the Security Suite settings, so upload areas are not being inspected.');
        }

        $findings = array_merge(
            $result->findingsOfKind(FileFinding::KIND_SUSPICIOUS),
            $result->findingsOfKind(FileFinding::KIND_MIME_MISMATCH),
        );

        if ([] === $findings) {
            return CheckResult::passed(
                $this->key(),
                CheckCategory::FILE_SECURITY,
                self::WEIGHT,
                'No suspicious files in upload areas',
                'The scan found no executable scripts, double-extension files or disguised uploads in the writable content directories.',
            );
        }

        $highest = Severity::Low;
        foreach ($findings as $f) {
            if ($f->severity->rank() > $highest->rank()) {
                $highest = $f->severity;
            }
        }

        return CheckResult::warning(
            $this->key(),
            CheckCategory::FILE_SECURITY,
            self::WEIGHT,
            $highest,
            \sprintf('%d suspicious file(s) found in upload / content areas', \count($findings)),
            'Review each file below. If you did not put it there deliberately, remove it and check how it was created. Ensure your web server never executes scripts inside the files/ directory.',
            array_map(static fn (FileFinding $f): string => $f->path.' — '.$f->detail, $findings),
            'Filesystem (upload areas)',
            RemediationType::Manual,
        );
    }
}
