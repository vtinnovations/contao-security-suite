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
 * Sensitive files (environment files, private keys, database dumps, backups,
 * VCS metadata, the Composer manifest) that sit below the document root. Where
 * the audit could reach the site, it also records whether each file is actually
 * downloadable over HTTP — a confirmed reachable secret is Critical.
 */
final class SensitiveFileExposureCheck implements SecurityCheck
{
    private const WEIGHT = 18;

    public function __construct(private readonly FileSecurityScanner $scanner)
    {
    }

    public function key(): string
    {
        return 'files.sensitive_exposure';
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
                'The bounded filesystem scan is switched off in the Security Suite settings, so sensitive-file exposure is not being assessed. This is not the same as "no exposed files".');
        }

        $findings = $scan->findingsOfKind(FileFinding::KIND_SENSITIVE);

        if ([] === $findings) {
            return CheckResult::passed(
                $this->key(),
                CheckCategory::FILE_SECURITY,
                self::WEIGHT,
                'No sensitive files exposed below the document root',
                'The bounded filesystem scan found no environment files, private keys, dumps, backups or VCS metadata inside the public web path.',
            );
        }

        $confirmed = array_filter($findings, static fn (FileFinding $f): bool => true === $f->httpAccessible);
        $severity = [] !== $confirmed ? Severity::Critical : Severity::High;
        $evidence = array_map(static function (FileFinding $f): string {
            $state = match ($f->httpAccessible) {
                true => 'HTTP-accessible',
                false => 'exists (not HTTP-accessible in this check)',
                default => 'exists',
            };

            return \sprintf('%s — %s [%s]', $f->path, $f->detail, $state);
        }, $findings);

        return CheckResult::failed(
            $this->key(),
            CheckCategory::FILE_SECURITY,
            self::WEIGHT,
            $severity,
            \sprintf('%d sensitive file(s) are present below the document root', \count($findings)),
            'Move these files out of the web root (or block them at the web-server level). '
            .([] !== $confirmed ? 'At least one is confirmed downloadable over HTTP — rotate any exposed secret now.' : 'Even if not currently reachable, a misconfiguration could expose them.'),
            $evidence,
            'Filesystem (public path)',
            RemediationType::Manual,
        );
    }
}
