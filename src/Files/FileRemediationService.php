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

namespace Vtinnovations\ContaoSecuritySuite\Files;

use Psr\Log\LoggerInterface;

/**
 * The safe, bounded remediation of a sensitive file the audit found below the
 * document root (#4 – #8).
 *
 * Two operations:
 *
 *   quarantine()  moves the file into an application-controlled area that is NOT
 *                 web-reachable (`var/contao_security_suite/quarantine/`), keeps
 *                 a manifest of where it came from, and can be undone with
 *                 restore(). This is the safe default and the only one the bulk
 *                 "Fix all" ever performs.
 *   delete()      permanently removes the file. Destructive, never bulk, only
 *                 from an explicit per-file confirmation.
 *
 * Every path a caller supplies is re-validated here against the live filesystem
 * (#6, #32): it must be a real regular file, inside `public/` or `web/` under the
 * project root, not a symlink, not one of a small set of files the application
 * genuinely needs. A path that fails any check is refused — the service never
 * touches anything the scan did not surface and re-confirm.
 */
final class FileRemediationService
{
    /** Relative to the project root — outside every document root, never served. */
    public const QUARANTINE_DIR = 'var/contao_security_suite/quarantine';

    /**
     * Files that may sit in a public directory legitimately and that the site
     * needs there. A sensitive-file pattern should never match these, but this
     * is the defence-in-depth stop (#6).
     */
    private const PROTECTED_BASENAMES = [
        'index.php', 'index.html', 'app.php', 'app_dev.php', 'preview.php', 'install.php',
        '.htaccess', 'web.config', '.user.ini', 'favicon.ico', 'robots.txt', 'sitemap.xml',
    ];

    public function __construct(
        private readonly string $projectDir,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * Whether this project-relative path is a sensitive artefact the Suite may
     * safely move or delete. Callers pass paths that the current scan flagged as
     * {@see FileFinding::KIND_SENSITIVE}; this adds the filesystem safety checks.
     */
    public function isRemediable(string $relPath): bool
    {
        return null !== $this->resolveSafe($relPath);
    }

    /**
     * Move the file into the quarantine area. Returns the manifest entry
     * (original + stored name) the caller persists for a later restore().
     *
     * @return array{original: string, stored: string}
     *
     * @throws FileRemediationException
     */
    public function quarantine(string $relPath, string $actor): array
    {
        $abs = $this->resolveSafe($relPath) ?? throw new FileRemediationException(\sprintf('"%s" is not a file the Security Suite may move.', $relPath));

        $dir = $this->quarantineDir();

        if (!is_dir($dir) && !@mkdir($dir, 0775, true) && !is_dir($dir)) {
            throw new FileRemediationException('The quarantine directory could not be created. Check that var/ is writable, or delete the file instead.');
        }

        if (!is_writable($dir)) {
            throw new FileRemediationException('The quarantine directory is not writable. Check the permissions on var/, or delete the file instead.');
        }

        $stored = $this->storedName($relPath);
        $target = $dir.'/'.$stored;

        $size = (int) @filesize($abs);
        $hash = @hash_file('sha256', $abs) ?: null;

        // Manifest first, so a partially-moved file is still traceable.
        @file_put_contents($target.'.json', json_encode([
            'original' => $relPath,
            'quarantinedAt' => time(),
            'actor' => $actor,
            'size' => $size,
            'sha256' => $hash,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

        if (!@rename($abs, $target)) {
            if (!@copy($abs, $target) || !@unlink($abs)) {
                @unlink($target);
                @unlink($target.'.json');

                throw new FileRemediationException('The file could not be moved out of the web root.');
            }
        }

        if (file_exists($abs)) {
            throw new FileRemediationException('The file is still present at its original location after the move.');
        }

        $this->logger?->info('Security Suite quarantined an exposed file.', ['original' => $relPath, 'stored' => $stored, 'actor' => $actor]);

        return ['original' => $relPath, 'stored' => $stored];
    }

    /**
     * Permanently delete the file. Destructive and irreversible.
     *
     * @throws FileRemediationException
     */
    public function delete(string $relPath, string $actor): void
    {
        $abs = $this->resolveSafe($relPath) ?? throw new FileRemediationException(\sprintf('"%s" is not a file the Security Suite may delete.', $relPath));

        if (!@unlink($abs) || file_exists($abs)) {
            throw new FileRemediationException('The file could not be deleted. Check the filesystem permissions.');
        }

        $this->logger?->notice('Security Suite deleted an exposed file.', ['path' => $relPath, 'actor' => $actor]);
    }

    /**
     * Move a quarantined file back to where it came from. Used by the
     * remediation rollback. Never overwrites an existing file.
     *
     * @throws FileRemediationException
     */
    public function restore(string $storedName, string $originalRelPath, string $actor): void
    {
        $source = $this->quarantineDir().'/'.basename($storedName);
        $sourceReal = realpath($source);

        if (false === $sourceReal || !is_file($sourceReal) || !str_starts_with($sourceReal, $this->quarantineDir().'/')) {
            throw new FileRemediationException('The quarantined file is no longer available to restore.');
        }

        if (!$this->isSafeRelPath($originalRelPath)) {
            throw new FileRemediationException('The original path is not valid.');
        }

        $dest = $this->projectRoot().'/'.$originalRelPath;

        if (file_exists($dest)) {
            throw new FileRemediationException('A file already exists at the original location — restore was skipped.');
        }

        $destDir = \dirname($dest);

        if (!is_dir($destDir) && !@mkdir($destDir, 0775, true) && !is_dir($destDir)) {
            throw new FileRemediationException('The original directory could not be recreated.');
        }

        if (!@rename($sourceReal, $dest)) {
            throw new FileRemediationException('The file could not be moved back.');
        }

        @unlink($source.'.json');

        $this->logger?->info('Security Suite restored a quarantined file.', ['path' => $originalRelPath, 'actor' => $actor]);
    }

    public function quarantineDir(): string
    {
        return $this->projectRoot().'/'.self::QUARANTINE_DIR;
    }

    /**
     * The absolute path of the file, if it passes every safety check; null
     * otherwise. This is the single gate for both operations.
     */
    private function resolveSafe(string $relPath): ?string
    {
        if (!$this->isSafeRelPath($relPath)) {
            return null;
        }

        // Only files below a document root are in scope for this remediation.
        if (!str_starts_with($relPath, 'public/') && !str_starts_with($relPath, 'web/')) {
            return null;
        }

        if (\in_array(strtolower(basename($relPath)), self::PROTECTED_BASENAMES, true)) {
            return null;
        }

        $abs = $this->projectRoot().'/'.$relPath;

        if (is_link($abs)) {
            return null;
        }

        $real = realpath($abs);

        if (false === $real || !is_file($real)) {
            return null;
        }

        // The resolved target must still be inside the project root (no symlink
        // component escaping the scope).
        if (!str_starts_with($real, $this->projectRoot().'/')) {
            return null;
        }

        return $real;
    }

    private function isSafeRelPath(string $relPath): bool
    {
        if ('' === $relPath || \strlen($relPath) > 1024) {
            return false;
        }

        if (str_contains($relPath, "\0") || str_contains($relPath, '\\')) {
            return false;
        }

        if (str_starts_with($relPath, '/') || preg_match('#(^|/)\.\.(/|$)#', $relPath)) {
            return false;
        }

        return true;
    }

    private function storedName(string $relPath): string
    {
        $safe = preg_replace('/[^A-Za-z0-9._-]/', '_', $relPath) ?? 'file';
        $name = date('Ymd-His').'-'.bin2hex(random_bytes(3)).'__'.$safe;

        $dir = $this->quarantineDir();
        $candidate = $name;
        $n = 1;

        while (file_exists($dir.'/'.$candidate)) {
            $candidate = $name.'-'.(++$n);
        }

        return $candidate;
    }

    private function projectRoot(): string
    {
        $real = realpath($this->projectDir);

        return rtrim(str_replace('\\', '/', false !== $real ? $real : $this->projectDir), '/');
    }
}
