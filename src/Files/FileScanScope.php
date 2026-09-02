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

/**
 * The bounded scope of the filesystem audit. It deliberately does NOT walk the
 * whole project: `vendor/`, `var/`, caches, generated assets and version-control
 * metadata are excluded, both because hashing them on every scan would be
 * enormously expensive and because they are not where a security-relevant file
 * would meaningfully show up.
 */
final class FileScanScope
{
    /** Hard cap on the number of files examined in a single scan. */
    public const MAX_FILES = 25000;

    /** Directory recursion depth cap (relative to each scanned root). */
    public const MAX_DEPTH = 12;

    /** Files larger than this are recorded but never hashed. */
    public const MAX_HASH_BYTES = 8 * 1024 * 1024;

    /** Directories scanned, relative to the project root. */
    private const ROOTS = ['public', 'web', 'files', 'config', 'templates', 'contao', 'app/config', 'system/config', 'system/modules'];

    /** Individual project-root files always included. */
    private const ROOT_FILES = ['composer.json', 'composer.lock', '.env', '.env.local', '.env.prod', '.htaccess', 'web.config'];

    /**
     * Project-relative path fragments that abort recursion into a directory.
     * Matched against the path relative to the project root — never the absolute
     * path — so a project installed under e.g. /var/www is not wholly excluded.
     */
    private const EXCLUDED_FRAGMENTS = [
        '/vendor/', '/var/', '/node_modules/', '/.git/', '/.svn/', '/.idea/', '/.vscode/',
        '/cache/', '/tmp/', '/assets/', '/bundles/', '/share/', '/system/tmp/',
        '/public/assets/', '/web/assets/', '/.contao/', '/contao-manager/',
    ];

    public function __construct(
        private readonly string $projectDir,
        private readonly ?\Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings $settings = null,
    ) {
    }

    public function projectDir(): string
    {
        return rtrim($this->projectDir, '/');
    }

    /**
     * Files larger than this are recorded but never hashed. Driven by the
     * Settings "maximum content-inspection size" (validated 64 KB – 64 MB),
     * falling back to the coded default.
     */
    public function maxHashBytes(): int
    {
        return $this->settings?->fileMaxInspectionBytes() ?? self::MAX_HASH_BYTES;
    }

    /**
     * Absolute paths of the directories to scan that actually exist. The
     * Settings "additional file scan paths" (already traversal-checked and
     * confined to the project) are appended.
     *
     * @return list<string>
     */
    public function directories(): array
    {
        $relatives = self::ROOTS;

        foreach ($this->settings?->fileExtraPaths() ?? [] as $extra) {
            $relatives[] = $extra;
        }

        $dirs = [];

        foreach (array_unique($relatives) as $relative) {
            $path = $this->projectDir().'/'.trim($relative, '/');

            if (is_dir($path) && !is_link($path)) {
                $dirs[] = $path;
            }
        }

        return $dirs;
    }

    /**
     * Absolute paths of the individual project-root files to include.
     *
     * @return list<string>
     */
    public function files(): array
    {
        $files = [];

        foreach (self::ROOT_FILES as $relative) {
            $path = $this->projectDir().'/'.$relative;

            if (is_file($path)) {
                $files[] = $path;
            }
        }

        return $files;
    }

    public function isExcluded(string $absolutePath): bool
    {
        $relative = $this->relative($absolutePath);

        // A path that is not under the project root (shouldn't happen) is scanned
        // as-is rather than excluded wholesale.
        $normalised = '/'.trim(str_replace('\\', '/', $relative), '/').'/';

        foreach (self::EXCLUDED_FRAGMENTS as $fragment) {
            if (str_contains($normalised, $fragment)) {
                return true;
            }
        }

        // Settings "excluded paths" — a project-relative prefix match.
        foreach ($this->settings?->fileExcludedPaths() ?? [] as $excluded) {
            $excluded = '/'.trim(str_replace('\\', '/', $excluded), '/');

            if ('/' !== $excluded && (str_starts_with($normalised, $excluded.'/') || rtrim($normalised, '/') === $excluded)) {
                return true;
            }
        }

        return false;
    }

    public function relative(string $absolutePath): string
    {
        $prefix = $this->projectDir().'/';

        return str_starts_with($absolutePath, $prefix) ? substr($absolutePath, \strlen($prefix)) : $absolutePath;
    }

    /**
     * Whether a project-relative path is inside a writable content / upload area
     * (where an executable script is suspicious).
     */
    public function isUploadArea(string $relative): bool
    {
        return str_starts_with($relative, 'files/')
            || str_starts_with($relative, 'public/files/')
            || str_starts_with($relative, 'web/files/')
            || str_contains($relative, '/share/');
    }

    /**
     * Whether a project-relative path is web-reachable (below the document root).
     */
    public function isPublic(string $relative): bool
    {
        return str_starts_with($relative, 'public/') || str_starts_with($relative, 'web/');
    }
}
