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
 * Walks the bounded {@see FileScanScope} and returns a {@see ScannedFile} for
 * every regular file found. Safe by construction:
 *
 *  - symlinks are never followed (no loops, no escaping the scope);
 *  - a hard file count and recursion depth cap;
 *  - large files are recorded but not hashed;
 *  - a single unreadable file or permission-denied directory is skipped, never
 *    fatal.
 */
final class FilesystemScanner
{
    public function __construct(
        private readonly FileScanScope $scope,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * @return array{files: list<ScannedFile>, truncated: bool, skipped: int}
     */
    public function scan(): array
    {
        $files = [];
        $skipped = 0;
        $truncated = false;

        foreach ($this->scope->files() as $path) {
            $file = $this->examine($path);
            if (null !== $file) {
                $files[] = $file;
            } else {
                ++$skipped;
            }
        }

        foreach ($this->scope->directories() as $directory) {
            $this->walk($directory, 0, $files, $skipped, $truncated);

            if ($truncated) {
                break;
            }
        }

        return ['files' => $files, 'truncated' => $truncated, 'skipped' => $skipped];
    }

    /**
     * @param list<ScannedFile> $files
     */
    private function walk(string $directory, int $depth, array &$files, int &$skipped, bool &$truncated): void
    {
        if ($truncated || $depth > FileScanScope::MAX_DEPTH || is_link($directory)) {
            return;
        }

        try {
            $iterator = new \FilesystemIterator($directory, \FilesystemIterator::SKIP_DOTS | \FilesystemIterator::CURRENT_AS_FILEINFO);
        } catch (\Throwable $e) {
            $this->logger?->info('Security Suite file scan could not open a directory.', ['dir' => $directory, 'message' => $e->getMessage()]);
            ++$skipped;

            return;
        }

        foreach ($iterator as $item) {
            /** @var \SplFileInfo $item */
            $path = $item->getPathname();

            if ($this->scope->isExcluded($path)) {
                continue;
            }

            if (\count($files) >= FileScanScope::MAX_FILES) {
                $truncated = true;

                return;
            }

            try {
                if ($item->isLink()) {
                    continue;
                }

                if ($item->isDir()) {
                    $this->walk($path, $depth + 1, $files, $skipped, $truncated);

                    if ($truncated) {
                        return;
                    }

                    continue;
                }

                if ($item->isFile()) {
                    $file = $this->examine($path);
                    if (null !== $file) {
                        $files[] = $file;
                    } else {
                        ++$skipped;
                    }
                }
            } catch (\Throwable $e) {
                $this->logger?->info('Security Suite file scan skipped an entry.', ['path' => $path, 'message' => $e->getMessage()]);
                ++$skipped;
            }
        }
    }

    private function examine(string $path): ?ScannedFile
    {
        try {
            $stat = @stat($path);

            if (false === $stat) {
                return null;
            }

            $relative = $this->scope->relative($path);
            $size = (int) $stat['size'];
            $perms = $stat['mode'] & 0o7777;
            $readable = is_readable($path);

            $hash = null;
            if ($readable && $size <= $this->scope->maxHashBytes()) {
                $computed = @hash_file('sha256', $path);
                $hash = false === $computed ? null : $computed;
            }

            return new ScannedFile(
                path: $relative,
                size: $size,
                modifiedAt: (int) $stat['mtime'],
                permissions: $perms,
                hash: $hash,
                executable: 0 !== ($perms & 0o111),
                readable: $readable,
                public: $this->scope->isPublic($relative),
                uploadArea: $this->scope->isUploadArea($relative),
            );
        } catch (\Throwable $e) {
            $this->logger?->info('Security Suite file scan could not examine a file.', ['path' => $path, 'message' => $e->getMessage()]);

            return null;
        }
    }
}
