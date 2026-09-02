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

namespace Vtinnovations\ContaoSecuritySuite\Settings;

/**
 * Confines a configured filesystem path to the Contao project scope.
 *
 *  - `..` traversal is rejected;
 *  - absolute paths and anything resolving outside the project directory are
 *    rejected;
 *  - a symlink whose real target escapes the project is rejected;
 *  - the result is always a clean project-relative path.
 *
 * Used for the Settings "additional file scan paths" / "excluded paths" fields.
 */
final class PathSanitizer
{
    public function __construct(private readonly string $projectDir)
    {
    }

    /**
     * @return array{path: string|null, error: string|null}
     */
    public function sanitize(string $raw): array
    {
        $raw = trim($raw);

        if ('' === $raw) {
            return ['path' => null, 'error' => 'empty path'];
        }

        $normalised = str_replace('\\', '/', $raw);

        if (preg_match('#^([a-zA-Z]:)?/#', $normalised) || str_starts_with($normalised, '~')) {
            return ['path' => null, 'error' => 'absolute paths are not allowed: '.$raw];
        }

        $segments = [];
        foreach (explode('/', $normalised) as $segment) {
            if ('' === $segment || '.' === $segment) {
                continue;
            }

            if ('..' === $segment) {
                return ['path' => null, 'error' => 'path traversal ("..") is not allowed: '.$raw];
            }

            $segments[] = $segment;
        }

        if ([] === $segments) {
            return ['path' => null, 'error' => 'empty path'];
        }

        $relative = implode('/', $segments);
        $absolute = rtrim($this->projectDir, '/').'/'.$relative;

        // If the path exists, its real location must still be inside the project.
        if (file_exists($absolute)) {
            $real = realpath($absolute);
            $projectReal = realpath($this->projectDir) ?: rtrim($this->projectDir, '/');

            if (false === $real || (!str_starts_with($real, $projectReal.'/') && $real !== $projectReal)) {
                return ['path' => null, 'error' => 'path resolves outside the project (symlink?): '.$raw];
            }
        }

        return ['path' => $relative, 'error' => null];
    }

    /**
     * @param list<string> $paths
     *
     * @return array{paths: list<string>, errors: list<string>}
     */
    public function sanitizeAll(array $paths): array
    {
        $clean = [];
        $errors = [];

        foreach ($paths as $path) {
            $result = $this->sanitize((string) $path);

            if (null !== $result['path']) {
                $clean[] = $result['path'];
            } elseif (null !== $result['error']) {
                $errors[] = $result['error'];
            }
        }

        return ['paths' => array_values(array_unique($clean)), 'errors' => $errors];
    }
}
