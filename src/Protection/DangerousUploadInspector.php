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

namespace Vtinnovations\ContaoSecuritySuite\Protection;

use Symfony\Component\HttpFoundation\File\UploadedFile;

/** Inspects only temporary upload metadata and a small prefix; never stores the rejected file. */
final class DangerousUploadInspector
{
    private const EXECUTABLE = ['php', 'phtml', 'pht', 'phar', 'php3', 'php4', 'php5', 'php7', 'php8', 'cgi', 'pl', 'py', 'jsp', 'asp', 'aspx'];
    private const IMAGE_EXTENSIONS = ['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'tif', 'tiff', 'svg'];

    public function inspect(UploadedFile $file): UploadAssessment
    {
        $name = basename($file->getClientOriginalName());
        $lower = strtolower($name);
        $parts = explode('.', $lower);
        $extensions = array_values(array_filter($parts));
        $last = (string) end($extensions);
        $previous = count($extensions) > 1 ? $extensions[count($extensions) - 2] : '';

        if (in_array($last, self::EXECUTABLE, true) || in_array($previous, self::EXECUTABLE, true)) {
            return new UploadAssessment(true, 'executable_extension', $name);
        }

        $mime = strtolower((string) $file->getClientMimeType());
        $bytes = '';
        if (is_file($file->getPathname())) {
            $handle = @fopen($file->getPathname(), 'rb');
            if (false !== $handle) {
                $bytes = (string) fread($handle, 4096);
                fclose($handle);
            }
        }
        if (preg_match('/(?:<\?php|<\?(?!xml)|#!\s*\/usr\/bin\/env\s+(?:php|python|perl)|phar:\/\/)/i', $bytes)) {
            return new UploadAssessment(true, 'executable_content', $name);
        }

        if (in_array($last, self::IMAGE_EXTENSIONS, true) && is_file($file->getPathname())) {
            $detectedMime = strtolower((string) $file->getMimeType());
            if ('' !== $detectedMime && !str_starts_with($detectedMime, 'image/')) {
                return new UploadAssessment(true, 'mime_extension_mismatch', $name);
            }
        }

        $isImage = str_starts_with($mime, 'image/');
        $looksText = '' !== $bytes && preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F]/', $bytes) === 0;
        if ($isImage && $looksText && preg_match('/(?:<\?php|<script|eval\s*\()/i', $bytes)) {
            return new UploadAssessment(true, 'mime_content_mismatch', $name);
        }

        return new UploadAssessment(false, '', $name);
    }

    /** @return list<UploadAssessment> */
    public function inspectAll(mixed $files): array
    {
        $out = [];
        $walk = function (mixed $value) use (&$walk, &$out): void {
            if ($value instanceof UploadedFile) {
                $out[] = $this->inspect($value);
            } elseif (is_array($value)) {
                foreach ($value as $child) { $walk($child); }
            }
        };
        $walk($files);

        return $out;
    }
}
