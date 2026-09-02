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
 * Classifies a scanned file for the integrity baseline: `application` files
 * (bundle source, config, templates, manifests) are the ones a change is most
 * interesting for; `content` is user uploads; `other` is everything else.
 */
final class FileClassifier
{
    public const APPLICATION = 'application';
    public const CONTENT = 'content';
    public const MANIFEST = 'manifest';
    public const OTHER = 'other';

    public function classify(ScannedFile $file): string
    {
        $path = $file->path;
        $base = $file->basename();

        if (\in_array($base, ['composer.json', 'composer.lock'], true) || str_starts_with($base, '.env')) {
            return self::MANIFEST;
        }

        if (str_starts_with($path, 'config/') || str_starts_with($path, 'app/config/') || str_starts_with($path, 'system/config/')) {
            return self::APPLICATION;
        }

        if (str_starts_with($path, 'templates/') || 'php' === $file->extension() || 'twig' === $file->extension() || 'html5' === $file->extension()) {
            return self::APPLICATION;
        }

        if ($file->uploadArea) {
            return self::CONTENT;
        }

        return self::OTHER;
    }

    /**
     * Whether a file should be part of the integrity baseline at all. User
     * content and generated / cache-like files are excluded so a routine upload
     * never shows up as an integrity alert.
     */
    public function belongsInBaseline(ScannedFile $file): bool
    {
        if (null === $file->hash) {
            return false;
        }

        $classification = $this->classify($file);

        if (self::CONTENT === $classification || self::OTHER === $classification) {
            return false;
        }

        foreach (['/cache/', '/.cache/', '/logs/', '/log/'] as $fragment) {
            if (str_contains('/'.$file->path, $fragment)) {
                return false;
            }
        }

        return true;
    }
}
