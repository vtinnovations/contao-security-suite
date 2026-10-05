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

/** Central, extensible signatures for paths with no normal Contao purpose. */
final class ProbeSignatureCatalog
{
    /** @var array<string,string>|null */
    private static ?array $signatures = null;

    public function match(string $path): ?string
    {
        $path = strtolower(rawurldecode(parse_url($path, PHP_URL_PATH) ?: $path));
        $path = '/'.ltrim($path, '/');

        foreach ($this->signatures() as $signature => $pattern) {
            if (preg_match($pattern, $path)) {
                return $signature;
            }
        }

        return null;
    }

    /** @return array<string,string> */
    public function signatures(): array
    {
        return self::$signatures ??= [
            'dotenv' => '~(?:^|/)(?:\.env|\.env\.[^/]+)(?:$|/)~',
            'git' => '~(?:^|/)\.git(?:/|$)~',
            'wordpress_login' => '~/(?:wp-login\.php|wp-admin)(?:/|$)~',
            'xmlrpc' => '~/xmlrpc\.php$~',
            'phpmyadmin' => '~/(?:phpmyadmin|phpmyadmin[0-9]*|pma)(?:/|$)~',
            'database_dump' => '~/(?:[^/]+\.(?:sql|sql\.gz|dump|sqlite|db))(?:$|/)~',
            'backup_archive' => '~/(?:[^/]+\.(?:bak|backup|old|orig|save|swp|zip|tar|tar\.gz|tgz|7z))(?:$|/)~',
            'shell' => '~/(?:cmd|shell|c99|r57|upload|filemanager)\.(?:php|phtml|phar|php[0-9]+)$~',
            'composer' => '~/(?:composer\.json|composer\.lock)$~',
            'editor_backup' => '~/(?:[^/]+\~|\.[^/]+\.swp|(?:#|\.).*(?:#|\.))$~',
            'config_backup' => '~/(?:config|parameters|localconfig|database)(?:\.[^/]+)?\.(?:php|yml|yaml|ini|dist|bak|old)$~',
        ];
    }
}
