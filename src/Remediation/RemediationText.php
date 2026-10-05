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

namespace Vtinnovations\ContaoSecuritySuite\Remediation;

/**
 * Translated remediation copy for everything a handler, the coordinator or a
 * controller has to say (previews, change lists, summaries, failure messages,
 * guided instructions). The strings live in `MSC.securitySuite.remediation.text`
 * of the EN/DE language files — nothing user-visible is hard-coded in a handler.
 *
 * Inside Contao the current backend language is already loaded into $GLOBALS;
 * outside a request (console, cron, unit tests) the English file is read in
 * isolation. Parameters are positional (`%1$s`) so a translation may reorder them.
 */
final class RemediationText
{
    /** @var array<string, string>|null */
    private static ?array $english = null;

    /**
     * @param list<scalar|null> $params
     */
    public function t(string $key, array $params = []): string
    {
        $text = $GLOBALS['TL_LANG']['MSC']['securitySuite']['remediation']['text'][$key] ?? null;

        if (!\is_string($text)) {
            $text = self::english()[$key] ?? $key;
        }

        return [] === $params ? $text : vsprintf($text, array_map(static fn (mixed $p): string => (string) $p, $params));
    }

    public function has(string $key): bool
    {
        return isset($GLOBALS['TL_LANG']['MSC']['securitySuite']['remediation']['text'][$key]) || isset(self::english()[$key]);
    }

    /**
     * @return array<string, string>
     */
    private static function english(): array
    {
        if (null !== self::$english) {
            return self::$english;
        }

        $file = \dirname(__DIR__, 2).'/contao/languages/en/default.php';
        $backup = $GLOBALS['TL_LANG']['MSC']['securitySuite'] ?? null;
        $hadBackup = isset($GLOBALS['TL_LANG']['MSC']['securitySuite']);

        try {
            if (is_file($file)) {
                include $file;
            }

            $loaded = $GLOBALS['TL_LANG']['MSC']['securitySuite']['remediation']['text'] ?? [];
        } finally {
            if ($hadBackup) {
                $GLOBALS['TL_LANG']['MSC']['securitySuite'] = $backup;
            } else {
                unset($GLOBALS['TL_LANG']['MSC']['securitySuite']);
            }
        }

        return self::$english = \is_array($loaded) ? $loaded : [];
    }
}
