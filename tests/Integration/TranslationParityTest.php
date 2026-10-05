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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Integration;

use PHPUnit\Framework\TestCase;

/**
 * The whole backend translation tree must be identical in structure in EN and DE — a key that
 * exists in one language only is rendered as an empty string or a raw key in the other, which is
 * exactly how English leaks into the German backend. Every printf-style placeholder must also
 * survive the translation, or a sentence would silently drop a value.
 */
final class TranslationParityTest extends TestCase
{
    /**
     * @return array<string, string>
     */
    private function flat(string $locale): array
    {
        $backup = $GLOBALS['TL_LANG'] ?? null;
        $GLOBALS['TL_LANG'] = [];

        include __DIR__.'/../../contao/languages/'.$locale.'/default.php';
        $tree = $GLOBALS['TL_LANG']['MSC']['securitySuite'];

        if (null === $backup) {
            unset($GLOBALS['TL_LANG']);
        } else {
            $GLOBALS['TL_LANG'] = $backup;
        }

        $out = [];
        $walk = static function (array $node, string $prefix) use (&$walk, &$out): void {
            foreach ($node as $key => $value) {
                if (\is_array($value)) {
                    $walk($value, $prefix.$key.'.');
                } else {
                    $out[$prefix.$key] = (string) $value;
                }
            }
        };
        $walk($tree, '');

        return $out;
    }

    public function testEveryKeyExistsInBothLanguages(): void
    {
        $en = $this->flat('en');
        $de = $this->flat('de');

        self::assertSame([], array_values(array_diff(array_keys($en), array_keys($de))), 'keys missing in DE');
        self::assertSame([], array_values(array_diff(array_keys($de), array_keys($en))), 'keys missing in EN');
    }

    public function testEveryPlaceholderSurvivesTheTranslation(): void
    {
        $en = $this->flat('en');
        $de = $this->flat('de');
        $placeholders = static function (string $s): array {
            preg_match_all('/%(?:\d+\$)?[sd]/', $s, $m);
            $found = array_map(static fn (string $p): string => preg_replace('/^%\d+\$/', '%', $p) ?? $p, $m[0]);
            sort($found);

            return $found;
        };

        foreach ($en as $key => $english) {
            self::assertSame($placeholders($english), $placeholders($de[$key] ?? ''), 'placeholder mismatch in '.$key);
        }
    }

    public function testNoRemediationStringIsEmpty(): void
    {
        foreach (['en', 'de'] as $locale) {
            foreach ($this->flat($locale) as $key => $value) {
                if (str_starts_with($key, 'remediation.')) {
                    self::assertNotSame('', trim($value), $locale.': '.$key.' is empty');
                }
            }
        }
    }
}
