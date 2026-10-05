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
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\EventListener\LicencePanelListener;

/**
 * Every licence string exists in both English and German — a German backend user must never fall
 * through to an English label.
 */
final class LicenceTranslationParityTest extends TestCase
{
    private const ROOT = __DIR__.'/../..';

    /**
     * @return array<string, mixed>
     */
    private function lang(string $locale): array
    {
        $GLOBALS['TL_LANG'] = [];
        require self::ROOT.'/contao/languages/'.$locale.'/default.php';
        require self::ROOT.'/contao/languages/'.$locale.'/tl_settings.php';
        $lang = $GLOBALS['TL_LANG'];
        unset($GLOBALS['TL_LANG']);

        return $lang;
    }

    public function testTheInSuiteLicenceBlockHasIdenticalKeysInBothLocales(): void
    {
        $en = $this->flatten($this->lang('en')['MSC']['securitySuite']['licence']);
        $de = $this->flatten($this->lang('de')['MSC']['securitySuite']['licence']);

        self::assertSame([], array_diff(array_keys($en), array_keys($de)), 'keys missing from German');
        self::assertSame([], array_diff(array_keys($de), array_keys($en)), 'keys missing from English');
        self::assertNotEmpty($en);
    }

    public function testEveryEntitlementStatusHasBothLabels(): void
    {
        $en = $this->lang('en')['MSC']['securitySuite']['licence']['status'];
        $de = $this->lang('de')['MSC']['securitySuite']['licence']['status'];

        foreach (['pro_active', 'trial_active', 'free_active', 'pro_expired_free', 'unlicensed', 'revoked', 'lease_expired', 'refresh_required', 'expired', 'not_started', 'domain_mismatch', 'no_domain', 'no_anchors', 'invalid'] as $key) {
            self::assertArrayHasKey($key, $en, $key.' (en)');
            self::assertArrayHasKey($key, $de, $key.' (de)');
            self::assertNotSame('', trim((string) $de[$key]));
        }

        // The statusKey() a Free installation reports must have a label.
        self::assertArrayHasKey((new EntitlementPolicy())->statusKey(), $en);
    }

    public function testLongerLicenceStringsAreActuallyTranslatedNotEchoed(): void
    {
        $en = $this->flatten($this->lang('en')['MSC']['securitySuite']['licence']);
        $de = $this->flatten($this->lang('de')['MSC']['securitySuite']['licence']);

        $echoed = [];

        foreach ($en as $key => $value) {
            if (!\is_string($value) || \strlen($value) <= 15 || ($de[$key] ?? null) !== $value) {
                continue;
            }

            // A value that is only the product name / a brand string is legitimately identical.
            $withoutBrand = trim(str_replace(['Contao Security Suite Pro', 'Contao Security Suite', 'V-T.ONE', 'Pro'], '', $value));

            if ('' !== $withoutBrand) {
                $echoed[] = $key;
            }
        }

        self::assertSame([], $echoed, 'left in English: '.implode(', ', $echoed));
    }

    public function testTheContaoSettingsFieldLabelsExistInBothLocales(): void
    {
        foreach (['en', 'de'] as $locale) {
            $lang = $this->lang($locale)['tl_settings'];

            self::assertArrayHasKey('vtone_licence_legend', $lang, $locale);
            self::assertIsArray($lang[LicencePanelListener::FIELD] ?? null, $locale.' field label');
            self::assertCount(2, $lang[LicencePanelListener::FIELD], $locale.' needs [label, help]');
            self::assertNotSame('', trim((string) $lang[LicencePanelListener::FIELD][1]));

            // The state / message strings the panel renders.
            foreach (['secsuite_lic_btn_activate', 'secsuite_lic_btn_refresh', 'secsuite_lic_btn_remove', 'secsuite_lic_state_paid', 'secsuite_lic_state_none', 'secsuite_lic_msg_denied'] as $key) {
                self::assertArrayHasKey($key, $lang, $locale.' / '.$key);
                self::assertNotSame('', trim((string) $lang[$key]));
            }
        }
    }

    public function testTheGermanPanelButtonsAreGerman(): void
    {
        $de = $this->lang('de')['tl_settings'];

        // File Inspector left these in English; the Security Suite must not.
        self::assertNotSame('Verify and Activate Licence', $de['secsuite_lic_btn_activate']);
        self::assertNotSame('Update Licence', $de['secsuite_lic_btn_refresh']);
        self::assertNotSame('Remove Licence', $de['secsuite_lic_btn_remove']);
    }

    /**
     * @param array<string, mixed> $tree
     *
     * @return array<string, mixed>
     */
    private function flatten(array $tree, string $prefix = ''): array
    {
        $flat = [];

        foreach ($tree as $key => $value) {
            $path = '' === $prefix ? (string) $key : $prefix.'.'.$key;

            if (\is_array($value)) {
                $flat += $this->flatten($value, $path);
            } else {
                $flat[$path] = $value;
            }
        }

        return $flat;
    }
}
