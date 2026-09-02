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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Backend;

use Contao\CoreBundle\DataContainer\PaletteManipulator;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\EventListener\LicencePanelListener;

/**
 * The licence field belongs in Contao → Settings, under the shared V-T.ONE legend
 * `vtone_licence_legend` — the same legend File Inspector and the other V-T.ONE products use, via
 * the same `PaletteManipulator` mechanism. This must append cleanly whatever the install order and
 * never disturb another product that registered the legend or a field first.
 */
final class LicenceSettingsDcaTest extends TestCase
{
    private const DCA = __DIR__.'/../../contao/dca/tl_settings.php';
    private const LEGEND = 'vtone_licence_legend';

    protected function setUp(): void
    {
        $GLOBALS['TL_DCA'] = [];
        $GLOBALS['TL_LANG'] = [];
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['TL_DCA'], $GLOBALS['TL_LANG']);
    }

    private function load(string $defaultPalette): string
    {
        $GLOBALS['TL_DCA']['tl_settings']['palettes']['default'] = $defaultPalette;
        include self::DCA;

        return (string) $GLOBALS['TL_DCA']['tl_settings']['palettes']['default'];
    }

    /** Mimics another V-T.ONE product's DCA registering its field into the shared legend first. */
    private function otherProductRegistersFirst(): void
    {
        $GLOBALS['TL_DCA']['tl_settings']['palettes']['default'] = '{title_legend},adminEmail;{global_legend},dateFormat';

        PaletteManipulator::create()
            ->addLegend(self::LEGEND, null, PaletteManipulator::POSITION_PREPEND)
            ->addField('fi_license_panel', self::LEGEND, PaletteManipulator::POSITION_APPEND)
            ->applyToPalette('default', 'tl_settings');

        $GLOBALS['TL_DCA']['tl_settings']['fields']['fi_license_panel'] = ['eval' => ['doNotSaveEmpty' => true, 'tl_class' => 'clr']];
    }

    public function testItRegistersTheSharedLegendAndItsFieldWhenAlone(): void
    {
        $palette = $this->load('{title_legend},adminEmail;{global_legend},dateFormat');

        self::assertStringContainsString('{'.self::LEGEND.'}', $palette);
        self::assertStringContainsString(LicencePanelListener::FIELD, $palette);
        // Contao's own sections are untouched.
        self::assertStringContainsString('{title_legend},adminEmail', $palette);
        self::assertStringContainsString('dateFormat', $palette);
    }

    public function testItReusesALegendAnotherVtOneProductAlreadyRegistered(): void
    {
        $this->otherProductRegistersFirst();
        include self::DCA;
        $palette = (string) $GLOBALS['TL_DCA']['tl_settings']['palettes']['default'];

        // Exactly one shared legend token.
        self::assertSame(1, substr_count($palette, '{'.self::LEGEND.'}'));
        // Both product fields live in the shared section.
        self::assertStringContainsString('fi_license_panel', $palette);
        self::assertStringContainsString(LicencePanelListener::FIELD, $palette);
        // The other product's field definition is untouched.
        self::assertSame(
            ['eval' => ['doNotSaveEmpty' => true, 'tl_class' => 'clr']],
            $GLOBALS['TL_DCA']['tl_settings']['fields']['fi_license_panel'],
        );
    }

    public function testItIsIdempotentAcrossRepeatedLoads(): void
    {
        $GLOBALS['TL_DCA']['tl_settings']['palettes']['default'] = '{title_legend},adminEmail';
        include self::DCA;
        include self::DCA;
        $palette = (string) $GLOBALS['TL_DCA']['tl_settings']['palettes']['default'];

        self::assertSame(1, substr_count($palette, '{'.self::LEGEND.'}'));
        self::assertSame(1, substr_count($palette, LicencePanelListener::FIELD));
    }

    public function testALaterVtOneFieldStillAppendsAfterOurs(): void
    {
        // Security Suite loads first...
        $GLOBALS['TL_DCA']['tl_settings']['palettes']['default'] = '{title_legend},adminEmail';
        include self::DCA;

        // ...then another product appends its own field to the same legend.
        PaletteManipulator::create()
            ->addLegend(self::LEGEND, null, PaletteManipulator::POSITION_PREPEND)
            ->addField('other_vtone_panel', self::LEGEND, PaletteManipulator::POSITION_APPEND)
            ->applyToPalette('default', 'tl_settings');

        $palette = (string) $GLOBALS['TL_DCA']['tl_settings']['palettes']['default'];

        self::assertSame(1, substr_count($palette, '{'.self::LEGEND.'}'));
        self::assertStringContainsString(LicencePanelListener::FIELD, $palette);
        self::assertStringContainsString('other_vtone_panel', $palette);
        self::assertLessThan(
            strpos($palette, 'other_vtone_panel'),
            strpos($palette, LicencePanelListener::FIELD),
            'Our field keeps its position; the later one is appended after it.',
        );
    }

    public function testItRegistersTheFieldDefinitionRenderedByTheCallback(): void
    {
        $this->load('{title_legend},adminEmail');

        $field = $GLOBALS['TL_DCA']['tl_settings']['fields'][LicencePanelListener::FIELD];

        self::assertTrue($field['eval']['doNotSaveEmpty']);
        self::assertSame('clr', $field['eval']['tl_class']);
        self::assertArrayNotHasKey('inputType', $field, 'The panel is drawn entirely by the input_field callback.');
    }

    public function testTheFieldIsNotRegisteredInAnySecuritySuiteSettingsScreen(): void
    {
        // The Security Suite's own Settings module is driven by SettingSchema, not tl_settings, and
        // must never carry a licence key input.
        $schema = (string) file_get_contents(__DIR__.'/../../src/Settings/SettingSchema.php');

        self::assertStringNotContainsString(LicencePanelListener::FIELD, $schema);
        self::assertStringNotContainsString('license_panel', $schema);
        self::assertStringNotContainsString('licence key', strtolower($schema));
        self::assertStringNotContainsString('lizenzschlüssel', strtolower($schema));
    }
}
