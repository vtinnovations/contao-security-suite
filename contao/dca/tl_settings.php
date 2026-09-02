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

use Contao\CoreBundle\DataContainer\PaletteManipulator;
use Vtinnovations\ContaoSecuritySuite\EventListener\LicencePanelListener;

/*
 * The Contao Security Suite Pro licence, added to Contao → Settings.
 *
 * This is the one administrator-facing surface for it: there is no field in the Security Suite's
 * own "Settings" tab, no second route and no other form that can change the stored record. The
 * field name is package-prefixed so several V&T packages can add their own section here without
 * colliding.
 *
 * The section itself is drawn by {@see LicencePanelListener}, which is wired through #[AsCallback]
 * rather than named here, so the rendering and its dependencies stay in the service container.
 *
 * The legend is prepended and shared: every V&T package adds its field to the same
 * "vtone_licence_legend" group — the same legend File Inspector and the other V&T.ONE products
 * use — so all licence sections sit together in one "V-T.ONE Licence management" fieldset at the
 * top of the Settings screen. `PaletteManipulator::addLegend()` / `addField()` are idempotent and
 * order-independent: whichever V&T package's DCA loads first registers the legend, the rest append
 * their own field after it, and nothing another package registered is moved, renamed or removed.
 */

// PaletteManipulator::addLegend() is a no-op when the legend already exists, so a sibling V&T
// package that registered it first is left untouched. addField() is only applied when the default
// palette exists (Contao's core tl_settings DCA loads before this one) and our field is not already
// in it — a defensive guard so a double load cannot produce
// "secsuite_license_panel,secsuite_license_panel" and a missing base palette never white-screens
// the backend.
$secsuiteDefaultPalette = (string) ($GLOBALS['TL_DCA']['tl_settings']['palettes']['default'] ?? '');

if ('' !== $secsuiteDefaultPalette && !str_contains($secsuiteDefaultPalette, LicencePanelListener::FIELD)) {
    PaletteManipulator::create()
        ->addLegend('vtone_licence_legend', null, PaletteManipulator::POSITION_PREPEND)
        ->addField(LicencePanelListener::FIELD, 'vtone_licence_legend', PaletteManipulator::POSITION_APPEND)
        ->applyToPalette('default', 'tl_settings');
}

unset($secsuiteDefaultPalette);

$GLOBALS['TL_DCA']['tl_settings']['fields'][LicencePanelListener::FIELD] = [
    'label' => &$GLOBALS['TL_LANG']['tl_settings'][LicencePanelListener::FIELD],
    // Rendered entirely by the callback; nothing is written to the local configuration, because the
    // authoritative state is the signed record under var/, not a value an editor can type.
    'eval'  => ['doNotSaveEmpty' => true, 'tl_class' => 'clr'],
];
