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

/*
 * Labels for the Contao Security Suite licence section in Contao → Settings.
 *
 * The legend is shared with every other V&T.ONE package on this screen. The field label below,
 * shown as this section's own heading, is what tells it apart from its siblings. The keys mirror
 * the established V&T.ONE licence UI so both products read as one system.
 */

$GLOBALS['TL_LANG']['tl_settings']['vtone_licence_legend']    = 'V-T.ONE Licence management';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_license_panel']  = [
    'Contao Security Suite',
    'Activate, update or remove the Contao Security Suite Pro licence for this installation. A valid licence unlocks the Pro edition for the licensed domain; without one the Security Suite runs as Free (the Security Dashboard and its analysis stay available).',
];

$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_key_stored']       = 'Key';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_package']          = 'Package';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_package_free']     = 'Free';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_package_pro']      = 'Pro';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_package_demo']     = 'Demo';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_from']             = 'Valid from';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_expires']          = 'Valid until';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_verified']         = 'Last verified';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_key_input']        = 'Licence key';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_key_placeholder']  = 'XXXXX-XXXXX-XXXXX-XXXXX';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_lifetime']         = 'unlimited';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_never']            = 'never';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_no_domain']        = 'No domain is configured on any root page, so no licence can be activated. Set the domain on the root page first.';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_confirm_remove']   = 'Remove the licence from this installation? Contao Security Suite will lock its Pro features until a new licence is activated. No findings, events or configuration are deleted.';

$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_btn_activate'] = 'Verify and Activate Licence';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_btn_refresh']  = 'Update Licence';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_btn_remove']   = 'Remove Licence';

$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_state_paid']             = 'Pro licence active';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_state_free']             = 'Free licence active';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_state_expired_fallback'] = 'Pro licence expired — Free features active';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_state_none']             = 'No active licence';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_state_revoked']          = 'Pro licence withdrawn for this installation';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_state_lease']            = 'Licence must be re-verified — choose "Update Licence"';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_state_refresh']          = 'Update required — choose "Update Licence"';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_state_expired']          = 'Licence expired';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_state_domain']           = 'Licence is not bound to a domain configured here';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_state_no_domain']        = 'No domain is configured for this installation';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_state_no_anchors']       = 'This build cannot verify licences';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_state_invalid']          = 'No valid licence';

$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_msg_paid']         = 'Pro licence active. All Security Suite features are unlocked.';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_msg_free']         = 'Free licence active. Upgrade to Pro for the full Security Suite.';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_msg_no_key']       = 'Enter your licence key to activate Contao Security Suite Pro.';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_msg_no_domain']    = 'No domain is configured for this installation. Set the domain on your root page in the site structure, then try again.';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_msg_no_anchors']   = 'This build cannot verify licences. Please reinstall the package from an official release.';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_msg_unavailable']  = 'The licence service could not be reached. Your installed licence stays active.';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_msg_rejected']     = 'The licence package could not be verified for this installation and was discarded. Your installed licence is unchanged.';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_msg_store_failed'] = 'The licence was verified but could not be saved. Check that var/contao_security_suite/ is writable.';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_msg_removed']      = 'Licence removed from this installation. Contao Security Suite is now running as Free.';
$GLOBALS['TL_LANG']['tl_settings']['secsuite_lic_msg_denied']       = 'This licence key was refused. Check the key and the domains it is bound to at v-t.one.';
