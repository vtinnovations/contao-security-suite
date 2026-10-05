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

// One application-level emergency backend-lockdown state; it never changes a server firewall.
$GLOBALS['TL_DCA']['tl_secsuite_lockdown'] = [
    'config' => ['sql' => ['keys' => ['id' => 'primary']]],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'active' => ['sql' => ['type' => 'boolean', 'default' => false, 'notnull' => true]],
        'enabledAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'expiresAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
        'actor' => ['sql' => ['type' => 'string', 'length' => 64, 'notnull' => false]],
    ],
];
