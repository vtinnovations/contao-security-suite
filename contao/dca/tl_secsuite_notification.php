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

// Deduplication state for meaningful administrator alerts.
$GLOBALS['TL_DCA']['tl_secsuite_notification'] = [
    'config' => ['sql' => ['keys' => ['id' => 'primary', 'alertKey' => 'unique']]],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'alertKey' => ['sql' => ['type' => 'string', 'length' => 190, 'default' => '', 'notnull' => true]],
        'lastSent' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'suppressed' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'lastSuppressed' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
    ],
];
