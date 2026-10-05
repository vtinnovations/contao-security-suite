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

// Short-lived per-source/action counters used by selected frontend endpoints.
$GLOBALS['TL_DCA']['tl_secsuite_request_window'] = [
    'config' => ['sql' => ['keys' => ['id' => 'primary', 'ip,action,windowStart' => 'unique', 'lastSeen' => 'index']]],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'ip' => ['sql' => ['type' => 'string', 'length' => 45, 'default' => '', 'notnull' => true]],
        'action' => ['sql' => ['type' => 'string', 'length' => 32, 'default' => '', 'notnull' => true]],
        'windowStart' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'hits' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'lastSeen' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
    ],
];
