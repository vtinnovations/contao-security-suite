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

// Only rules created by the configured external provider are tracked here.
$GLOBALS['TL_DCA']['tl_secsuite_external_block'] = [
    'config' => ['sql' => ['keys' => ['id' => 'primary', 'provider,ip' => 'index', 'status,nextAttemptAt' => 'index']]],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'ip' => ['sql' => ['type' => 'string', 'length' => 45, 'notnull' => true]],
        'provider' => ['sql' => ['type' => 'string', 'length' => 32, 'notnull' => true]],
        'operation' => ['sql' => ['type' => 'string', 'length' => 16, 'notnull' => true]],
        'status' => ['sql' => ['type' => 'string', 'length' => 16, 'notnull' => true]],
        'externalId' => ['sql' => ['type' => 'string', 'length' => 128, 'notnull' => false]],
        'expiresAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
        'reason' => ['sql' => ['type' => 'string', 'length' => 255, 'notnull' => true]],
        'attempts' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'lastError' => ['sql' => ['type' => 'string', 'length' => 255, 'notnull' => false]],
        'nextAttemptAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'updatedAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
    ],
];
