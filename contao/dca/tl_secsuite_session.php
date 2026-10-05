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

// Bounded backend-session security metadata. Raw session IDs, cookies and tokens are never stored.
$GLOBALS['TL_DCA']['tl_secsuite_session'] = [
    'config' => ['sql' => ['keys' => ['id' => 'primary', 'sessionHash' => 'unique', 'userId,lastActivityAt' => 'index']]],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'userId' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'username' => ['sql' => ['type' => 'string', 'length' => 128, 'default' => '', 'notnull' => true]],
        'sessionHash' => ['sql' => ['type' => 'string', 'length' => 64, 'default' => '', 'notnull' => true]],
        'ip' => ['sql' => ['type' => 'string', 'length' => 45, 'default' => '', 'notnull' => true]],
        'loginAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'lastActivityAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'userAgentHash' => ['sql' => ['type' => 'string', 'length' => 64, 'default' => '', 'notnull' => true]],
        'challengeRequired' => ['sql' => ['type' => 'boolean', 'default' => false, 'notnull' => true]],
        'challengePassed' => ['sql' => ['type' => 'boolean', 'default' => false, 'notnull' => true]],
        'suspicious' => ['sql' => ['type' => 'boolean', 'default' => false, 'notnull' => true]],
        'riskScore' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'active' => ['sql' => ['type' => 'boolean', 'default' => true, 'notnull' => true]],
        'terminatedAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
        'terminatedBy' => ['sql' => ['type' => 'string', 'length' => 64, 'notnull' => false]],
        'lastReason' => ['sql' => ['type' => 'string', 'length' => 255, 'notnull' => false]],
    ],
];
