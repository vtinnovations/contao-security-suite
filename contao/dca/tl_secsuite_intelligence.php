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

// Cached, bounded enrichment only; provider credentials are never stored here.
$GLOBALS['TL_DCA']['tl_secsuite_intelligence'] = [
    'config' => ['sql' => ['keys' => ['id' => 'primary', 'ip,provider' => 'unique', 'status,expiresAt' => 'index']]],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'ip' => ['sql' => ['type' => 'string', 'length' => 45, 'notnull' => true]],
        'provider' => ['sql' => ['type' => 'string', 'length' => 32, 'notnull' => true]],
        'status' => ['sql' => ['type' => 'string', 'length' => 16, 'notnull' => true]],
        'abuseConfidence' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
        'asn' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
        'organisation' => ['sql' => ['type' => 'string', 'length' => 160, 'notnull' => false]],
        'country' => ['sql' => ['type' => 'string', 'length' => 8, 'notnull' => false]],
        'tor' => ['sql' => ['type' => 'boolean', 'notnull' => false]],
        'fetchedAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'expiresAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'updatedAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'lastError' => ['sql' => ['type' => 'string', 'length' => 255, 'notnull' => false]],
    ],
];
