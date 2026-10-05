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

// Aggregated operational reputation: one row per canonical source address.
$GLOBALS['TL_DCA']['tl_secsuite_source'] = [
    'config' => ['sql' => ['keys' => ['id' => 'primary', 'ip' => 'unique', 'lastSeen' => 'index', 'riskScore,lastSeen' => 'index']]],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'ip' => ['sql' => ['type' => 'string', 'length' => 45, 'default' => '', 'notnull' => true]],
        'firstSeen' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'lastSeen' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'backendFailures' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'passwordSprays' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'pathProbes' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'blockedAttempts' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'frontendAbuseEvents' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'dangerousUploadAttempts' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'automaticBlocks' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'riskScore' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'lastReason' => ['sql' => ['type' => 'string', 'length' => 255, 'default' => '', 'notnull' => true]],
        'targetedUsernames' => ['sql' => ['type' => 'text', 'notnull' => false]],
        'probeSignatures' => ['sql' => ['type' => 'text', 'notnull' => false]],
    ],
];
