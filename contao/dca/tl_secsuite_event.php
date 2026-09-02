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
 * Persistent security-event telemetry (backend login activity, scan lifecycle,
 * finding transitions). Pure storage: not registered as a BE_MOD table and never
 * edited by hand. The schema lives here so `contao:migrate` owns it like any
 * other Contao table.
 *
 * Flooding is bounded by aggregation: repeated identical failure signatures
 * (same type + outcome + username + IP) inside a rolling one-hour window
 * increment `occurrences` / `lastSeen` on one row instead of inserting a new
 * one, which keeps hourly time-series intact while capping row growth under a
 * sustained attack. Old rows are removed by security-suite:purge-events.
 */
$GLOBALS['TL_DCA']['tl_secsuite_event'] = [
    'config' => [
        'sql' => [
            'keys' => [
                'id' => 'primary',
                'lastSeen' => 'index',
                'eventType,lastSeen' => 'index',
                'severity,lastSeen' => 'index',
                'outcome,lastSeen' => 'index',
                'username,lastSeen' => 'index',
                'ip,lastSeen' => 'index',
                'source' => 'index',
                'scanId' => 'index',
            ],
        ],
    ],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'eventType' => ['sql' => ['type' => 'string', 'length' => 32, 'default' => '', 'notnull' => true]],
        'severity' => ['sql' => ['type' => 'string', 'length' => 16, 'default' => 'info', 'notnull' => true]],
        'outcome' => ['sql' => ['type' => 'string', 'length' => 16, 'default' => 'info', 'notnull' => true]],
        'source' => ['sql' => ['type' => 'string', 'length' => 32, 'default' => '', 'notnull' => true]],
        'firstSeen' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'lastSeen' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'occurrences' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 1, 'notnull' => true]],
        'username' => ['sql' => ['type' => 'string', 'length' => 128, 'notnull' => false]],
        'userId' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
        'targetExists' => ['sql' => ['type' => 'boolean', 'default' => false, 'notnull' => true]],
        'targetIsAdmin' => ['sql' => ['type' => 'boolean', 'default' => false, 'notnull' => true]],
        'ip' => ['sql' => ['type' => 'string', 'length' => 45, 'notnull' => false]],
        'userAgent' => ['sql' => ['type' => 'string', 'length' => 255, 'notnull' => false]],
        'context' => ['sql' => ['type' => 'string', 'length' => 128, 'notnull' => false]],
        'title' => ['sql' => ['type' => 'string', 'length' => 255, 'default' => '', 'notnull' => true]],
        'scanId' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
        'metadata' => ['sql' => ['type' => 'text', 'notnull' => false]],
    ],
];
