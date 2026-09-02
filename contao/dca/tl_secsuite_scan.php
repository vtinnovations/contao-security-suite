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
 * One row per executed security audit scan. Persisted so the dashboard can show
 * the last scan without re-running checks on every page load, and so the score
 * trend can be drawn from real history. Pure storage.
 */
$GLOBALS['TL_DCA']['tl_secsuite_scan'] = [
    'config' => [
        'sql' => [
            'keys' => [
                'id' => 'primary',
                'startedAt' => 'index',
                'status,startedAt' => 'index',
            ],
        ],
    ],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'startedAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'completedAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
        'status' => ['sql' => ['type' => 'string', 'length' => 16, 'default' => 'running', 'notnull' => true]],
        'triggeredBy' => ['sql' => ['type' => 'string', 'length' => 16, 'default' => 'manual', 'notnull' => true]],
        'score' => ['sql' => ['type' => 'smallint', 'notnull' => false]],
        'durationMs' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
        'totalChecks' => ['sql' => ['type' => 'smallint', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'passedChecks' => ['sql' => ['type' => 'smallint', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'erroredChecks' => ['sql' => ['type' => 'smallint', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'countInfo' => ['sql' => ['type' => 'smallint', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'countLow' => ['sql' => ['type' => 'smallint', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'countMedium' => ['sql' => ['type' => 'smallint', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'countHigh' => ['sql' => ['type' => 'smallint', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'countCritical' => ['sql' => ['type' => 'smallint', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'categoryScores' => ['sql' => ['type' => 'text', 'notnull' => false]],
    ],
];
