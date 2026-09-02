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
 * A small key/value cache for the results of the expensive, network- or
 * filesystem-bound work that only runs during an explicit audit scan or a manual
 * action — the effective HTTP-header probe, the bounded filesystem scan and the
 * Composer dependency audit. The backend module screens read the latest snapshot
 * so opening a screen never triggers a network request or a full filesystem
 * walk.
 *
 * One row per (`kind`, `scope`) pair (unique). `payload` is JSON. Pure storage —
 * `contao:migrate` owns the schema.
 */
$GLOBALS['TL_DCA']['tl_secsuite_snapshot'] = [
    'config' => [
        'sql' => [
            'keys' => [
                'id' => 'primary',
                'kind,scope' => 'unique',
            ],
        ],
    ],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'kind' => ['sql' => ['type' => 'string', 'length' => 48, 'default' => '', 'notnull' => true]],
        'scope' => ['sql' => ['type' => 'string', 'length' => 64, 'default' => '', 'notnull' => true]],
        'capturedAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'status' => ['sql' => ['type' => 'string', 'length' => 24, 'default' => '', 'notnull' => true]],
        'summary' => ['sql' => ['type' => 'string', 'length' => 255, 'default' => '', 'notnull' => true]],
        'payload' => ['sql' => ['type' => 'text', 'notnull' => false]],
    ],
];
