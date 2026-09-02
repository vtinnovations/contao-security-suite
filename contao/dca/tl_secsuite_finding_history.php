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
 * The state-transition history of a finding: detected, resolved, reopened,
 * ignored, risk-accepted, risk-acceptance-expired. One row per *meaningful*
 * transition — an unchanged re-detection by a later scan does not add a row, so
 * the history stays a readable audit trail rather than a scan log.
 *
 * `findingId` links to tl_secsuite_finding; `checkKey` is duplicated so the
 * trail survives even if the finding row is later pruned. Pure storage: not a
 * BE_MOD table, `contao:migrate` owns the schema.
 */
$GLOBALS['TL_DCA']['tl_secsuite_finding_history'] = [
    'config' => [
        'sql' => [
            'keys' => [
                'id' => 'primary',
                'findingId,createdAt' => 'index',
                'checkKey' => 'index',
                'action' => 'index',
            ],
        ],
    ],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'findingId' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'checkKey' => ['sql' => ['type' => 'string', 'length' => 96, 'default' => '', 'notnull' => true]],
        'action' => ['sql' => ['type' => 'string', 'length' => 32, 'default' => '', 'notnull' => true]],
        'fromStatus' => ['sql' => ['type' => 'string', 'length' => 24, 'notnull' => false]],
        'toStatus' => ['sql' => ['type' => 'string', 'length' => 24, 'notnull' => false]],
        'severity' => ['sql' => ['type' => 'string', 'length' => 16, 'notnull' => false]],
        'actor' => ['sql' => ['type' => 'string', 'length' => 64, 'notnull' => false]],
        'reason' => ['sql' => ['type' => 'text', 'notnull' => false]],
        'scanId' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
        'createdAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
    ],
];
