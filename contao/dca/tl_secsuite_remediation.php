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
 * Remediation history: one row per attempt by the Security Suite to fix a
 * finding automatically. Records who acted, when, which handler ran, the
 * result, whether verification passed and whether the change can be rolled
 * back. `payload` holds a JSON snapshot of the *previous* Security-Suite-owned
 * configuration so a rollback is possible — it never contains secrets (headers,
 * CSP mode flags, a setting value; never a credential).
 *
 * Pure storage — `contao:migrate` owns the schema. The finding's own lifecycle
 * (open -> resolved) still lives in tl_secsuite_finding / _finding_history.
 */
$GLOBALS['TL_DCA']['tl_secsuite_remediation'] = [
    'config' => [
        'sql' => [
            'keys' => [
                'id' => 'primary',
                'findingId' => 'index',
                'startedAt' => 'index',
            ],
        ],
    ],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'findingId' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'checkKey' => ['sql' => ['type' => 'string', 'length' => 96, 'default' => '', 'notnull' => true]],
        'handlerKey' => ['sql' => ['type' => 'string', 'length' => 64, 'default' => '', 'notnull' => true]],
        'remediationClass' => ['sql' => ['type' => 'string', 'length' => 16, 'default' => '', 'notnull' => true]],
        'scope' => ['sql' => ['type' => 'string', 'length' => 40, 'default' => 'single', 'notnull' => true]],
        'actor' => ['sql' => ['type' => 'string', 'length' => 64, 'default' => '', 'notnull' => true]],
        'startedAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'completedAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
        'result' => ['sql' => ['type' => 'string', 'length' => 24, 'default' => 'running', 'notnull' => true]],
        'verified' => ['sql' => ['type' => 'boolean', 'default' => false, 'notnull' => true]],
        'rollbackAvailable' => ['sql' => ['type' => 'boolean', 'default' => false, 'notnull' => true]],
        'rolledBackAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
        'summary' => ['sql' => ['type' => 'string', 'length' => 500, 'default' => '', 'notnull' => true]],
        'payload' => ['sql' => ['type' => 'text', 'notnull' => false]],
    ],
];
