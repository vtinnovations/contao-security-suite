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
 * Current and historical security findings. Exactly one row per stable check key
 * (`checkKey` is unique): a scan updates `lastDetected` on a still-failing
 * finding, marks a no-longer-detected one resolved, and reopens it if it recurs
 * — so `firstDetected` and the status timeline survive across scans. Pure
 * storage.
 *
 * `status` holds the lifecycle value (open, resolved, remediation_pending,
 * ignored, risk_accepted). Manual decisions add `statusActor` (the backend
 * username), `statusReason` (required for risk acceptance, optional for ignore),
 * `statusChangedAt` and, optionally, `riskAcceptedUntil` — a lapsed acceptance
 * is swept back to "open". Meaningful transitions are also appended to
 * tl_secsuite_finding_history.
 */
$GLOBALS['TL_DCA']['tl_secsuite_finding'] = [
    'config' => [
        'sql' => [
            'keys' => [
                'id' => 'primary',
                'checkKey' => 'unique',
                'status,severity' => 'index',
                'lastDetected' => 'index',
                'category' => 'index',
                'riskAcceptedUntil' => 'index',
            ],
        ],
    ],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'checkKey' => ['sql' => ['type' => 'string', 'length' => 96, 'default' => '', 'notnull' => true]],
        'category' => ['sql' => ['type' => 'string', 'length' => 32, 'default' => '', 'notnull' => true]],
        'severity' => ['sql' => ['type' => 'string', 'length' => 16, 'default' => 'info', 'notnull' => true]],
        'status' => ['sql' => ['type' => 'string', 'length' => 24, 'default' => 'open', 'notnull' => true]],
        'title' => ['sql' => ['type' => 'string', 'length' => 255, 'default' => '', 'notnull' => true]],
        'summary' => ['sql' => ['type' => 'text', 'notnull' => false]],
        'evidence' => ['sql' => ['type' => 'text', 'notnull' => false]],
        'affectedComponent' => ['sql' => ['type' => 'string', 'length' => 128, 'notnull' => false]],
        'remediationType' => ['sql' => ['type' => 'string', 'length' => 16, 'default' => 'manual', 'notnull' => true]],
        'scoreWeight' => ['sql' => ['type' => 'smallint', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'firstDetected' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'lastDetected' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'resolvedAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
        'lastScanId' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
        'statusActor' => ['sql' => ['type' => 'string', 'length' => 64, 'notnull' => false]],
        'statusReason' => ['sql' => ['type' => 'text', 'notnull' => false]],
        'statusChangedAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
        'riskAcceptedUntil' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
    ],
];
