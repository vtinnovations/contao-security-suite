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
 * A snapshot of a website root's native Contao CSP state (`tl_page`.enableCsp /
 * csp / cspReportOnly / cspReportLog) taken *before* the Security Suite changed
 * it. Lets an administrator restore the previous configuration.
 *
 * One row per change; the most recent row for a page is the restore target.
 * Pure storage; `contao:migrate` owns the schema.
 */
$GLOBALS['TL_DCA']['tl_secsuite_csp_backup'] = [
    'config' => [
        'sql' => [
            'keys' => [
                'id' => 'primary',
                'pageId,takenAt' => 'index',
            ],
        ],
    ],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'pageId' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'takenAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'takenBy' => ['sql' => ['type' => 'string', 'length' => 64, 'notnull' => false]],
        'reason' => ['sql' => ['type' => 'string', 'length' => 32, 'default' => '', 'notnull' => true]],
        'wasSecuritySuiteManaged' => ['sql' => ['type' => 'boolean', 'default' => false, 'notnull' => true]],
        'prevEnableCsp' => ['sql' => ['type' => 'boolean', 'default' => false, 'notnull' => true]],
        'prevReportOnly' => ['sql' => ['type' => 'boolean', 'default' => false, 'notnull' => true]],
        'prevReportLog' => ['sql' => ['type' => 'boolean', 'default' => false, 'notnull' => true]],
        'prevCsp' => ['sql' => ['type' => 'text', 'notnull' => false]],
    ],
];
