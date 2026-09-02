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
 * The audit trail for security-relevant Security Suite setting changes: who
 * changed which key, in which category, from what to what, and when. Cosmetic /
 * display-only preferences are not logged here. Values are stored as short
 * strings and are never secrets (the settings store holds no credentials).
 *
 * Pure storage — `contao:migrate` owns the schema.
 */
$GLOBALS['TL_DCA']['tl_secsuite_setting_log'] = [
    'config' => [
        'sql' => [
            'keys' => [
                'id' => 'primary',
                'changedAt' => 'index',
                'settingKey' => 'index',
            ],
        ],
    ],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'settingKey' => ['sql' => ['type' => 'string', 'length' => 64, 'default' => '', 'notnull' => true]],
        'category' => ['sql' => ['type' => 'string', 'length' => 32, 'default' => '', 'notnull' => true]],
        'oldValue' => ['sql' => ['type' => 'string', 'length' => 255, 'notnull' => false]],
        'newValue' => ['sql' => ['type' => 'string', 'length' => 255, 'notnull' => false]],
        'actor' => ['sql' => ['type' => 'string', 'length' => 64, 'default' => '', 'notnull' => true]],
        'changedAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
    ],
];
