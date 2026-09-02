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
 * The Security Suite's own configuration store: one row per setting key
 * (`name` is unique), the value serialised as a string. The typed
 * {@see \Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings}
 * service is the only thing that reads or writes this — nothing scatters string
 * keys through controllers or templates.
 *
 * A key absent from the table means "use the coded default", so a fresh install
 * behaves exactly as before this table existed. Pure storage — `contao:migrate`
 * owns the schema.
 */
$GLOBALS['TL_DCA']['tl_secsuite_setting'] = [
    'config' => [
        'sql' => [
            'keys' => [
                'id' => 'primary',
                'name' => 'unique',
            ],
        ],
    ],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'name' => ['sql' => ['type' => 'string', 'length' => 64, 'default' => '', 'notnull' => true]],
        'value' => ['sql' => ['type' => 'text', 'notnull' => false]],
        'updatedBy' => ['sql' => ['type' => 'string', 'length' => 64, 'notnull' => false]],
        'updatedAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
    ],
];
