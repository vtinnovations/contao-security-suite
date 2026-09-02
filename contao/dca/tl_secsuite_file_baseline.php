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
 * The file-integrity baseline: one row per tracked file inside the bounded scan
 * scope (public/, config/, templates/, the project manifest files and the
 * bundle source), recording a SHA-256 hash, the size and the last-modified time
 * at the moment the baseline was established or updated.
 *
 * It never stores file contents. Establishing or updating the baseline is a
 * deliberate, confirmed backend action (POST + request token) recorded as a
 * security event — a scan never rewrites it on its own.
 *
 * `path` is the project-relative path (unique). Pure storage — `contao:migrate`
 * owns the schema.
 */
$GLOBALS['TL_DCA']['tl_secsuite_file_baseline'] = [
    'config' => [
        'sql' => [
            'keys' => [
                'id' => 'primary',
                'path' => 'unique',
                'classification' => 'index',
            ],
        ],
    ],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'path' => ['sql' => ['type' => 'string', 'length' => 512, 'default' => '', 'notnull' => true]],
        'hash' => ['sql' => ['type' => 'string', 'length' => 64, 'default' => '', 'notnull' => true]],
        'size' => ['sql' => ['type' => 'bigint', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'modifiedAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'classification' => ['sql' => ['type' => 'string', 'length' => 24, 'default' => '', 'notnull' => true]],
        'baselineAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
    ],
];
