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
 * The Security Suite application-level security-header configuration for one
 * Contao website root, keyed by `pageId` (unique).
 *
 * The Security Suite injects these headers through a kernel.response listener
 * (never through .htaccess), and only when they are not already present on the
 * response — so a header set by the web server, a proxy or another bundle is
 * left untouched. `managed` = the listener is active for this root.
 *
 * Individual columns are nullable so "not configured" ("leave whatever the
 * server sends") is distinct from an explicit value. HSTS is deliberately NOT
 * stored here: it stays owned by Contao's own contao.security.hsts settings.
 *
 * Pure storage — `contao:migrate` owns the schema.
 */
$GLOBALS['TL_DCA']['tl_secsuite_header_config'] = [
    'config' => [
        'sql' => [
            'keys' => [
                'id' => 'primary',
                'pageId' => 'unique',
                'managed' => 'index',
            ],
        ],
    ],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'pageId' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'managed' => ['sql' => ['type' => 'boolean', 'default' => false, 'notnull' => true]],
        'preset' => ['sql' => ['type' => 'string', 'length' => 24, 'default' => 'custom', 'notnull' => true]],
        'contentTypeOptions' => ['sql' => ['type' => 'boolean', 'default' => true, 'notnull' => true]],
        'referrerPolicy' => ['sql' => ['type' => 'string', 'length' => 48, 'notnull' => false]],
        'frameOptions' => ['sql' => ['type' => 'string', 'length' => 24, 'notnull' => false]],
        'permissionsPolicy' => ['sql' => ['type' => 'text', 'notnull' => false]],
        'crossOriginOpenerPolicy' => ['sql' => ['type' => 'string', 'length' => 32, 'notnull' => false]],
        'crossOriginResourcePolicy' => ['sql' => ['type' => 'string', 'length' => 32, 'notnull' => false]],
        'crossOriginEmbedderPolicy' => ['sql' => ['type' => 'string', 'length' => 32, 'notnull' => false]],
        'customHeaders' => ['sql' => ['type' => 'text', 'notnull' => false]],
        'updatedBy' => ['sql' => ['type' => 'string', 'length' => 64, 'notnull' => false]],
        'appliedAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
    ],
];
