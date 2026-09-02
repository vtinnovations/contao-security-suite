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
 * The Security Suite CSP editor state for one Contao website root, keyed by
 * `pageId` (unique). Pure storage — not a BE_MOD table, `contao:migrate` owns
 * the schema.
 *
 * This holds the *inputs* the administrator chose (selected presets + their
 * option values, the advanced custom rules, the baseline toggle, the explicit
 * unsafe-inline opt-ins). The *compiled* policy is written into the native
 * `tl_page.csp` field; `compiledPolicy` here is a copy of what was last written,
 * used to detect drift.
 *
 * `managed` = the Security Suite is actively maintaining this root's native CSP.
 */
$GLOBALS['TL_DCA']['tl_secsuite_csp_config'] = [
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
        'includeBaseline' => ['sql' => ['type' => 'boolean', 'default' => true, 'notnull' => true]],
        'allowUnsafeInlineScript' => ['sql' => ['type' => 'boolean', 'default' => false, 'notnull' => true]],
        'allowUnsafeInlineStyle' => ['sql' => ['type' => 'boolean', 'default' => false, 'notnull' => true]],
        'presets' => ['sql' => ['type' => 'text', 'notnull' => false]],
        'customRules' => ['sql' => ['type' => 'text', 'notnull' => false]],
        'compiledPolicy' => ['sql' => ['type' => 'text', 'notnull' => false]],
        'updatedBy' => ['sql' => ['type' => 'string', 'length' => 64, 'notnull' => false]],
        'appliedAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
    ],
];
