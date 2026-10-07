<?php

declare(strict_types=1);

/** Short-lived, shared distributed-attack counters; no credentials or request bodies. */
$GLOBALS['TL_DCA']['tl_secsuite_attack_window'] = [
    'config' => ['sql' => ['keys' => ['id' => 'primary', 'dimension,campaignKey,windowStart' => 'unique', 'lastSeen' => 'index']]],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'windowStart' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'dimension' => ['sql' => ['type' => 'string', 'length' => 24, 'default' => '', 'notnull' => true]],
        'campaignKey' => ['sql' => ['type' => 'string', 'length' => 128, 'default' => '', 'notnull' => true]],
        'attempts' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'sourceBitmap' => ['sql' => ['type' => 'string', 'length' => 512, 'default' => '', 'notnull' => true]],
        'targetBitmap' => ['sql' => ['type' => 'string', 'length' => 512, 'default' => '', 'notnull' => true]],
        'networkBitmap' => ['sql' => ['type' => 'string', 'length' => 512, 'default' => '', 'notnull' => true]],
        'firstSeen' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'lastSeen' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'escalated' => ['sql' => ['type' => 'boolean', 'default' => false, 'notnull' => true]],
        'successCount' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
    ],
];
