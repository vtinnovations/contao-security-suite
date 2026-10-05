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
 * Active Protection block ledger: one row per blocked backend-login source
 * (an exact IP, or occasionally a manually applied CIDR network).
 *
 * A row is created when the automatic protection decision or an administrator
 * blocks a source; it is never deleted by enforcement. When `expiresAt` passes
 * the block simply stops being enforced (checked at query time) and is swept to
 * `status = expired` by the retention cron. History is kept, bounded, so repeat
 * offenders can be escalated and the Login Security screen can show what
 * happened.
 *
 * Flood-safe: while a source is blocked, repeated rejected attempts only
 * increment `hitCount` / `lastActivityAt` on this row — they do not insert a
 * security-event row per request.
 *
 * It never stores a password, a request body or any credential.
 *
 * Pure storage — `contao:migrate` owns the schema; not a BE_MOD table.
 */
$GLOBALS['TL_DCA']['tl_secsuite_ip_block'] = [
    'config' => [
        'sql' => [
            'keys' => [
                'id' => 'primary',
                'ip,status' => 'index',
                'status,expiresAt' => 'index',
                'createdAt' => 'index',
                'scope,status' => 'index',
            ],
        ],
    ],
    'fields' => [
        'id' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'autoincrement' => true, 'notnull' => true]],
        'tstamp' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],

        // The blocked source. `ip` is always the canonical address; for a network
        // block it is the network address and `cidr` holds the full range.
        'ip' => ['sql' => ['type' => 'string', 'length' => 45, 'default' => '', 'notnull' => true]],
        'cidr' => ['sql' => ['type' => 'string', 'length' => 64, 'notnull' => false]],
        'scope' => ['sql' => ['type' => 'string', 'length' => 12, 'default' => 'ip', 'notnull' => true]],

        // Why and how it was blocked.
        'ruleKey' => ['sql' => ['type' => 'string', 'length' => 40, 'default' => 'manual', 'notnull' => true]],
        'reason' => ['sql' => ['type' => 'string', 'length' => 255, 'default' => '', 'notnull' => true]],
        'source' => ['sql' => ['type' => 'string', 'length' => 12, 'default' => 'auto', 'notnull' => true]],
        'actor' => ['sql' => ['type' => 'string', 'length' => 64, 'notnull' => false]],
        'username' => ['sql' => ['type' => 'string', 'length' => 128, 'notnull' => false]],
        'attackModeAtCreation' => ['sql' => ['type' => 'boolean', 'default' => false, 'notnull' => true]],

        // Lifecycle.
        'status' => ['sql' => ['type' => 'string', 'length' => 12, 'default' => 'active', 'notnull' => true]],
        'createdAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'expiresAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
        'lastActivityAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'liftedAt' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'notnull' => false]],
        'liftedBy' => ['sql' => ['type' => 'string', 'length' => 64, 'notnull' => false]],
        'liftReason' => ['sql' => ['type' => 'string', 'length' => 255, 'notnull' => false]],

        // Counters and escalation context.
        'attemptCount' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'hitCount' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
        'priorAutoBlocks' => ['sql' => ['type' => 'integer', 'unsigned' => true, 'default' => 0, 'notnull' => true]],
    ],
];
