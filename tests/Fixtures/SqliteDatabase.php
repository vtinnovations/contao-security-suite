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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Fixtures;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\DriverManager;

/**
 * An in-memory SQLite connection with the Security Suite tables (plus a minimal
 * tl_user / tl_page) created from the same column list the DCA files declare.
 * Used by the repository and service tests so they exercise real SQL.
 */
final class SqliteDatabase
{
    public static function create(): Connection
    {
        $connection = DriverManager::getConnection(['driver' => 'pdo_sqlite', 'memory' => true]);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_event (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                eventType TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL DEFAULT 'info',
                outcome TEXT NOT NULL DEFAULT 'info',
                source TEXT NOT NULL DEFAULT '',
                firstSeen INTEGER NOT NULL DEFAULT 0,
                lastSeen INTEGER NOT NULL DEFAULT 0,
                occurrences INTEGER NOT NULL DEFAULT 1,
                username TEXT NULL,
                userId INTEGER NULL,
                targetExists INTEGER NOT NULL DEFAULT 0,
                targetIsAdmin INTEGER NOT NULL DEFAULT 0,
                ip TEXT NULL,
                userAgent TEXT NULL,
                context TEXT NULL,
                title TEXT NOT NULL DEFAULT '',
                scanId INTEGER NULL,
                metadata TEXT NULL
            )
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_scan (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                startedAt INTEGER NOT NULL DEFAULT 0,
                completedAt INTEGER NULL,
                status TEXT NOT NULL DEFAULT 'running',
                triggeredBy TEXT NOT NULL DEFAULT 'manual',
                score INTEGER NULL,
                durationMs INTEGER NULL,
                totalChecks INTEGER NOT NULL DEFAULT 0,
                passedChecks INTEGER NOT NULL DEFAULT 0,
                erroredChecks INTEGER NOT NULL DEFAULT 0,
                countInfo INTEGER NOT NULL DEFAULT 0,
                countLow INTEGER NOT NULL DEFAULT 0,
                countMedium INTEGER NOT NULL DEFAULT 0,
                countHigh INTEGER NOT NULL DEFAULT 0,
                countCritical INTEGER NOT NULL DEFAULT 0,
                categoryScores TEXT NULL
            )
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_finding (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                checkKey TEXT NOT NULL DEFAULT '',
                category TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL DEFAULT 'info',
                status TEXT NOT NULL DEFAULT 'open',
                title TEXT NOT NULL DEFAULT '',
                summary TEXT NULL,
                evidence TEXT NULL,
                affectedComponent TEXT NULL,
                remediationType TEXT NOT NULL DEFAULT 'manual',
                scoreWeight INTEGER NOT NULL DEFAULT 0,
                firstDetected INTEGER NOT NULL DEFAULT 0,
                lastDetected INTEGER NOT NULL DEFAULT 0,
                resolvedAt INTEGER NULL,
                lastScanId INTEGER NULL,
                statusActor TEXT NULL,
                statusReason TEXT NULL,
                statusChangedAt INTEGER NULL,
                riskAcceptedUntil INTEGER NULL
            )
            SQL);

        $connection->executeStatement("CREATE UNIQUE INDEX ux_finding_key ON tl_secsuite_finding (checkKey)");

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_finding_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                findingId INTEGER NOT NULL DEFAULT 0,
                checkKey TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL DEFAULT '',
                fromStatus TEXT NULL,
                toStatus TEXT NULL,
                severity TEXT NULL,
                actor TEXT NULL,
                reason TEXT NULL,
                scanId INTEGER NULL,
                createdAt INTEGER NOT NULL DEFAULT 0
            )
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_user (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL DEFAULT '',
                name TEXT NOT NULL DEFAULT '',
                admin INTEGER NOT NULL DEFAULT 0,
                disable INTEGER NOT NULL DEFAULT 0,
                useTwoFactor INTEGER NOT NULL DEFAULT 0,
                start TEXT NOT NULL DEFAULT '',
                stop TEXT NOT NULL DEFAULT '',
                lastLogin INTEGER NOT NULL DEFAULT 0,
                currentLogin INTEGER NOT NULL DEFAULT 0,
                dateAdded INTEGER NOT NULL DEFAULT 0,
                pwChange INTEGER NOT NULL DEFAULT 0,
                inherit TEXT NOT NULL DEFAULT 'group',
                groups TEXT NULL,
                modules TEXT NULL
            )
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_user_group (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                name TEXT NOT NULL DEFAULT '',
                modules TEXT NULL,
                elements TEXT NULL,
                fields TEXT NULL,
                pagemounts TEXT NULL,
                alpty TEXT NULL,
                filemounts TEXT NULL,
                fop TEXT NULL,
                imageSizes TEXT NULL,
                forms TEXT NULL,
                formp TEXT NULL,
                amg TEXT NULL,
                alexf TEXT NULL,
                themes TEXT NULL,
                disable INTEGER NOT NULL DEFAULT 0,
                start TEXT NOT NULL DEFAULT '',
                stop TEXT NOT NULL DEFAULT ''
            )
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_snapshot (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                kind TEXT NOT NULL DEFAULT '',
                scope TEXT NOT NULL DEFAULT '',
                capturedAt INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT '',
                summary TEXT NOT NULL DEFAULT '',
                payload TEXT NULL
            )
            SQL);
        $connection->executeStatement('CREATE UNIQUE INDEX ux_snapshot_kind_scope ON tl_secsuite_snapshot (kind, scope)');

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_header_config (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                pageId INTEGER NOT NULL DEFAULT 0,
                managed INTEGER NOT NULL DEFAULT 0,
                preset TEXT NOT NULL DEFAULT 'custom',
                contentTypeOptions INTEGER NOT NULL DEFAULT 1,
                referrerPolicy TEXT NULL,
                frameOptions TEXT NULL,
                permissionsPolicy TEXT NULL,
                crossOriginOpenerPolicy TEXT NULL,
                crossOriginResourcePolicy TEXT NULL,
                crossOriginEmbedderPolicy TEXT NULL,
                customHeaders TEXT NULL,
                updatedBy TEXT NULL,
                appliedAt INTEGER NULL
            )
            SQL);
        $connection->executeStatement('CREATE UNIQUE INDEX ux_header_config_page ON tl_secsuite_header_config (pageId)');

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_file_baseline (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                path TEXT NOT NULL DEFAULT '',
                hash TEXT NOT NULL DEFAULT '',
                size INTEGER NOT NULL DEFAULT 0,
                modifiedAt INTEGER NOT NULL DEFAULT 0,
                classification TEXT NOT NULL DEFAULT '',
                baselineAt INTEGER NOT NULL DEFAULT 0
            )
            SQL);
        $connection->executeStatement('CREATE UNIQUE INDEX ux_file_baseline_path ON tl_secsuite_file_baseline (path)');

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_setting (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                name TEXT NOT NULL DEFAULT '',
                value TEXT NULL,
                updatedBy TEXT NULL,
                updatedAt INTEGER NOT NULL DEFAULT 0
            )
            SQL);
        $connection->executeStatement('CREATE UNIQUE INDEX ux_setting_name ON tl_secsuite_setting (name)');

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_setting_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                settingKey TEXT NOT NULL DEFAULT '',
                category TEXT NOT NULL DEFAULT '',
                oldValue TEXT NULL,
                newValue TEXT NULL,
                actor TEXT NOT NULL DEFAULT '',
                changedAt INTEGER NOT NULL DEFAULT 0
            )
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_remediation (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                findingId INTEGER NOT NULL DEFAULT 0,
                checkKey TEXT NOT NULL DEFAULT '',
                handlerKey TEXT NOT NULL DEFAULT '',
                remediationClass TEXT NOT NULL DEFAULT '',
                scope TEXT NOT NULL DEFAULT 'single',
                actor TEXT NOT NULL DEFAULT '',
                startedAt INTEGER NOT NULL DEFAULT 0,
                completedAt INTEGER NULL,
                result TEXT NOT NULL DEFAULT 'running',
                verified INTEGER NOT NULL DEFAULT 0,
                rollbackAvailable INTEGER NOT NULL DEFAULT 0,
                rolledBackAt INTEGER NULL,
                summary TEXT NOT NULL DEFAULT '',
                payload TEXT NULL
            )
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_page (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                type TEXT NOT NULL DEFAULT 'regular',
                dns TEXT NOT NULL DEFAULT '',
                title TEXT NOT NULL DEFAULT '',
                language TEXT NOT NULL DEFAULT '',
                fallback INTEGER NOT NULL DEFAULT 0,
                sorting INTEGER NOT NULL DEFAULT 0,
                useSSL INTEGER NOT NULL DEFAULT 1,
                enableCsp INTEGER NOT NULL DEFAULT 0,
                csp TEXT NULL DEFAULT "default-src 'self'",
                cspReportOnly INTEGER NOT NULL DEFAULT 0,
                cspReportLog INTEGER NOT NULL DEFAULT 0,
                published INTEGER NOT NULL DEFAULT 1
            )
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_csp_config (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                pageId INTEGER NOT NULL DEFAULT 0,
                managed INTEGER NOT NULL DEFAULT 0,
                includeBaseline INTEGER NOT NULL DEFAULT 1,
                allowUnsafeInlineScript INTEGER NOT NULL DEFAULT 0,
                allowUnsafeInlineStyle INTEGER NOT NULL DEFAULT 0,
                presets TEXT NULL,
                customRules TEXT NULL,
                compiledPolicy TEXT NULL,
                updatedBy TEXT NULL,
                appliedAt INTEGER NULL
            )
            SQL);
        $connection->executeStatement('CREATE UNIQUE INDEX ux_csp_config_page ON tl_secsuite_csp_config (pageId)');

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_csp_backup (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                pageId INTEGER NOT NULL DEFAULT 0,
                takenAt INTEGER NOT NULL DEFAULT 0,
                takenBy TEXT NULL,
                reason TEXT NOT NULL DEFAULT '',
                wasSecuritySuiteManaged INTEGER NOT NULL DEFAULT 0,
                prevEnableCsp INTEGER NOT NULL DEFAULT 0,
                prevReportOnly INTEGER NOT NULL DEFAULT 0,
                prevReportLog INTEGER NOT NULL DEFAULT 0,
                prevCsp TEXT NULL
            )
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_ip_block (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                ip TEXT NOT NULL DEFAULT '',
                cidr TEXT NULL,
                scope TEXT NOT NULL DEFAULT 'ip',
                ruleKey TEXT NOT NULL DEFAULT 'manual',
                reason TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT 'auto',
                actor TEXT NULL,
                username TEXT NULL,
                attackModeAtCreation INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'active',
                createdAt INTEGER NOT NULL DEFAULT 0,
                expiresAt INTEGER NULL,
                lastActivityAt INTEGER NOT NULL DEFAULT 0,
                liftedAt INTEGER NULL,
                liftedBy TEXT NULL,
                liftReason TEXT NULL,
                attemptCount INTEGER NOT NULL DEFAULT 0,
                hitCount INTEGER NOT NULL DEFAULT 0,
                priorAutoBlocks INTEGER NOT NULL DEFAULT 0
            )
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_source (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                ip TEXT NOT NULL DEFAULT '',
                firstSeen INTEGER NOT NULL DEFAULT 0,
                lastSeen INTEGER NOT NULL DEFAULT 0,
                backendFailures INTEGER NOT NULL DEFAULT 0,
                passwordSprays INTEGER NOT NULL DEFAULT 0,
                pathProbes INTEGER NOT NULL DEFAULT 0,
                blockedAttempts INTEGER NOT NULL DEFAULT 0,
                frontendAbuseEvents INTEGER NOT NULL DEFAULT 0,
                dangerousUploadAttempts INTEGER NOT NULL DEFAULT 0,
                automaticBlocks INTEGER NOT NULL DEFAULT 0,
                riskScore INTEGER NOT NULL DEFAULT 0,
                lastReason TEXT NOT NULL DEFAULT '',
                targetedUsernames TEXT NULL,
                probeSignatures TEXT NULL
            )
            SQL);
        $connection->executeStatement('CREATE UNIQUE INDEX ux_source_ip ON tl_secsuite_source (ip)');
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_request_window (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                ip TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL DEFAULT '',
                windowStart INTEGER NOT NULL DEFAULT 0,
                hits INTEGER NOT NULL DEFAULT 0,
                lastSeen INTEGER NOT NULL DEFAULT 0
            )
            SQL);
        $connection->executeStatement('CREATE UNIQUE INDEX ux_request_window ON tl_secsuite_request_window (ip, action, windowStart)');
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_attack_window (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                windowStart INTEGER NOT NULL DEFAULT 0,
                dimension TEXT NOT NULL DEFAULT '',
                campaignKey TEXT NOT NULL DEFAULT '',
                attempts INTEGER NOT NULL DEFAULT 0,
                sourceBitmap TEXT NOT NULL DEFAULT '',
                targetBitmap TEXT NOT NULL DEFAULT '',
                networkBitmap TEXT NOT NULL DEFAULT '',
                firstSeen INTEGER NOT NULL DEFAULT 0,
                lastSeen INTEGER NOT NULL DEFAULT 0,
                escalated INTEGER NOT NULL DEFAULT 0,
                successCount INTEGER NOT NULL DEFAULT 0
            )
            SQL);
        $connection->executeStatement('CREATE UNIQUE INDEX ux_attack_window ON tl_secsuite_attack_window (dimension, campaignKey, windowStart)');
        $connection->executeStatement('CREATE INDEX ix_attack_window_last_seen ON tl_secsuite_attack_window (lastSeen)');
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_notification (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                alertKey TEXT NOT NULL DEFAULT '',
                lastSent INTEGER NOT NULL DEFAULT 0,
                suppressed INTEGER NOT NULL DEFAULT 0,
                lastSuppressed INTEGER NULL
            )
            SQL);
        $connection->executeStatement('CREATE UNIQUE INDEX ux_notification_key ON tl_secsuite_notification (alertKey)');

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_session (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tstamp INTEGER NOT NULL DEFAULT 0,
                userId INTEGER NOT NULL DEFAULT 0,
                username TEXT NOT NULL DEFAULT '',
                sessionHash TEXT NOT NULL DEFAULT '',
                ip TEXT NOT NULL DEFAULT '',
                loginAt INTEGER NOT NULL DEFAULT 0,
                lastActivityAt INTEGER NOT NULL DEFAULT 0,
                userAgentHash TEXT NOT NULL DEFAULT '',
                challengeRequired INTEGER NOT NULL DEFAULT 0,
                challengePassed INTEGER NOT NULL DEFAULT 0,
                suspicious INTEGER NOT NULL DEFAULT 0,
                riskScore INTEGER NOT NULL DEFAULT 0,
                active INTEGER NOT NULL DEFAULT 1,
                terminatedAt INTEGER NULL,
                terminatedBy TEXT NULL,
                lastReason TEXT NULL
            )
            SQL);
        $connection->executeStatement('CREATE UNIQUE INDEX ux_session_hash ON tl_secsuite_session (sessionHash)');
        $connection->executeStatement('CREATE INDEX ix_session_user_activity ON tl_secsuite_session (userId, lastActivityAt)');

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_external_block (
                id INTEGER PRIMARY KEY AUTOINCREMENT, tstamp INTEGER NOT NULL DEFAULT 0,
                ip VARCHAR(45) NOT NULL, provider VARCHAR(32) NOT NULL, operation VARCHAR(16) NOT NULL,
                status VARCHAR(16) NOT NULL, externalId VARCHAR(128) NULL, expiresAt INTEGER NULL,
                reason VARCHAR(255) NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, lastError VARCHAR(255) NULL,
                nextAttemptAt INTEGER NOT NULL DEFAULT 0, updatedAt INTEGER NOT NULL DEFAULT 0
            )
            SQL);
        $connection->executeStatement('CREATE INDEX ix_external_provider_ip ON tl_secsuite_external_block (provider, ip)');
        $connection->executeStatement('CREATE INDEX ix_external_status_attempt ON tl_secsuite_external_block (status, nextAttemptAt)');

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_intelligence (
                id INTEGER PRIMARY KEY AUTOINCREMENT, tstamp INTEGER NOT NULL DEFAULT 0,
                ip VARCHAR(45) NOT NULL, provider VARCHAR(32) NOT NULL, status VARCHAR(16) NOT NULL,
                abuseConfidence INTEGER NULL, asn INTEGER NULL, organisation VARCHAR(160) NULL,
                country VARCHAR(8) NULL, tor INTEGER NULL, fetchedAt INTEGER NOT NULL DEFAULT 0,
                expiresAt INTEGER NOT NULL DEFAULT 0, updatedAt INTEGER NOT NULL DEFAULT 0, lastError VARCHAR(255) NULL
            )
            SQL);
        $connection->executeStatement('CREATE UNIQUE INDEX ux_intelligence_ip_provider ON tl_secsuite_intelligence (ip, provider)');

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE tl_secsuite_lockdown (
                id INTEGER PRIMARY KEY,
                tstamp INTEGER NOT NULL DEFAULT 0,
                active INTEGER NOT NULL DEFAULT 0,
                enabledAt INTEGER NOT NULL DEFAULT 0,
                expiresAt INTEGER NULL,
                actor TEXT NULL
            )
            SQL);

        return $connection;
    }

    /**
     * @param list<int> $groups
     */
    public static function addUser(Connection $c, string $username, bool $admin = false, bool $twoFactor = false, bool $disabled = false, ?int $lastLogin = null, ?int $dateAdded = null, array $groups = [], string $inherit = 'group', string $name = ''): int
    {
        $c->insert('tl_user', [
            'username' => $username,
            'name' => '' !== $name ? $name : ucfirst($username),
            'admin' => $admin ? 1 : 0,
            'disable' => $disabled ? 1 : 0,
            'useTwoFactor' => $twoFactor ? 1 : 0,
            'lastLogin' => $lastLogin ?? 0,
            'currentLogin' => $lastLogin ?? 0,
            'dateAdded' => $dateAdded ?? 0,
            'inherit' => $inherit,
            'groups' => serialize(array_map('strval', $groups)),
        ]);

        return (int) $c->lastInsertId();
    }

    /**
     * @param array<string, list<string>> $permissions column => values (e.g. ['modules' => ['user','group']])
     */
    public static function addUserGroup(Connection $c, string $name, array $permissions = []): int
    {
        $data = ['name' => $name];

        foreach ($permissions as $column => $values) {
            $data[$column] = serialize(array_values($values));
        }

        $c->insert('tl_user_group', $data);

        return (int) $c->lastInsertId();
    }

    public static function addRoot(Connection $c, string $dns, bool $useSsl = true, bool $csp = false, bool $reportOnly = false, string $title = '', string $cspPolicy = "default-src 'self'", bool $reportLog = false, string $language = 'en', bool $fallback = false): int
    {
        $c->insert('tl_page', [
            'type' => 'root',
            'dns' => $dns,
            'title' => '' !== $title ? $title : $dns,
            'language' => $language,
            'fallback' => $fallback ? 1 : 0,
            'useSSL' => $useSsl ? 1 : 0,
            'enableCsp' => $csp ? 1 : 0,
            'csp' => $cspPolicy,
            'cspReportOnly' => $reportOnly ? 1 : 0,
            'cspReportLog' => $reportLog ? 1 : 0,
            'published' => 1,
        ]);

        return (int) $c->lastInsertId();
    }

    public static function addPage(Connection $c, string $type = 'regular', string $title = 'Page'): int
    {
        $c->insert('tl_page', ['type' => $type, 'title' => $title, 'published' => 1]);

        return (int) $c->lastInsertId();
    }
}
