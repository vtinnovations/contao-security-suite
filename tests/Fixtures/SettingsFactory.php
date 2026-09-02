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
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Settings\PathSanitizer;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingsChangeLog;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingsRepository;

/**
 * Builds a real {@see SecuritySuiteSettings} backed by an in-memory SQLite
 * connection, for the service tests. With no stored rows it returns the coded
 * defaults, exactly as a fresh install does.
 */
final class SettingsFactory
{
    public static function create(Connection $connection, ?Clock $clock = null, string $projectDir = '/tmp/project'): SecuritySuiteSettings
    {
        $clock ??= new FrozenClock();
        $schema = new SettingSchema(90);

        return new SecuritySuiteSettings(
            $schema,
            new SettingsRepository($connection, $clock),
            new SettingsChangeLog($connection, $clock),
            new PathSanitizer($projectDir),
            new SecurityEventRepository($connection, $clock),
        );
    }
}
