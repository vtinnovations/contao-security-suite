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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Settings;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Settings\PathSanitizer;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingsChangeLog;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingsRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class SecuritySuiteSettingsTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-31 10:00:00'));
    }

    public function testDefaultsApplyWhenNothingIsStored(): void
    {
        $settings = $this->settings();

        self::assertTrue($settings->isEnabled());
        self::assertSame(10, $settings->detectionThresholds()->minAttemptsPerUsername);
        self::assertSame(3, $settings->detectionThresholds()->windowDays);
        self::assertSame(90, $settings->retentionPolicy()->eventRetentionDays());
        self::assertSame('30d', $settings->reportDefaultRange());
        self::assertTrue($settings->advisoryChecksEnabled());
        self::assertTrue($settings->fileScanEnabled());
    }

    /**
     * Build a realistic full-form submission (all group markers, checked bools
     * present, non-bools at their current value) with the given overrides — this
     * mirrors exactly what the single-form Settings template posts.
     *
     * @param array<string, string> $overrides
     *
     * @return array<string, string>
     */
    private function payload(SecuritySuiteSettings $settings, array $overrides = []): array
    {
        $schema = new SettingSchema(90);
        $out = [];

        foreach ($schema->definitions() as $key => $def) {
            $out['__group_'.$def->group] = '1';
            $value = $settings->get($key);

            if ('bool' === $def->type->value) {
                if ($value) {
                    $out[$key] = '1';
                }
            } else {
                $out[$key] = $def->serialize($value);
            }
        }

        return array_merge($out, $overrides);
    }

    public function testUpdatePersistsAndReloads(): void
    {
        $settings = $this->settings();

        $result = $settings->update($this->payload($settings, [
            'login_min_attempts_username' => '25',
            'report_organisation_label' => 'ACME GmbH',
        ]), 'admin');

        self::assertContains('login_min_attempts_username', $result->changedKeys);
        self::assertFalse($result->hasErrors());

        // A fresh instance reads the stored values.
        $reloaded = $this->settings();
        self::assertSame(25, $reloaded->detectionThresholds()->minAttemptsPerUsername);
        self::assertSame('ACME GmbH', $reloaded->organisationLabel());
    }

    public function testInvalidValuesAreRejectedIndividually(): void
    {
        $settings = $this->settings();

        $result = $settings->update($this->payload($settings, [
            'login_min_attempts_username' => '-5',           // below min
            'login_success_correlation_hours' => '9999',     // above max
            'event_retention_days' => '2',                   // below the 7-day floor
        ]), 'admin');

        self::assertNotEmpty($result->errors);
        self::assertNotContains('login_min_attempts_username', $result->changedKeys);
        self::assertNotContains('event_retention_days', $result->changedKeys);

        // Still the defaults.
        self::assertSame(10, $this->settings()->detectionThresholds()->minAttemptsPerUsername);
        self::assertSame(90, $this->settings()->retentionPolicy()->eventRetentionDays());
    }

    public function testNotificationRecipientsAreValidatedAndNormalised(): void
    {
        $settings = $this->settings();
        $result = $settings->update($this->payload($settings, [
            SettingSchema::NOTIFICATION_RECIPIENTS => " admin@example.test;security@example.test ",
        ]), 'admin');

        self::assertFalse($result->hasErrors());
        self::assertSame('admin@example.test, security@example.test', $this->settings()->get(SettingSchema::NOTIFICATION_RECIPIENTS));

        $invalid = $this->settings()->update($this->payload($this->settings(), [
            SettingSchema::NOTIFICATION_RECIPIENTS => 'not-an-address',
        ]), 'admin');
        self::assertNotEmpty($invalid->errors);
    }

    public function testRetentionBoundsAreEnforced(): void
    {
        $schema = new SettingSchema(90);
        $def = $schema->get(SettingSchema::SCAN_RETENTION_DAYS);

        self::assertNull($def->parse('10'), 'below the 30-day minimum is rejected');
        self::assertNull($def->parse('99999'), 'above the maximum is rejected');
        self::assertSame(120, $def->parse('120'));
    }

    public function testFilePathTraversalIsRejected(): void
    {
        $settings = $this->settings();

        $result = $settings->update($this->payload($settings, [
            'file_extra_paths' => "config/ok\n../../etc\n/etc/passwd\ntemplates/site",
        ]), 'admin');

        $stored = $this->settings()->fileExtraPaths();

        self::assertContains('config/ok', $stored);
        self::assertContains('templates/site', $stored);
        self::assertNotContains('../../etc', $stored);
        self::assertNotContains('/etc/passwd', $stored);
        self::assertNotEmpty($result->errors);
    }

    public function testSecurityRelevantChangeIsLoggedAndEvented(): void
    {
        $settings = $this->settings();

        $settings->update($this->payload($settings, ['scheduled_scans_enabled' => '1']), 'admin');

        $log = (new SettingsChangeLog($this->connection, $this->clock))->recent();
        self::assertNotEmpty($log);
        self::assertSame('scheduled_scans_enabled', $log[0]['key']);
        self::assertSame('admin', $log[0]['actor']);

        $events = $this->connection->fetchAllAssociative("SELECT * FROM tl_secsuite_event WHERE eventType = 'settings_changed'");
        self::assertCount(1, $events);
    }

    public function testCosmeticChangeIsNotEvented(): void
    {
        $settings = $this->settings();
        $result = $settings->update($this->payload($settings, ['default_dashboard_range' => '30d']), 'admin');

        self::assertSame(['default_dashboard_range'], $result->changedKeys);
        self::assertSame([], $result->securityRelevantChanges);

        $events = $this->connection->fetchAllAssociative("SELECT * FROM tl_secsuite_event WHERE eventType = 'settings_changed'");
        self::assertCount(0, $events, 'a display preference change must not produce a security event');
    }

    public function testPathSanitizerConfinesToProject(): void
    {
        $s = new PathSanitizer('/srv/app');

        self::assertSame('files/media', $s->sanitize('files/media')['path']);
        self::assertNull($s->sanitize('../secret')['path']);
        self::assertNull($s->sanitize('/absolute')['path']);
        self::assertNull($s->sanitize('~/home')['path']);
        self::assertSame('a/b', $s->sanitize('./a/./b/')['path']);
    }

    private function settings(): SecuritySuiteSettings
    {
        return new SecuritySuiteSettings(
            new SettingSchema(90),
            new SettingsRepository($this->connection, $this->clock),
            new SettingsChangeLog($this->connection, $this->clock),
            new PathSanitizer('/srv/app'),
            new SecurityEventRepository($this->connection, $this->clock),
        );
    }
}
