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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Protection;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Protection\ProtectionConfig;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory;

final class ProtectionConfigTest extends TestCase
{
    private function config(bool $attackMode = false): ProtectionConfig
    {
        return new ProtectionConfig(
            enabled: true,
            autoBlock: true,
            attackMode: $attackMode,
            attackModeFactor: 4,
            windowSeconds: 900,
            ipThreshold: 20,
            ipUsernameThreshold: 12,
            sprayThreshold: 8,
            firstBlockSeconds: 900,
            repeatBlockSeconds: 3600,
            severeBlockSeconds: 86400,
            trustedSources: [],
        );
    }

    public function testEscalationTiers(): void
    {
        $c = $this->config();
        self::assertSame(900, $c->blockSecondsForTier(0));
        self::assertSame(3600, $c->blockSecondsForTier(1));
        self::assertSame(86400, $c->blockSecondsForTier(2));
        self::assertSame(86400, $c->blockSecondsForTier(9));
    }

    public function testAttackModeLowersThresholdsAndLengthensBlocks(): void
    {
        $normal = $this->config(false);
        $attack = $this->config(true);

        self::assertSame(20, $normal->effectiveIpThreshold());
        self::assertSame(5, $attack->effectiveIpThreshold()); // 20 / 4
        self::assertSame(3, $attack->effectiveIpUsernameThreshold()); // ceil(12/4) = 3
        self::assertSame(3, $attack->effectiveSprayThreshold()); // ceil(8/4)=2, floored to 3

        self::assertSame(900 * 4, $attack->blockSecondsForTier(0));
        self::assertSame(86400 * 4, $attack->blockSecondsForTier(2));
    }

    public function testAttackModeNeverDropsAThresholdBelowItsFloor(): void
    {
        $c = new ProtectionConfig(true, true, true, 10, 900, 6, 3, 3, 900, 3600, 86400, []);

        self::assertGreaterThanOrEqual(5, $c->effectiveIpThreshold());
        self::assertGreaterThanOrEqual(3, $c->effectiveIpUsernameThreshold());
        self::assertGreaterThanOrEqual(3, $c->effectiveSprayThreshold());
    }

    public function testTheDefaultSchemaProducesProtectionOffWithSaneNumbers(): void
    {
        $settings = SettingsFactory::create(SqliteDatabase::create());
        $config = $settings->protectionConfig();

        self::assertFalse($config->enabled, 'protection is opt-in');
        self::assertTrue($config->autoBlock);
        self::assertFalse($config->attackMode);
        self::assertSame(900, $config->windowSeconds); // 15 minutes
        self::assertGreaterThan(0, $config->ipThreshold);
        self::assertSame([], $config->trustedSources);
        // Sanity: the keys exist in the schema.
        self::assertNotNull((new SettingSchema())->get(SettingSchema::PROTECTION_ENABLED));
        self::assertContains('active_protection', SettingSchema::GROUPS);
        self::assertInstanceOf(SecuritySuiteSettings::class, $settings);
    }
}
