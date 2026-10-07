<?php

declare(strict_types=1);

namespace Vtinnovations\ContaoSecuritySuite\Tests\Protection;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\DistributedAttackDetector;
use Vtinnovations\ContaoSecuritySuite\Protection\DistributedAttackRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\ReputationScorer;
use Vtinnovations\ContaoSecuritySuite\Protection\SourceReputationRepository;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SignedRecordFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class DistributedAttackDetectorTest extends TestCase
{
    public function testDefaultCorrelationWindowIsSixtySeconds(): void
    {
        [, , $settings] = $this->detector();
        $config = $settings->protectionConfig();

        self::assertTrue($config->distributedEnabled);
        self::assertSame(60, $config->distributedWindowSeconds);
        self::assertSame(20, $config->distributedAccountAttempts);
    }

    public function testRotatingSourcesAgainstOneAccountAreDetectedWithoutAccountLockout(): void
    {
        [$detector, $connection, $settings] = $this->detector();
        $settings->update([
            '__group_active_protection' => '1', SettingSchema::PROTECTION_ENABLED => '1',
            SettingSchema::PROTECTION_DISTRIBUTED_ENABLED => '1',
            SettingSchema::PROTECTION_DISTRIBUTED_ACCOUNT_ATTEMPTS => '20',
            SettingSchema::PROTECTION_DISTRIBUTED_SOURCE_THRESHOLD => '8',
        ], 'test');
        self::assertTrue($settings->protectionConfig()->enabled);
        self::assertTrue($settings->protectionConfig()->distributedEnabled);

        $assessment = null;
        for ($i = 1; $i <= 100; ++$i) {
            $assessment = $detector->observeLoginFailure('198.51.100.'.($i % 250 + 1), 'admin');
        }

        self::assertNotNull($assessment);
        self::assertSame('distributed_account_attack', $assessment->type);
        self::assertGreaterThanOrEqual(20, $assessment->attempts);
        self::assertGreaterThanOrEqual(8, $assessment->distinctSources);
        self::assertSame(0, (int) $connection->fetchOne('SELECT COUNT(*) FROM tl_user'));
        self::assertSame(1, (int) $connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_attack_window WHERE dimension = ?', ['account']));
        self::assertLessThanOrEqual(3, (int) $connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_attack_window'));
        self::assertSame(1, (int) $connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_event WHERE eventType = ?', ['distributed_account_attack']));
    }

    public function testMixedIpv4AndIpv6SourcesShareTheSameAccountCampaign(): void
    {
        [$detector, , $settings] = $this->detector();
        $settings->update([
            '__group_active_protection' => '1', SettingSchema::PROTECTION_ENABLED => '1', SettingSchema::PROTECTION_DISTRIBUTED_ENABLED => '1',
            SettingSchema::PROTECTION_DISTRIBUTED_ACCOUNT_ATTEMPTS => '10', SettingSchema::PROTECTION_DISTRIBUTED_SOURCE_THRESHOLD => '6',
        ], 'test');

        $assessment = null;
        for ($i = 1; $i <= 12; ++$i) {
            $ip = 0 === $i % 2 ? '2001:db8::'.dechex($i) : '198.51.100.'.($i + 10);
            $assessment = $detector->observeLoginFailure($ip, 'admin');
        }

        self::assertNotNull($assessment);
        self::assertSame('distributed_account_attack', $assessment->type);
    }

    public function testCampaignStillDetectsSourcesAcrossUnrelatedNetworks(): void
    {
        [$detector, , $settings] = $this->detector();
        $settings->update([
            '__group_active_protection' => '1', SettingSchema::PROTECTION_ENABLED => '1', SettingSchema::PROTECTION_DISTRIBUTED_ENABLED => '1',
            SettingSchema::PROTECTION_DISTRIBUTED_ACCOUNT_ATTEMPTS => '10', SettingSchema::PROTECTION_DISTRIBUTED_SOURCE_THRESHOLD => '6',
        ], 'test');

        $assessment = null;
        for ($i = 1; $i <= 12; ++$i) {
            $assessment = $detector->observeLoginFailure('198.51.'.($i + 10).'.10', 'admin');
        }

        self::assertNotNull($assessment);
        self::assertGreaterThanOrEqual(6, $assessment->distinctNetworks);
    }

    public function testThousandsOfObservationsRemainInBoundedRows(): void
    {
        [$detector, $connection, $settings] = $this->detector();
        $settings->update([
            '__group_active_protection' => '1', SettingSchema::PROTECTION_ENABLED => '1', SettingSchema::PROTECTION_DISTRIBUTED_ENABLED => '1',
            SettingSchema::PROTECTION_DISTRIBUTED_SOURCE_THRESHOLD => '100000', SettingSchema::PROTECTION_DISTRIBUTED_ROUTE_THRESHOLD => '100000',
        ], 'test');

        for ($i = 1; $i <= 2000; ++$i) {
            $detector->observeRoute('2001:db8::'.dechex($i), 'git_probe');
        }

        self::assertLessThanOrEqual(2, (int) $connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_attack_window'));
    }

    public function testPasswordSprayAndRouteCampaignsUseManySources(): void
    {
        [$detector, , $settings] = $this->detector();
        $settings->update([
            '__group_active_protection' => '1', SettingSchema::PROTECTION_ENABLED => '1',
            SettingSchema::PROTECTION_DISTRIBUTED_ENABLED => '1',
            SettingSchema::PROTECTION_DISTRIBUTED_ACCOUNT_ATTEMPTS => '50',
            SettingSchema::PROTECTION_DISTRIBUTED_SOURCE_THRESHOLD => '5',
            SettingSchema::PROTECTION_DISTRIBUTED_SPRAY_TARGETS => '8',
            SettingSchema::PROTECTION_DISTRIBUTED_ROUTE_THRESHOLD => '100',
        ], 'test');

        $spray = null;
        for ($i = 1; $i <= 12; ++$i) {
            $spray = $detector->observeLoginFailure('203.0.113.'.($i + 10), 'user'.$i);
        }
        self::assertNotNull($spray);
        self::assertSame('password_spray_detected', $spray->type);

        $settings->update([
            '__group_active_protection' => '1', SettingSchema::PROTECTION_ENABLED => '1', SettingSchema::PROTECTION_DISTRIBUTED_ENABLED => '1',
            SettingSchema::PROTECTION_DISTRIBUTED_ROUTE_THRESHOLD => '8',
        ], 'test');

        $route = null;
        for ($i = 1; $i <= 10; ++$i) {
            $route = $detector->observeRoute('2001:db8::'.dechex($i), 'git_probe');
        }
        self::assertNotNull($route);
        self::assertSame('distributed_route_attack', $route->type);
    }

    public function testWindowExpiryAndTrustedSourcesDoNotParticipate(): void
    {
        [$detector, $connection, $settings, $clock] = $this->detector();
        $settings->update([
            '__group_active_protection' => '1', SettingSchema::PROTECTION_ENABLED => '1',
            SettingSchema::PROTECTION_DISTRIBUTED_ENABLED => '1',
            SettingSchema::PROTECTION_DISTRIBUTED_ACCOUNT_ATTEMPTS => '5',
            SettingSchema::PROTECTION_DISTRIBUTED_SOURCE_THRESHOLD => '3',
            SettingSchema::PROTECTION_DISTRIBUTED_WINDOW_SECONDS => '60',
        ], 'test');

        for ($i = 1; $i <= 5; ++$i) {
            $detector->observeLoginFailure('192.0.2.'.($i + 1), 'admin', true);
        }
        self::assertSame(0, (int) $connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_attack_window'));

        $clock->set('+61 seconds');
        self::assertSame([], $detector->activeCampaigns());
    }

    /** @return array{DistributedAttackDetector, \Doctrine\DBAL\Connection, \Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings, FrozenClock} */
    private function detector(): array
    {
        $connection = SqliteDatabase::create();
        SqliteDatabase::addRoot($connection, SignedRecordFactory::HOST, fallback: true);
        $clock = new FrozenClock(new \DateTimeImmutable('2026-10-07 12:00:00'));
        $settings = SettingsFactory::create($connection, $clock);
        $factory = new SignedRecordFactory();
        $entitlement = new EntitlementPolicy($factory->resolver($connection, $factory->recordBytes()));
        self::assertTrue($entitlement->isPro());
        $detector = new DistributedAttackDetector(
            $settings,
            new DistributedAttackRepository($connection),
            new SecurityEventRepository($connection, $clock),
            $entitlement,
            $clock,
            'test-secret',
            new SourceReputationRepository($connection, $clock, new ReputationScorer()),
        );

        return [$detector, $connection, $settings, $clock];
    }
}
