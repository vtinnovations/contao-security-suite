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

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\IpBlockRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\IpMatcher;
use Vtinnovations\ContaoSecuritySuite\Protection\ProtectionGate;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SignedRecordFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class ProtectionGateTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private SecurityEventRepository $events;
    private IpBlockRepository $blocks;
    private SecuritySuiteSettings $settings;
    private SignedRecordFactory $factory;

    protected function setUp(): void
    {
        if (!SignedRecordFactory::isSupported()) {
            self::markTestSkipped('The sodium extension is not available.');
        }

        $this->connection = SqliteDatabase::create();
        SqliteDatabase::addRoot($this->connection, SignedRecordFactory::HOST, fallback: true);
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-09-03 12:00:00'));
        $this->events = new SecurityEventRepository($this->connection, $this->clock);
        $this->blocks = new IpBlockRepository($this->connection, $this->clock, new IpMatcher());
        $this->settings = SettingsFactory::create($this->connection, $this->clock);
        $this->factory = new SignedRecordFactory();
    }

    private function gate(bool $pro): ProtectionGate
    {
        $entitlement = $pro
            ? new EntitlementPolicy($this->factory->resolver($this->connection, $this->factory->recordBytes()))
            : new EntitlementPolicy();

        return new ProtectionGate($this->settings, $this->blocks, new IpMatcher(), $this->events, $entitlement, $this->clock);
    }

    private function enableProtection(array $overrides = []): void
    {
        $this->settings->update([
            '__group_active_protection' => '1',
            SettingSchema::PROTECTION_ENABLED => '1',
            SettingSchema::PROTECTION_AUTO_BLOCK => '1',
            SettingSchema::PROTECTION_IP_THRESHOLD => '10',
            SettingSchema::PROTECTION_IP_USER_THRESHOLD => '5',
            SettingSchema::PROTECTION_SPRAY_THRESHOLD => '4',
            SettingSchema::PROTECTION_WINDOW_MINUTES => '15',
            ...$overrides,
        ], 'tester');
    }

    private function seedFailures(string $ip, ?string $username, int $count): void
    {
        for ($i = 0; $i < $count; ++$i) {
            $this->events->recordFailedBackendLogin($username, null, null !== $username, false, $ip, 'agent', 'contao_backend_login');
        }
    }

    private function countEvents(EventType $type): int
    {
        return (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_event WHERE eventType = ?', [$type->value]);
    }

    public function testFreeNeverBlocksNoMatterHowManyFailures(): void
    {
        $this->enableProtection();
        $this->seedFailures('198.51.100.9', 'admin', 200);

        $gate = $this->gate(pro: false);

        self::assertTrue($gate->preAuthDecision('198.51.100.9')->allowed);
        self::assertNull($gate->assessAfterFailure('198.51.100.9', 'admin'));
        self::assertSame(0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_ip_block'));
    }

    public function testProButProtectionDisabledDoesNotInterfere(): void
    {
        // protection_enabled stays at its default (false)
        $this->seedFailures('198.51.100.9', 'admin', 200);

        self::assertTrue($this->gate(pro: true)->preAuthDecision('198.51.100.9')->allowed);
        self::assertSame(0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_ip_block'));
    }

    public function testATrustedSourceIsNeverBlocked(): void
    {
        $this->enableProtection([SettingSchema::PROTECTION_TRUSTED_SOURCES => "203.0.113.0/24"]);
        $this->seedFailures('203.0.113.50', 'admin', 200);

        $gate = $this->gate(pro: true);

        self::assertTrue($gate->preAuthDecision('203.0.113.50')->allowed);
        self::assertNull($gate->assessAfterFailure('203.0.113.50', 'admin'));
    }

    public function testSourceIpFloodIsBlockedAndThenRejectedCheaply(): void
    {
        $this->enableProtection();
        $this->seedFailures('198.51.100.9', 'root', 5);
        $this->seedFailures('198.51.100.9', 'admin', 5); // 10 total from this IP, cycling usernames

        $gate = $this->gate(pro: true);
        $block = $gate->assessAfterFailure('198.51.100.9', 'admin');

        self::assertNotNull($block);
        self::assertSame('source_ip', $block->ruleKey);

        $decision = $gate->preAuthDecision('198.51.100.9');
        self::assertFalse($decision->allowed);
        self::assertTrue($decision->blocked);
        self::assertGreaterThan(0, $decision->retryAfter);

        self::assertSame(1, $this->countEvents(EventType::SourceAutoBlocked));
    }

    public function testBruteForceBlocksTheSourceButNeverTouchesTheUserAccount(): void
    {
        $this->enableProtection();
        $userId = SqliteDatabase::addUser($this->connection, 'realadmin', admin: true);
        $before = $this->connection->fetchAssociative('SELECT * FROM tl_user WHERE id = ?', [$userId]);

        $this->seedFailures('198.51.100.20', 'realadmin', 5);

        $block = $this->gate(pro: true)->assessAfterFailure('198.51.100.20', 'realadmin');

        self::assertNotNull($block);
        self::assertSame('ip_username', $block->ruleKey);

        $after = $this->connection->fetchAssociative('SELECT * FROM tl_user WHERE id = ?', [$userId]);
        self::assertSame($before, $after, 'the Contao administrator account must be byte-for-byte unchanged (#6, #48)');
    }

    public function testPasswordSprayingIsTheStrongestSignal(): void
    {
        $this->enableProtection();
        foreach (['a', 'b', 'c', 'd'] as $u) {
            $this->seedFailures('198.51.100.30', $u, 1);
        }

        $block = $this->gate(pro: true)->assessAfterFailure('198.51.100.30', 'd');

        self::assertNotNull($block);
        self::assertSame('password_spray', $block->ruleKey);
        self::assertSame(1, $this->countEvents(EventType::PasswordSprayBlocked));
    }

    public function testDistributedTargetingDoesNotLockTheUsernameOrTheAccount(): void
    {
        $this->enableProtection();
        $userId = SqliteDatabase::addUser($this->connection, 'targeted', admin: true);

        // 8 different IPs, 2 failures each against the same username — none over any per-source threshold.
        for ($i = 1; $i <= 8; ++$i) {
            $this->seedFailures('198.51.100.'.$i, 'targeted', 2);
        }

        $gate = $this->gate(pro: true);

        for ($i = 1; $i <= 8; ++$i) {
            self::assertNull($gate->assessAfterFailure('198.51.100.'.$i, 'targeted'));
            self::assertTrue($gate->preAuthDecision('198.51.100.'.$i)->allowed);
        }

        self::assertSame(0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_ip_block'));
        self::assertNotNull($this->connection->fetchOne('SELECT username FROM tl_user WHERE id = '.$userId));
    }

    public function testAutomaticBlockingOffThrottlesButCreatesNoPersistentBlock(): void
    {
        $this->enableProtection([SettingSchema::PROTECTION_AUTO_BLOCK => '0']);
        $this->seedFailures('198.51.100.40', 'admin', 12);

        $decision = $this->gate(pro: true)->preAuthDecision('198.51.100.40');

        self::assertFalse($decision->allowed);
        self::assertFalse($decision->blocked, 'rate limited, not persistently blocked');
        self::assertGreaterThan(0, $decision->retryAfter);
        self::assertSame(0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_ip_block'));
    }

    public function testAttackModeBlocksSooner(): void
    {
        // Isolate the source-IP flood rule: keep the other thresholds well clear.
        $isolate = [
            SettingSchema::PROTECTION_IP_THRESHOLD => '20',
            SettingSchema::PROTECTION_IP_USER_THRESHOLD => '50',
            SettingSchema::PROTECTION_SPRAY_THRESHOLD => '50',
        ];
        $this->enableProtection($isolate);
        $this->seedFailures('198.51.100.50', 'admin', 6); // under 20, over 20/4 = 5

        self::assertNull($this->gate(pro: true)->assessAfterFailure('198.51.100.50', 'admin'), 'not blocked in normal mode');

        $this->enableProtection([...$isolate, SettingSchema::PROTECTION_ATTACK_MODE => '1']);

        self::assertNotNull($this->gate(pro: true)->assessAfterFailure('198.51.100.50', 'admin'), 'Attack Mode lowers the effective threshold');
    }

    public function testAFloodAgainstAnAlreadyBlockedSourceDoesNotCreateMoreEvents(): void
    {
        $this->enableProtection();
        $this->seedFailures('198.51.100.60', 'admin', 12);

        $gate = $this->gate(pro: true);
        $gate->assessAfterFailure('198.51.100.60', 'admin');

        for ($i = 0; $i < 300; ++$i) {
            $d = $gate->preAuthDecision('198.51.100.60');
            self::assertFalse($d->allowed);
        }

        self::assertSame(1, $this->countEvents(EventType::SourceAutoBlocked), 'one block, one event (#36)');
        self::assertSame(1, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_ip_block'));
        self::assertSame(300, (int) $this->connection->fetchOne("SELECT hitCount FROM tl_secsuite_ip_block WHERE ip = '198.51.100.60'"));
    }
}
