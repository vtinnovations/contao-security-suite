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

namespace Vtinnovations\ContaoSecuritySuite\Tests\LoginIntelligence;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Enum\LoginThreatKind;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\LoginIntelligence\LoginThreatAnalyzer;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserLookup;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class LoginThreatAnalyzerTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private SecurityEventRepository $events;
    private LoginThreatAnalyzer $analyzer;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));
        $this->events = new SecurityEventRepository($this->connection, $this->clock);
        $this->analyzer = new LoginThreatAnalyzer($this->events, new BackendUserLookup($this->connection), $this->clock);
    }

    private function recordFail(string $user, string $ip): void
    {
        $this->clock->set('+1 minute');
        $this->events->recordFailedBackendLogin($user, null, false, false, $ip, null, null);
    }

    public function testNoThreatWhenActivityIsBelowThreshold(): void
    {
        for ($i = 0; $i < 5; ++$i) {
            $this->recordFail('admin', '1.1.1.1');
        }

        self::assertNull($this->analyzer->analyse());
    }

    public function testManyFailuresOneUsernameFewIpsIsBruteForce(): void
    {
        for ($i = 0; $i < 15; ++$i) {
            $this->recordFail('admin', '1.1.1.1');
        }

        $threat = $this->analyzer->analyse();

        self::assertNotNull($threat);
        self::assertSame(LoginThreatKind::BruteForce, $threat->kind);
        self::assertSame('admin', $threat->username);
        self::assertSame(15, $threat->attempts);
    }

    public function testManyFailuresOneUsernameManyIpsIsCredentialStuffing(): void
    {
        foreach (['1.1.1.1', '2.2.2.2', '3.3.3.3', '4.4.4.4'] as $ip) {
            for ($i = 0; $i < 4; ++$i) {
                $this->recordFail('xyz', $ip);
            }
        }

        $threat = $this->analyzer->analyse();

        self::assertNotNull($threat);
        self::assertSame(LoginThreatKind::CredentialStuffing, $threat->kind);
        self::assertSame(4, $threat->distinctIps);
        self::assertSame(16, $threat->attempts);
    }

    public function testOneIpManyUsernamesIsPasswordSpraying(): void
    {
        foreach (['a', 'b', 'c', 'd', 'e', 'f'] as $user) {
            $this->recordFail($user, '9.9.9.9');
            $this->recordFail($user, '9.9.9.9');
        }

        $threat = $this->analyzer->analyse();

        self::assertNotNull($threat);
        self::assertSame(LoginThreatKind::PasswordSpraying, $threat->kind);
        self::assertSame('9.9.9.9', $threat->ip);
        self::assertSame(6, $threat->distinctUsernames);
    }

    public function testAttacksAgainstAValidAdministratorRaiseSeverity(): void
    {
        SqliteDatabase::addUser($this->connection, 'realadmin', admin: true);

        for ($i = 0; $i < 30; ++$i) {
            $this->recordFail('realadmin', '1.1.1.1');
        }

        $threat = $this->analyzer->analyse();

        self::assertNotNull($threat);
        self::assertTrue($threat->targetIsAdmin);
        self::assertSame(Severity::Critical, $threat->severity);
    }

    public function testOldFailuresOutsideTheWindowAreIgnored(): void
    {
        $this->clock->at('2026-08-01 12:00:00');
        for ($i = 0; $i < 20; ++$i) {
            $this->recordFail('admin', '1.1.1.1');
        }
        $this->clock->at('2026-08-29 12:00:00');

        self::assertNull($this->analyzer->analyse());
    }

    public function testAnalyseAllReturnsEveryClusterMostSevereFirst(): void
    {
        \Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase::addUser($this->connection, 'realadmin', admin: true);

        for ($i = 0; $i < 30; ++$i) {
            $this->recordFail('realadmin', '1.1.1.1');   // brute-force on an admin -> Critical
        }
        for ($i = 0; $i < 12; ++$i) {
            $this->recordFail('ghost', '9.9.9.9');       // brute-force on a nonexistent user -> Low
        }

        $threats = $this->analyzer->analyseAll();

        self::assertGreaterThanOrEqual(2, \count($threats));
        self::assertSame('realadmin', $threats[0]->username);
        self::assertSame(Severity::Critical, $threats[0]->severity);
        self::assertGreaterThanOrEqual($threats[1]->severity->rank(), $threats[0]->severity->rank());
    }
}
