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
use Vtinnovations\ContaoSecuritySuite\Protection\IpBlockRecord;
use Vtinnovations\ContaoSecuritySuite\Protection\IpBlockRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\IpMatcher;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class IpBlockRepositoryTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private IpBlockRepository $repo;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-09-03 12:00:00'));
        $this->repo = new IpBlockRepository($this->connection, $this->clock, new IpMatcher());
    }

    public function testAutoBlockIsCreatedAndEnforced(): void
    {
        $outcome = $this->repo->autoBlock('203.0.113.9', IpBlockRecord::RULE_SOURCE_IP, 'flood', null, 900, 25, 0, false);

        self::assertNotNull($outcome);
        self::assertTrue($outcome->created);

        $enforced = $this->repo->enforcedBlockFor('203.0.113.9');
        self::assertNotNull($enforced);
        self::assertSame('203.0.113.9', $enforced->ip);
        self::assertSame(900, $enforced->remainingSeconds($this->clock->now()->getTimestamp()));
    }

    public function testASecondBreachExtendsTheSameRowRatherThanInsertingADuplicate(): void
    {
        $this->repo->autoBlock('203.0.113.9', IpBlockRecord::RULE_SOURCE_IP, 'flood', null, 900, 25, 0, false);
        $second = $this->repo->autoBlock('203.0.113.9', IpBlockRecord::RULE_SOURCE_IP, 'more flood', null, 3600, 60, 1, false);

        self::assertNotNull($second);
        self::assertFalse($second->created, 'the active block is extended, not duplicated');

        self::assertSame(1, (int) $this->connection->fetchOne("SELECT COUNT(*) FROM tl_secsuite_ip_block WHERE ip = '203.0.113.9'"));
        self::assertSame(3600, $this->repo->enforcedBlockFor('203.0.113.9')?->remainingSeconds($this->clock->now()->getTimestamp()));
    }

    public function testAnExpiredBlockStopsEnforcingImmediately(): void
    {
        $this->repo->autoBlock('203.0.113.9', IpBlockRecord::RULE_SOURCE_IP, 'flood', null, 60, 25, 0, false);

        $this->clock->set('+120 seconds');

        self::assertNull($this->repo->enforcedBlockFor('203.0.113.9'), 'the term passed — it must not be enforced any more');

        // ...even though the row is still 'active' until the sweep runs.
        self::assertSame(1, $this->repo->expireStale());
        self::assertSame('expired', $this->connection->fetchOne("SELECT status FROM tl_secsuite_ip_block WHERE ip = '203.0.113.9'"));
    }

    public function testRejectedHitsBumpCountersWithoutNewRows(): void
    {
        $block = $this->repo->autoBlock('203.0.113.9', IpBlockRecord::RULE_SOURCE_IP, 'flood', null, 900, 25, 0, false);

        for ($i = 0; $i < 500; ++$i) {
            $this->repo->registerRejectedHit($block->record->id);
        }

        self::assertSame(1, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_ip_block'));
        self::assertSame(500, (int) $this->connection->fetchOne('SELECT hitCount FROM tl_secsuite_ip_block WHERE id = '.$block->record->id));
    }

    public function testEscalationCountAndLift(): void
    {
        $this->repo->autoBlock('203.0.113.9', IpBlockRecord::RULE_SOURCE_IP, 'r', null, 60, 5, 0, false);
        $this->clock->set('+3600 seconds');
        $this->repo->expireStale();
        $this->repo->autoBlock('203.0.113.9', IpBlockRecord::RULE_SOURCE_IP, 'r', null, 60, 5, 1, false);

        self::assertSame(2, $this->repo->priorAutoBlockCount('203.0.113.9'));

        $active = $this->repo->activeBlocks();
        self::assertCount(1, $active);
        $this->repo->lift($active[0]->id, 'admin', 'reviewed');
        self::assertNull($this->repo->enforcedBlockFor('203.0.113.9'));
    }

    public function testNetworkBlockContainsAnIp(): void
    {
        $this->repo->manualBlock('203.0.113.0/24', 'range', 'admin', 0);

        $hit = $this->repo->enforcedBlockFor('203.0.113.77');
        self::assertNotNull($hit);
        self::assertTrue($hit->isNetwork());
        self::assertTrue($hit->isPermanent());
        self::assertNull($this->repo->enforcedBlockFor('203.0.114.1'));
    }

    public function testPurgeKeepsActiveAndRecentFinishedBlocks(): void
    {
        $this->repo->autoBlock('203.0.113.1', IpBlockRecord::RULE_SOURCE_IP, 'r', null, 60, 5, 0, false);
        $this->clock->set('+3600 seconds');
        $this->repo->expireStale();
        $this->repo->autoBlock('203.0.113.2', IpBlockRecord::RULE_SOURCE_IP, 'r', null, 3600, 5, 0, false);

        self::assertSame(0, $this->repo->purgeOlderThan($this->clock->now()->modify('-1 hour')));

        $this->clock->set('+90 days');
        self::assertSame(1, $this->repo->purgeOlderThan($this->clock->now()->modify('-30 days')), 'the finished one is gone');
        self::assertSame(1, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_ip_block'));
    }
}
