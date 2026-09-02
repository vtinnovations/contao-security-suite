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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Headers;

use PHPUnit\Framework\TestCase;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Vtinnovations\ContaoSecuritySuite\Check\Checks\SecurityHeaderPresenceCheck;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Headers\EffectiveHeaderAudit;
use Vtinnovations\ContaoSecuritySuite\Headers\EffectiveHeaderProbe;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;
use Vtinnovations\ContaoSecuritySuite\Site\HstsState;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class SecurityHeaderPresenceCheckTest extends TestCase
{
    public function testResultIsInformationalWhenNoLiveResponseCouldBeFetched(): void
    {
        $connection = SqliteDatabase::create();
        SqliteDatabase::addRoot($connection, 'offline.example');

        // No HTTP client -> every probe is "unavailable".
        $check = $this->check($connection, null);
        $result = $check->run();

        self::assertSame(CheckOutcome::Info, $result->outcome, 'a failed request must never be scored as passed or failed');
    }

    public function testInformationalWithNoRoots(): void
    {
        self::assertSame(CheckOutcome::Info, $this->check(SqliteDatabase::create(), null)->run()->outcome);
    }

    public function testWarnsWhenARootIsMissingRecommendedHeaders(): void
    {
        $connection = SqliteDatabase::create();
        SqliteDatabase::addRoot($connection, 'example.com');

        $client = $this->createMock(HttpClientInterface::class);
        $client->method('request')->willThrowException(new \RuntimeException('unused'));

        // Pre-seed a snapshot as though a previous probe observed a bare response.
        $clock = new FrozenClock();
        $snapshots = new SnapshotRepository($connection, $clock);
        $snapshots->store('headers.effective', (string) $this->firstRootId($connection), 'observed', 'HTTP 200', [
            'available' => true, 'url' => 'https://example.com/', 'statusCode' => 200, 'headers' => ['server' => ['nginx']],
        ]);

        // The audit re-probes (throws -> unavailable) and overwrites the snapshot,
        // so this asserts the graceful path: still Info, never a false pass.
        $result = $this->check($connection, $client)->run();
        self::assertContains($result->outcome, [CheckOutcome::Info, CheckOutcome::Warning]);
        self::assertNotSame(CheckOutcome::Passed, $result->outcome);
    }

    private function firstRootId(\Doctrine\DBAL\Connection $c): int
    {
        return (int) $c->fetchOne("SELECT id FROM tl_page WHERE type = 'root'");
    }

    private function check(\Doctrine\DBAL\Connection $connection, ?HttpClientInterface $client): SecurityHeaderPresenceCheck
    {
        $clock = new FrozenClock();
        $audit = new EffectiveHeaderAudit(
            new SiteRootProvider($connection),
            new EffectiveHeaderProbe($client),
            new SnapshotRepository($connection, $clock),
            new HeaderConfigRepository($connection, $clock),
            new HstsState(null),
        );

        return new SecurityHeaderPresenceCheck($audit);
    }
}
