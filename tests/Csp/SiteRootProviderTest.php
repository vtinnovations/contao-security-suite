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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Csp;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class SiteRootProviderTest extends TestCase
{
    private Connection $connection;
    private SiteRootProvider $provider;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->provider = new SiteRootProvider($this->connection);
    }

    public function testListsOnlyWebsiteRootsWithTheirNativeState(): void
    {
        SqliteDatabase::addRoot($this->connection, 'example.com', csp: true, title: 'English', cspPolicy: "default-src 'self'; frame-src https://youtube.com");
        SqliteDatabase::addRoot($this->connection, 'example.de', title: 'Deutsch', language: 'de');
        SqliteDatabase::addPage($this->connection, 'regular', 'Ordinary content page');

        $roots = $this->provider->roots();

        self::assertCount(2, $roots);
        self::assertSame('example.com', $roots[0]->dns);
        self::assertTrue($roots[0]->enableCsp);
        self::assertStringContainsString('youtube.com', $roots[0]->csp);
        self::assertFalse($roots[1]->enableCsp);
        self::assertSame('de', $roots[1]->language);
    }

    public function testIsWebsiteRootRejectsNonRootsAndBadIds(): void
    {
        $rootId = SqliteDatabase::addRoot($this->connection, 'example.com');
        $pageId = SqliteDatabase::addPage($this->connection);

        self::assertTrue($this->provider->isWebsiteRoot($rootId));
        self::assertFalse($this->provider->isWebsiteRoot($pageId));
        self::assertFalse($this->provider->isWebsiteRoot(0));
        self::assertFalse($this->provider->isWebsiteRoot(-5));
        self::assertFalse($this->provider->isWebsiteRoot(999999));
    }

    public function testFindReturnsNullForANonRoot(): void
    {
        $pageId = SqliteDatabase::addPage($this->connection);

        self::assertNull($this->provider->find($pageId));
    }

    public function testFailsSafeWhenTheTableIsMissing(): void
    {
        $bare = SqliteDatabase::create();
        $bare->executeStatement('DROP TABLE tl_page');
        $provider = new SiteRootProvider($bare);

        self::assertSame([], $provider->roots());
        self::assertNull($provider->find(1));
        self::assertFalse($provider->isWebsiteRoot(1));
    }
}
