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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Edition;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Edition\EditionResolver;
use Vtinnovations\ContaoSecuritySuite\Persistence\EditionNotes;
use Vtinnovations\ContaoSecuritySuite\Persistence\EditionRecordStore;
use Vtinnovations\ContaoSecuritySuite\Persistence\EditionTombstone;
use Vtinnovations\ContaoSecuritySuite\Security\CanonicalForm;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SignedRecordFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * The signed online-refresh lease. Push delivery of a revocation cannot be guaranteed, so a
 * protected paid entitlement carries `license_refresh_required_at` / `license_grace_until`. Before
 * the grace cutoff the local state operates normally; past it, with no verification since the
 * refresh point, paid capability fails closed. A record with no lease fields never fails closed on
 * an unreachable vendor.
 */
final class EditionLeaseTest extends TestCase
{
    private SignedRecordFactory $factory;
    private Connection $connection;
    private string $dir;

    protected function setUp(): void
    {
        if (!SignedRecordFactory::isSupported()) {
            self::markTestSkipped('The sodium extension is not available.');
        }

        $this->factory = new SignedRecordFactory();
        $this->connection = SqliteDatabase::create();
        SqliteDatabase::addRoot($this->connection, SignedRecordFactory::HOST, fallback: true);

        $this->dir = sys_get_temp_dir().'/css-lease-'.bin2hex(random_bytes(6));
        @mkdir($this->dir.'/var/contao_security_suite/state', 0777, true);
    }

    /**
     * @param array<string, mixed> $recordOverrides
     */
    private function resolve(array $recordOverrides, ?int $verifiedAt): EditionResolver
    {
        file_put_contents(
            $this->dir.'/var/contao_security_suite/state/record.json',
            $this->factory->recordBytes($recordOverrides),
        );

        if (null !== $verifiedAt) {
            file_put_contents(
                $this->dir.'/var/contao_security_suite/state/notes.json',
                json_encode(['verified_at' => $verifiedAt]),
            );
        }

        return new EditionResolver(
            new EditionRecordStore($this->dir),
            new CanonicalForm(),
            $this->factory->anchors(),
            $this->factory->hosts($this->connection, SignedRecordFactory::HOST),
            new EditionNotes($this->dir),
            new EditionTombstone($this->dir),
        );
    }

    public function testInsideTheGraceWindowThePaidStateOperatesNormally(): void
    {
        $now = time();
        $state = $this->resolve([
            'license_refresh_required_at' => $now - 100,
            'license_grace_until' => $now + 1000,
        ], $now - 5000)->state();

        self::assertTrue($state->valid);
        self::assertTrue($state->isPaid());
    }

    public function testPastTheGraceCutoffWithNoRecentVerificationItFailsClosed(): void
    {
        $now = time();
        $state = $this->resolve([
            'license_refresh_required_at' => $now - 1000,
            'license_grace_until' => $now - 100,
        ], $now - 5000)->state();

        self::assertFalse($state->valid);
        self::assertSame('lease_expired', $this->reason($state));
    }

    public function testAVerificationAfterTheRefreshPointKeepsItAlive(): void
    {
        $now = time();
        $state = $this->resolve([
            'license_refresh_required_at' => $now - 1000,
            'license_grace_until' => $now - 100,
        ], $now - 50)->state();

        self::assertTrue($state->valid, 'a fresh verification lifts the lease');
        self::assertTrue($state->isPaid());
    }

    public function testARecordWithoutLeaseFieldsNeverFailsClosed(): void
    {
        $state = $this->resolve([], 0)->state();

        self::assertTrue($state->valid);
        self::assertTrue($state->isPaid());
    }

    private function reason(object $state): string
    {
        return $state->reason;
    }
}
