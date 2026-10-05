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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Persistence;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Persistence\EditionTombstone;

/**
 * The durable rollback floor: the highest authoritative version ever accepted, and its status. It
 * only ever moves forward, and a negative status at a version can never be turned positive at the
 * same version.
 */
final class EditionTombstoneTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/css-tomb-'.bin2hex(random_bytes(6));
        @mkdir($this->dir.'/var/contao_security_suite/state', 0777, true);
    }

    private function store(): EditionTombstone
    {
        return new EditionTombstone($this->dir);
    }

    public function testItStartsEmpty(): void
    {
        self::assertNull($this->store()->current());
        self::assertSame(0, $this->store()->version());
        self::assertSame('', $this->store()->status());
        self::assertFalse($this->store()->isNegative());
    }

    public function testItRecordsANegativeStateWithItsSignedBytes(): void
    {
        self::assertTrue($this->store()->remember(12, 'revoked', 'a.example.com', '{"signed":"bytes"}', ['k' => 'v']));

        $current = $this->store()->current();

        self::assertSame(12, $current['version']);
        self::assertSame('revoked', $current['status']);
        self::assertSame('a.example.com', $current['domain']);
        self::assertSame('{"signed":"bytes"}', $current['record']);
        self::assertSame(['k' => 'v'], $current['seal']);
        self::assertTrue($this->store()->isNegative());
    }

    public function testALowerVersionIsRefused(): void
    {
        $this->store()->remember(12, 'revoked', 'a.example.com', '{}');

        self::assertFalse($this->store()->remember(11, 'valid', 'a.example.com'));
        self::assertSame(12, $this->store()->version());
        self::assertSame('revoked', $this->store()->status());
    }

    public function testANegativeStatusCannotBeTurnedPositiveAtTheSameVersion(): void
    {
        $this->store()->remember(12, 'revoked', 'a.example.com', '{}');

        self::assertFalse($this->store()->remember(12, 'valid', 'a.example.com'));
        self::assertSame('revoked', $this->store()->status());
    }

    public function testANewerVersionAdvancesTheFloor(): void
    {
        $this->store()->remember(12, 'revoked', 'a.example.com', '{}');

        self::assertTrue($this->store()->remember(20, 'valid', 'a.example.com'));
        self::assertSame(20, $this->store()->version());
        self::assertSame('valid', $this->store()->status());
        self::assertFalse($this->store()->isNegative());
        self::assertNull($this->store()->current()['record'], 'a positive floor keeps no record bytes');
    }

    public function testAPositiveFloorDoesNotKeepRecordBytesOrSeal(): void
    {
        $this->store()->remember(5, 'valid', 'a.example.com', '{"should":"not be kept"}', ['seal' => true]);

        self::assertNull($this->store()->current()['record']);
        self::assertNull($this->store()->current()['seal']);
    }

    public function testAnInvalidStatusIsRefused(): void
    {
        self::assertFalse($this->store()->remember(5, 'nonsense', 'a.example.com'));
        self::assertNull($this->store()->current());
    }

    public function testAForeignSlugFileIsIgnored(): void
    {
        file_put_contents(
            $this->dir.'/var/contao_security_suite/state/tombstone.json',
            json_encode(['version' => 99, 'status' => 'revoked', 'slug' => 'some-other-product']),
        );

        self::assertNull($this->store()->current());
        self::assertSame(0, $this->store()->version());
    }

    public function testClearRemovesIt(): void
    {
        $this->store()->remember(12, 'revoked', 'a.example.com', '{}');
        $this->store()->clear();

        self::assertNull($this->store()->current());
    }
}
