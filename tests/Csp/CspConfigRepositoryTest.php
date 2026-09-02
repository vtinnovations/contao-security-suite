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
use Vtinnovations\ContaoSecuritySuite\Csp\CspBuildRequest;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class CspConfigRepositoryTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private CspConfigRepository $repository;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));
        $this->repository = new CspConfigRepository($this->connection, $this->clock);
    }

    public function testAFreshPageHasAnEmptyDefaultConfig(): void
    {
        $config = $this->repository->forPage(42);

        self::assertSame(42, $config->pageId);
        self::assertFalse($config->managed);
        self::assertTrue($config->includeBaseline);
        self::assertSame([], $config->presets);
    }

    public function testDraftsForDifferentRootsAreCompletelyIndependent(): void
    {
        $this->repository->saveDraft(1, new CspBuildRequest(
            selectedPresets: [['id' => 'youtube', 'options' => []]],
            customRules: 'connect-src https://api-a.example.com',
        ), 'alice');

        $this->repository->saveDraft(2, new CspBuildRequest(
            selectedPresets: [['id' => 'vimeo', 'options' => []]],
            customRules: 'connect-src https://api-b.example.com',
        ), 'bob');

        $a = $this->repository->forPage(1);
        $b = $this->repository->forPage(2);

        self::assertSame(['youtube'], $a->selectedPresetIds());
        self::assertSame('connect-src https://api-a.example.com', $a->customRules);
        self::assertSame(['vimeo'], $b->selectedPresetIds());
        self::assertSame('connect-src https://api-b.example.com', $b->customRules);
    }

    public function testSaveDraftUpsertsWithoutChangingManagedState(): void
    {
        $this->repository->saveDraft(1, new CspBuildRequest(selectedPresets: [['id' => 'youtube', 'options' => []]]), 'alice');
        $this->repository->markApplied(1, "default-src 'self'", 'alice');
        self::assertTrue($this->repository->forPage(1)->managed);

        $this->repository->saveDraft(1, new CspBuildRequest(selectedPresets: [['id' => 'vimeo', 'options' => []]]), 'alice');
        $config = $this->repository->forPage(1);

        self::assertTrue($config->managed, 'a draft save must not un-manage a root');
        self::assertSame(['vimeo'], $config->selectedPresetIds());
    }

    public function testMarkAppliedAndUnmanaged(): void
    {
        $this->repository->saveDraft(1, new CspBuildRequest(), 'alice');

        $this->repository->markApplied(1, "default-src 'self'; object-src 'none'", 'alice');
        $applied = $this->repository->forPage(1);
        self::assertTrue($applied->managed);
        self::assertSame("default-src 'self'; object-src 'none'", $applied->compiledPolicy);
        self::assertNotNull($applied->appliedAt);

        $this->repository->markUnmanaged(1, 'bob');
        self::assertFalse($this->repository->forPage(1)->managed);

        self::assertCount(0, array_filter($this->repository->allManaged(), static fn ($c) => 1 === $c->pageId));
    }

    public function testFailsSafeWhenTheTableIsMissing(): void
    {
        $bare = SqliteDatabase::create();
        $bare->executeStatement('DROP TABLE tl_secsuite_csp_config');
        $repository = new CspConfigRepository($bare, $this->clock);

        self::assertFalse($repository->forPage(1)->managed);
        self::assertSame([], $repository->allManaged());
        $repository->saveDraft(1, new CspBuildRequest(), 'x'); // no exception
    }
}
