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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Extensions;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Check\Checks\ComposerIntegrityCheck;
use Vtinnovations\ContaoSecuritySuite\Check\Checks\DependencyVulnerabilityCheck;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Extensions\AuditReport;
use Vtinnovations\ContaoSecuritySuite\Extensions\ComposerAuditRunner;
use Vtinnovations\ContaoSecuritySuite\Extensions\ComposerInventory;
use Vtinnovations\ContaoSecuritySuite\Extensions\ComposerIntegrityAnalyzer;
use Vtinnovations\ContaoSecuritySuite\Extensions\DependencyAudit;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class DependencyAuditTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/secsuite-ext-'.bin2hex(random_bytes(4));
        mkdir($this->dir.'/vendor/composer', 0o755, true);
    }

    protected function tearDown(): void
    {
        $rii = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($rii as $file) {
            $file->isDir() ? @rmdir($file->getPathname()) : @unlink($file->getPathname());
        }
        @rmdir($this->dir);
    }

    public function testVulnerabilityCheckIsInformationalNotHealthyWhenAuditCannotRun(): void
    {
        // No composer binary reachable AND our runner returns UNAVAILABLE for a
        // dir with no composer.json — assert the check never claims "healthy".
        $audit = $this->audit();
        $report = $audit->run();

        if (AuditReport::COMPLETED === $report->status) {
            self::markTestSkipped('Composer is installed and reachable in this environment.');
        }

        $result = (new DependencyVulnerabilityCheck($audit))->run();
        self::assertSame(CheckOutcome::Info, $result->outcome, 'a non-completing audit must never be scored as passed');
        self::assertStringContainsStringIgnoringCase('unknown', $result->summary);
    }

    public function testCachedReportRoundTrips(): void
    {
        $clock = new FrozenClock();
        $connection = SqliteDatabase::create();
        $snapshots = new SnapshotRepository($connection, $clock);
        $snapshots->store(DependencyAudit::SNAPSHOT_KIND, '', 'clean', '0 advisories', [
            'status' => AuditReport::COMPLETED, 'advisories' => [], 'message' => 'ok', 'ranAt' => $clock->now()->getTimestamp(),
        ]);

        $audit = new DependencyAudit(new ComposerAuditRunner($this->dir), $snapshots, new SecurityEventRepository($connection, $clock), \Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory::create($connection, $clock), $clock);

        self::assertNotNull($audit->cached());
        self::assertFalse($audit->cached()->hasVulnerabilities());
    }

    public function testComposerIntegrityFlagsMissingLock(): void
    {
        file_put_contents($this->dir.'/composer.json', '{"name":"x/y","require":{}}');

        $result = (new ComposerIntegrityCheck(new ComposerIntegrityAnalyzer($this->dir)))->run();

        self::assertContains($result->outcome, [CheckOutcome::Failed, CheckOutcome::Warning]);
    }

    public function testInventoryReadsRealProjectMetadata(): void
    {
        $inventory = new ComposerInventory(\dirname(__DIR__, 2));

        self::assertTrue($inventory->isAvailable());
        self::assertNotEmpty($inventory->packages());
        self::assertNotNull($inventory->contaoCoreVersion());
    }

    private function audit(): DependencyAudit
    {
        $clock = new FrozenClock();
        $connection = SqliteDatabase::create();

        return new DependencyAudit(
            new ComposerAuditRunner($this->dir),
            new SnapshotRepository($connection, $clock),
            new SecurityEventRepository($connection, $clock),
            \Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory::create($connection, $clock),
            $clock,
        );
    }
}
