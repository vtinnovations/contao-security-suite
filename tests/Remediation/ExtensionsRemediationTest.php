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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Remediation;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Extensions\Advisory;
use Vtinnovations\ContaoSecuritySuite\Extensions\AuditReport;
use Vtinnovations\ContaoSecuritySuite\Extensions\ComposerAuditRunner;
use Vtinnovations\ContaoSecuritySuite\Extensions\ComposerIntegrityAnalyzer;
use Vtinnovations\ContaoSecuritySuite\Extensions\ComposerInventory;
use Vtinnovations\ContaoSecuritySuite\Extensions\ComposerRunner;
use Vtinnovations\ContaoSecuritySuite\Extensions\DependencyAudit;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;
use Vtinnovations\ContaoSecuritySuite\Remediation\Guidance\ExtensionGuidance;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\ComposerIntegrityRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\ComposerUpdateRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * Extensions remediation: only a constrained, dry-run-guarded, backed-up `composer update <pkg>`;
 * resolved only when a fresh composer audit proves the advisory is gone.
 */
final class ExtensionsRemediationTest extends TestCase
{
    private string $dir;
    private Connection $connection;
    private FrozenClock $clock;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/secsuite-ext-'.bin2hex(random_bytes(4));
        mkdir($this->dir.'/vendor/composer', 0o755, true);
        file_put_contents($this->dir.'/composer.json', json_encode(['require' => ['vendor/pkg' => '^1.0']]));
        file_put_contents($this->dir.'/composer.lock', json_encode(['packages' => [['name' => 'vendor/pkg', 'version' => '1.0.0']], 'packages-dev' => []]));
        file_put_contents($this->dir.'/vendor/composer/installed.json', json_encode(['packages' => [['name' => 'vendor/pkg', 'version' => '1.0.0']]]));

        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-09-01 12:00:00'));
    }

    protected function tearDown(): void
    {
        $rii = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);

        foreach ($rii as $file) {
            $file->isDir() ? @rmdir($file->getPathname()) : @unlink($file->getPathname());
        }

        @rmdir($this->dir);
    }

    private function finding(string $key): FindingRecord
    {
        return new FindingRecord(1, $key, 'extensions', Severity::High, FindingStatus::Open, 't', 's', [], null, RemediationType::Manual, 25, new \DateTimeImmutable(), new \DateTimeImmutable(), null);
    }

    private function advisory(string $package = 'vendor/pkg'): Advisory
    {
        return new Advisory($package, '1.0.0', 'ADV-1', 'CVE-2026-1', 'Bad bug', '>=1.0,<1.0.1', 'high', null, null);
    }

    private function storeAudit(AuditReport $report): DependencyAudit
    {
        $snapshots = new SnapshotRepository($this->connection, $this->clock);
        $snapshots->store(DependencyAudit::SNAPSHOT_KIND, '', 'vulnerable', 'x', $report->toArray());

        return new DependencyAudit(
            new ComposerAuditRunner($this->dir),
            $snapshots,
            new SecurityEventRepository($this->connection, $this->clock),
            SettingsFactory::create($this->connection, $this->clock),
            $this->clock,
        );
    }

    /**
     * @param list<array{exitCode: int, stdout: string, stderr: string, timedOut: bool}> $script
     */
    private function runner(array $script, bool $available = true, ?\Closure $onRun = null): FakeComposerRunner
    {
        return new FakeComposerRunner($this->dir, $script, $available, $onRun);
    }

    private function auditRunner(AuditReport $report): ComposerAuditRunner
    {
        return new class($this->dir, $report) extends ComposerAuditRunner {
            public function __construct(string $dir, private AuditReport $report)
            {
                parent::__construct($dir);
            }

            public function run(int $now, bool $networkEnabled = true): AuditReport
            {
                return $this->report;
            }
        };
    }

    private function handler(ComposerRunner $composer, AuditReport $stored, AuditReport $fresh): ComposerUpdateRemediationHandler
    {
        return new ComposerUpdateRemediationHandler(
            $this->storeAudit($stored),
            $this->auditRunner($fresh),
            new ComposerInventory($this->dir),
            $composer,
            $this->dir,
        );
    }

    private function vulnerable(): AuditReport
    {
        return new AuditReport(AuditReport::COMPLETED, [$this->advisory()], 'ok', time());
    }

    private function clean(): AuditReport
    {
        return new AuditReport(AuditReport::COMPLETED, [], 'ok', time());
    }

    private function dry(string $lines): array
    {
        return ['exitCode' => 0, 'stdout' => $lines, 'stderr' => '', 'timedOut' => false];
    }

    private function ok(): array
    {
        return ['exitCode' => 0, 'stdout' => '', 'stderr' => '', 'timedOut' => false];
    }

    // ---- vulnerable packages --------------------------------------------------------------

    public function testItIsOnlyOfferedForAnActualCompletedAdvisoryAudit(): void
    {
        $handler = $this->handler($this->runner([]), new AuditReport(AuditReport::UNAVAILABLE, [], 'offline', time()), $this->clean());

        self::assertSame(RemediationClass::AutoConfirm, $handler->class());
        self::assertFalse($handler->canRun($this->finding('extensions.known_vulnerabilities'))->eligible, '"unavailable" is not a target');
    }

    public function testItNeedsComposerAndWritableFiles(): void
    {
        $handler = $this->handler($this->runner([], available: false), $this->vulnerable(), $this->clean());
        $eligibility = $handler->canRun($this->finding('extensions.known_vulnerabilities'));

        self::assertFalse($eligibility->eligible);
        self::assertStringContainsString('Composer', (string) $eligibility->reason);
    }

    public function testItRunsADryRunFirstThenAConstrainedUpdateOfOnlyTheVulnerablePackage(): void
    {
        $composer = $this->runner(
            [$this->dry("  - Upgrading vendor/pkg (1.0.0 => 1.0.1)\n"), $this->ok()],
            onRun: function (array $args): void {
                if (!\in_array('--dry-run', $args, true)) {
                    file_put_contents($this->dir.'/composer.lock', '{"packages":[{"name":"vendor/pkg","version":"1.0.1"}]}');
                }
            },
        );
        $handler = $this->handler($composer, $this->vulnerable(), $this->clean());
        $finding = $this->finding('extensions.known_vulnerabilities');

        self::assertTrue($handler->canRun($finding)->eligible);
        $application = $handler->apply($finding, 'admin');

        self::assertCount(2, $composer->calls);
        self::assertContains('--dry-run', $composer->calls[0]);
        self::assertNotContains('--dry-run', $composer->calls[1]);

        foreach ($composer->calls as $args) {
            self::assertSame('update', $args[0]);
            self::assertContains('vendor/pkg', $args, 'an unrestricted "composer update" must never be run');
            self::assertContains('--no-scripts', $args);
            self::assertContains('--no-plugins', $args);
        }

        self::assertTrue($application->rollbackAvailable);
        self::assertSame('vendor/pkg', $application->snapshot['packages'][0]);
        self::assertTrue($handler->verify($finding)->isVerified());
    }

    public function testItRefusesAPlanThatRemovesOrDowngradesOrTouchesCoreOrIsTooBroad(): void
    {
        foreach ([
            "  - Removing other/pkg (1.0.0)\n  - Upgrading vendor/pkg (1.0.0 => 1.0.1)\n",
            "  - Downgrading other/pkg (2.0.0 => 1.0.0)\n  - Upgrading vendor/pkg (1.0.0 => 1.0.1)\n",
            "  - Upgrading vendor/pkg (1.0.0 => 1.0.1)\n  - Upgrading contao/core-bundle (5.3.0 => 5.4.0)\n",
            implode('', array_map(static fn (int $i): string => "  - Upgrading some/p{$i} (1.0.0 => 1.1.0)\n", range(1, 14))),
        ] as $plan) {
            $composer = $this->runner([$this->dry($plan)]);
            $handler = $this->handler($composer, $this->vulnerable(), $this->clean());

            try {
                $handler->apply($this->finding('extensions.known_vulnerabilities'), 'admin');
                self::fail('the broad plan must be refused');
            } catch (\RuntimeException) {
                self::assertCount(1, $composer->calls, 'only the dry run executed — nothing was changed');
            }
        }
    }

    public function testANothingToUpdateDryRunExplainsTheConstraintAndChangesNothing(): void
    {
        $composer = $this->runner([$this->dry("Nothing to modify in lock file\n")]);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('constraint');
        $this->handler($composer, $this->vulnerable(), $this->clean())->apply($this->finding('extensions.known_vulnerabilities'), 'admin');
    }

    public function testAFailedUpdateRestoresComposerJsonAndLock(): void
    {
        $lockBefore = (string) file_get_contents($this->dir.'/composer.lock');
        $composer = $this->runner(
            [$this->dry("  - Upgrading vendor/pkg (1.0.0 => 1.0.1)\n"), ['exitCode' => 2, 'stdout' => '', 'stderr' => 'conflict', 'timedOut' => false]],
            onRun: function (array $args): void {
                if (!\in_array('--dry-run', $args, true)) {
                    file_put_contents($this->dir.'/composer.lock', 'half-written');
                }
            },
        );

        try {
            $this->handler($composer, $this->vulnerable(), $this->clean())->apply($this->finding('extensions.known_vulnerabilities'), 'admin');
            self::fail('a failed update must throw');
        } catch (\RuntimeException) {
            self::assertSame($lockBefore, file_get_contents($this->dir.'/composer.lock'));
        }
    }

    public function testVerificationNeedsAFreshAuditWithNoAdvisoryLeft(): void
    {
        $finding = $this->finding('extensions.known_vulnerabilities');

        self::assertFalse($this->handler($this->runner([]), $this->vulnerable(), $this->vulnerable())->verify($finding)->isVerified());
        self::assertFalse($this->handler($this->runner([]), $this->vulnerable(), new AuditReport(AuditReport::UNAVAILABLE, [], 'offline', time()))->verify($finding)->isVerified(), '"could not run" is never "fixed"');
        self::assertTrue($this->handler($this->runner([]), $this->vulnerable(), $this->clean())->verify($finding)->isVerified());
    }

    public function testRollbackRestoresTheBackedUpFilesAndReinstalls(): void
    {
        $lockBefore = (string) file_get_contents($this->dir.'/composer.lock');
        $composer = $this->runner(
            [$this->dry("  - Upgrading vendor/pkg (1.0.0 => 1.0.1)\n"), $this->ok(), $this->ok()],
            onRun: function (array $args): void {
                if ('update' === $args[0] && !\in_array('--dry-run', $args, true)) {
                    file_put_contents($this->dir.'/composer.lock', '{"changed":true}');
                }
            },
        );
        $handler = $this->handler($composer, $this->vulnerable(), $this->clean());
        $finding = $this->finding('extensions.known_vulnerabilities');
        $application = $handler->apply($finding, 'admin');

        self::assertNotSame($lockBefore, file_get_contents($this->dir.'/composer.lock'));

        $handler->rollback($finding, $application->snapshot, 'admin');

        self::assertSame($lockBefore, file_get_contents($this->dir.'/composer.lock'));
        self::assertSame('install', $composer->calls[2][0]);
    }

    public function testATamperedBackupReferenceIsRejected(): void
    {
        $handler = $this->handler($this->runner([]), $this->vulnerable(), $this->clean());

        $this->expectException(\RuntimeException::class);
        $handler->rollback($this->finding('extensions.known_vulnerabilities'), ['backup' => '../../etc'], 'admin');
    }

    // ---- guidance: transitive + abandoned -------------------------------------------------

    public function testATransitiveVulnerabilityNamesItsParentAndTheExactCommand(): void
    {
        file_put_contents($this->dir.'/composer.lock', json_encode(['packages' => [
            ['name' => 'parent/lib', 'version' => '2.0.0', 'require' => ['vendor/transitive' => '^1.0']],
            ['name' => 'vendor/transitive', 'version' => '1.0.0'],
        ], 'packages-dev' => []]));
        file_put_contents($this->dir.'/composer.json', json_encode(['require' => ['parent/lib' => '^2.0']]));
        file_put_contents($this->dir.'/vendor/composer/installed.json', json_encode(['packages' => [['name' => 'parent/lib', 'version' => '2.0.0'], ['name' => 'vendor/transitive', 'version' => '1.0.0']]]));

        $audit = $this->storeAudit(new AuditReport(AuditReport::COMPLETED, [$this->advisory('vendor/transitive')], 'ok', time()));
        $guidance = (new ExtensionGuidance($audit, new ComposerInventory($this->dir), new ComposerIntegrityAnalyzer($this->dir), $this->dir))->guide($this->finding('extensions.known_vulnerabilities'));
        $text = implode("\n", $guidance->instructions);

        self::assertStringContainsString('parent/lib', $text);
        self::assertStringContainsString('composer update vendor/transitive', $text);
        self::assertStringContainsString('unrestricted', $text);
    }

    public function testAnAbandonedPackageShowsTheReplacementAndStaysAssisted(): void
    {
        file_put_contents($this->dir.'/vendor/composer/installed.json', json_encode(['packages' => [['name' => 'vendor/pkg', 'version' => '1.0.0', 'abandoned' => 'new/pkg']]]));

        $guidance = (new ExtensionGuidance($this->storeAudit($this->clean()), new ComposerInventory($this->dir), new ComposerIntegrityAnalyzer($this->dir), $this->dir))->guide($this->finding('extensions.abandoned'));
        $text = implode("\n", $guidance->instructions);

        self::assertStringContainsString('new/pkg', $text);
        self::assertStringContainsString('composer require new/pkg', $text);
        self::assertNotNull($guidance->reason);
        self::assertSame(RemediationClass::Assisted, (new \Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCatalog())->classFor('extensions.abandoned'));
    }

    // ---- composer integrity ---------------------------------------------------------------

    private function integrityHandler(ComposerRunner $composer): ComposerIntegrityRemediationHandler
    {
        return new ComposerIntegrityRemediationHandler(new ComposerIntegrityAnalyzer($this->dir), $composer, $this->dir);
    }

    public function testIntegrityIsRepairedByInstallingTheLockedPackagesAndVerifiedByTheAnalyzer(): void
    {
        // installed packages differ from the lock
        file_put_contents($this->dir.'/vendor/composer/installed.json', json_encode(['packages' => [['name' => 'something/else', 'version' => '1.0.0']]]));
        $composer = $this->runner([$this->ok()], onRun: function (): void {
            file_put_contents($this->dir.'/vendor/composer/installed.json', json_encode(['packages' => [['name' => 'vendor/pkg', 'version' => '1.0.0']]]));
        });
        $handler = $this->integrityHandler($composer);
        $finding = $this->finding('extensions.composer_integrity');

        self::assertTrue($handler->canRun($finding)->eligible);
        $handler->apply($finding, 'admin');

        self::assertSame('install', $composer->calls[0][0]);
        self::assertContains('--no-scripts', $composer->calls[0]);
        self::assertTrue($handler->verify($finding)->isVerified());
        self::assertFalse($handler->preview($finding)->rollbackAvailable, 'no rollback is advertised where none exists');
    }

    public function testAMissingLockFileIsNeverFabricated(): void
    {
        unlink($this->dir.'/composer.lock');
        $eligibility = $this->integrityHandler($this->runner([]))->canRun($this->finding('extensions.composer_integrity'));

        self::assertFalse($eligibility->eligible);
        self::assertStringContainsString('composer.lock', (string) $eligibility->reason);
    }
}
