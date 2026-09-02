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

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Files\FileBaselineRepository;
use Vtinnovations\ContaoSecuritySuite\Files\FileClassifier;
use Vtinnovations\ContaoSecuritySuite\Files\FileRemediationService;
use Vtinnovations\ContaoSecuritySuite\Files\FileScanScope;
use Vtinnovations\ContaoSecuritySuite\Files\FileSecurityScanner;
use Vtinnovations\ContaoSecuritySuite\Files\FilesystemScanner;
use Vtinnovations\ContaoSecuritySuite\Files\FileThreatAnalyzer;
use Vtinnovations\ContaoSecuritySuite\Files\HttpExposureProbe;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\SensitiveFileRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class SensitiveFileRemediationHandlerTest extends TestCase
{
    private string $dir;
    private FileSecurityScanner $scanner;
    private FileRemediationService $files;
    private SensitiveFileRemediationHandler $handler;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/secsuite-sfrh-'.bin2hex(random_bytes(4));
        mkdir($this->dir.'/public', 0o755, true);

        $connection = SqliteDatabase::create();
        $clock = new FrozenClock();
        $scope = new FileScanScope($this->dir);
        $settings = SettingsFactory::create($connection, $clock);

        $this->scanner = new FileSecurityScanner(
            new FilesystemScanner($scope),
            new FileThreatAnalyzer($scope),
            new FileClassifier(),
            new FileBaselineRepository($connection, $clock),
            new HttpExposureProbe(new SiteRootProvider($connection)),
            new SnapshotRepository($connection, $clock),
            $settings,
            $clock,
        );
        $this->files = new FileRemediationService($this->dir);
        $this->handler = new SensitiveFileRemediationHandler($this->scanner, $this->files);
    }

    protected function tearDown(): void
    {
        if (!is_dir($this->dir)) {
            return;
        }

        $rii = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($rii as $file) {
            $file->isDir() ? @rmdir($file->getPathname()) : @unlink($file->getPathname());
        }
        @rmdir($this->dir);
    }

    private function finding(): FindingRecord
    {
        return new FindingRecord(
            id: 1,
            checkKey: 'files.sensitive_exposure',
            category: 'file_security',
            severity: Severity::Critical,
            status: FindingStatus::Open,
            title: 'Sensitive file exposed',
            summary: 's',
            evidence: [],
            affectedComponent: null,
            remediationType: RemediationType::Automatic,
            scoreWeight: 18,
            firstDetected: new \DateTimeImmutable(),
            lastDetected: new \DateTimeImmutable(),
            resolvedAt: null,
        );
    }

    public function testItIsAnAutoConfirmHandlerForSensitiveExposure(): void
    {
        self::assertSame(RemediationClass::AutoConfirm, $this->handler->class());
        self::assertTrue($this->handler->supports($this->finding()));
    }

    public function testItIsNotEligibleWithNoExposedFile(): void
    {
        self::assertFalse($this->handler->canRun($this->finding())->eligible);
    }

    public function testApplyQuarantinesEveryExposedFileAndAllowsRollback(): void
    {
        file_put_contents($this->dir.'/public/ekweende.zip', 'backup');
        file_put_contents($this->dir.'/public/db.sql', 'dump');

        self::assertTrue($this->handler->canRun($this->finding())->eligible);

        $application = $this->handler->apply($this->finding(), 'tester');

        self::assertFileDoesNotExist($this->dir.'/public/ekweende.zip');
        self::assertFileDoesNotExist($this->dir.'/public/db.sql');
        self::assertCount(2, $application->snapshot['moved']);
        self::assertTrue($application->rollbackAvailable);

        // The scanner memo was cleared, so a fresh scan sees no more sensitive files.
        self::assertSame([], $this->scanner->scan()->findingsOfKind(\Vtinnovations\ContaoSecuritySuite\Files\FileFinding::KIND_SENSITIVE));

        $this->handler->rollback($this->finding(), $application->snapshot, 'tester');

        self::assertFileExists($this->dir.'/public/ekweende.zip');
        self::assertFileExists($this->dir.'/public/db.sql');
    }

    public function testApplyIsIdempotentInEffect(): void
    {
        file_put_contents($this->dir.'/public/ekweende.zip', 'backup');
        $this->handler->apply($this->finding(), 'tester');

        // Nothing left to move → canRun is now false.
        self::assertFalse($this->handler->canRun($this->finding())->eligible);
    }
}
