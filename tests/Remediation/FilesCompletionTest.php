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
use Vtinnovations\ContaoSecuritySuite\Files\FileRemediationException;
use Vtinnovations\ContaoSecuritySuite\Files\FileRemediationService;
use Vtinnovations\ContaoSecuritySuite\Files\FileScanScope;
use Vtinnovations\ContaoSecuritySuite\Files\FileSecurityScanner;
use Vtinnovations\ContaoSecuritySuite\Files\FilesystemScanner;
use Vtinnovations\ContaoSecuritySuite\Files\FileThreatAnalyzer;
use Vtinnovations\ContaoSecuritySuite\Files\HttpExposureProbe;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;
use Vtinnovations\ContaoSecuritySuite\Remediation\Guidance\FileGuidance;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\FilePermissionRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\SuspiciousFileRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * Files completion pass: suspicious / disguised uploads are quarantined (never executed, never
 * deleted automatically), world-write is cleared on exactly the named files, and an integrity
 * change is never turned into a "fix".
 */
final class FilesCompletionTest extends TestCase
{
    private string $dir;
    private FileSecurityScanner $scanner;
    private FileRemediationService $files;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/secsuite-files-'.bin2hex(random_bytes(4));
        mkdir($this->dir.'/public', 0o755, true);
        mkdir($this->dir.'/files/uploads', 0o755, true);
        mkdir($this->dir.'/config', 0o755, true);

        $connection = SqliteDatabase::create();
        $clock = new FrozenClock();
        $scope = new FileScanScope($this->dir);

        $this->scanner = new FileSecurityScanner(
            new FilesystemScanner($scope),
            new FileThreatAnalyzer($scope),
            new FileClassifier(),
            new FileBaselineRepository($connection, $clock),
            new HttpExposureProbe(new SiteRootProvider($connection)),
            new SnapshotRepository($connection, $clock),
            SettingsFactory::create($connection, $clock),
            $clock,
        );
        $this->files = new FileRemediationService($this->dir);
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
        return new FindingRecord(1, $key, 'file_security', Severity::High, FindingStatus::Open, 't', 's', [], null, RemediationType::Manual, 10, new \DateTimeImmutable(), new \DateTimeImmutable(), null);
    }

    // ---- suspicious / disguised uploads ---------------------------------------------------

    public function testSuspiciousUploadsAreQuarantinedNotExecutedNorDeletedAndRollbackRestores(): void
    {
        file_put_contents($this->dir.'/files/uploads/shell.php', '<?php echo "must never run";');
        file_put_contents($this->dir.'/files/uploads/holiday.jpg', "<?php system(\$_GET['c']); ?>");

        $handler = new SuspiciousFileRemediationHandler($this->scanner, $this->files);
        $finding = $this->finding('files.suspicious');

        self::assertSame(RemediationClass::AutoConfirm, $handler->class());
        self::assertTrue($handler->supports($finding));
        self::assertTrue($handler->canRun($finding)->eligible);

        $preview = $handler->preview($finding);
        self::assertTrue($preview->rollbackAvailable);
        self::assertNotNull($preview->verification);

        $application = $handler->apply($finding, 'admin');

        self::assertFileDoesNotExist($this->dir.'/files/uploads/shell.php');
        self::assertFileDoesNotExist($this->dir.'/files/uploads/holiday.jpg');
        self::assertCount(2, array_filter(glob($this->dir.'/var/contao_security_suite/quarantine/*__*') ?: [], static fn (string $f): bool => !str_ends_with($f, '.json')), 'two files moved (each also keeps a manifest)');
        self::assertTrue($application->rollbackAvailable);

        // verification: the scan no longer reports them
        $this->scanner->reset();
        self::assertSame([], $this->scanner->scan()->findingsOfKind('suspicious_file'));

        $handler->rollback($finding, $application->snapshot, 'admin');
        self::assertFileExists($this->dir.'/files/uploads/shell.php');
        self::assertFileExists($this->dir.'/files/uploads/holiday.jpg');
    }

    public function testNothingIsOfferedWhenThereIsNoSuspiciousFile(): void
    {
        $handler = new SuspiciousFileRemediationHandler($this->scanner, $this->files);

        self::assertFalse($handler->canRun($this->finding('files.suspicious'))->eligible);
    }

    public function testContentScopeReachesTheUploadDirectoryButPublicScopeDoesNot(): void
    {
        file_put_contents($this->dir.'/files/uploads/x.php', 'x');

        self::assertTrue($this->files->isRemediable('files/uploads/x.php', FileRemediationService::SCOPE_CONTENT));
        self::assertFalse($this->files->isRemediable('files/uploads/x.php', FileRemediationService::SCOPE_PUBLIC));
        self::assertFalse($this->files->isRemediable('config/secret.yaml', FileRemediationService::SCOPE_CONTENT));
    }

    public function testAProtectedFileIsNeverQuarantined(): void
    {
        file_put_contents($this->dir.'/files/uploads/.htaccess', 'Options -Indexes');

        self::assertFalse($this->files->isRemediable('files/uploads/.htaccess', FileRemediationService::SCOPE_CONTENT));
    }

    // ---- permissions ---------------------------------------------------------------------

    public function testOnlyTheWorldWriteBitIsClearedAndOwnerGroupBitsAreKept(): void
    {
        file_put_contents($this->dir.'/config/services.yaml', 'x: 1');
        chmod($this->dir.'/config/services.yaml', 0o666);

        $entry = $this->files->hardenPermissions('config/services.yaml', 'admin');

        self::assertSame('666', $entry['from']);
        self::assertSame('664', $entry['to']);
        clearstatcache();
        self::assertSame(0o664, fileperms($this->dir.'/config/services.yaml') & 0o777);

        $this->files->restorePermissions('config/services.yaml', '666', 'admin');
        clearstatcache();
        self::assertSame(0o666, fileperms($this->dir.'/config/services.yaml') & 0o777);
    }

    public function testHardeningRefusesSymlinksDirectoriesAndPathsOutsideTheProject(): void
    {
        mkdir($this->dir.'/config/sub');
        file_put_contents($this->dir.'/config/real.yaml', 'x');
        symlink($this->dir.'/config/real.yaml', $this->dir.'/config/link.yaml');

        self::assertFalse($this->files->canHardenPermissions('config/link.yaml'));
        self::assertFalse($this->files->canHardenPermissions('config/sub'));
        self::assertFalse($this->files->canHardenPermissions('../outside'));
        self::assertFalse($this->files->canHardenPermissions('vendor/x.php'));

        $this->expectException(FileRemediationException::class);
        $this->files->hardenPermissions('config/link.yaml', 'admin');
    }

    public function testPermissionHandlerFixesNamedFilesVerifiesAndRollsBack(): void
    {
        file_put_contents($this->dir.'/config/a.yaml', 'a');
        file_put_contents($this->dir.'/config/b.yaml', 'b');
        file_put_contents($this->dir.'/config/ok.yaml', 'ok');
        chmod($this->dir.'/config/a.yaml', 0o666);
        chmod($this->dir.'/config/b.yaml', 0o777);
        chmod($this->dir.'/config/ok.yaml', 0o644);

        $handler = new FilePermissionRemediationHandler($this->scanner, $this->files);
        $finding = $this->finding('files.permissions');

        self::assertSame(RemediationClass::AutoConfirm, $handler->class());
        self::assertTrue($handler->canRun($finding)->eligible);

        $application = $handler->apply($finding, 'admin');

        clearstatcache();
        self::assertSame(0o664, fileperms($this->dir.'/config/a.yaml') & 0o777);
        self::assertSame(0o775, fileperms($this->dir.'/config/b.yaml') & 0o777);
        self::assertSame(0o644, fileperms($this->dir.'/config/ok.yaml') & 0o777, 'an unflagged file is never touched');
        self::assertTrue($handler->verify($finding)->isVerified());

        $handler->rollback($finding, $application->snapshot, 'admin');
        clearstatcache();
        self::assertSame(0o666, fileperms($this->dir.'/config/a.yaml') & 0o777);
        self::assertSame(0o777, fileperms($this->dir.'/config/b.yaml') & 0o777);
    }

    public function testPermissionHandlerIsNotEligibleWhenNothingIsWorldWritable(): void
    {
        file_put_contents($this->dir.'/config/ok.yaml', 'ok');
        chmod($this->dir.'/config/ok.yaml', 0o644);

        self::assertFalse((new FilePermissionRemediationHandler($this->scanner, $this->files))->canRun($this->finding('files.permissions'))->eligible);
    }

    // ---- integrity is never a fix -------------------------------------------------------

    public function testIntegrityGuidanceNeverOffersToAcceptTheBaselineAsAFix(): void
    {
        $guidance = (new FileGuidance($this->scanner, $this->files))->guide($this->finding('files.integrity'));
        $text = implode(' ', $guidance->instructions);

        self::assertStringContainsString('trusted copy', $text);
        self::assertStringContainsString('never a way to silence', $text);
        self::assertNotNull($guidance->reason);
        self::assertSame('/contao?do=security_suite_files', $guidance->assistUrl);
    }
}
