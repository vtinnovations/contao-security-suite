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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Files;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Check\Checks\FileIntegrityCheck;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Files\FileBaselineRepository;
use Vtinnovations\ContaoSecuritySuite\Files\FileChange;
use Vtinnovations\ContaoSecuritySuite\Files\FileClassifier;
use Vtinnovations\ContaoSecuritySuite\Files\FileScanScope;
use Vtinnovations\ContaoSecuritySuite\Files\FileSecurityScanner;
use Vtinnovations\ContaoSecuritySuite\Files\FilesystemScanner;
use Vtinnovations\ContaoSecuritySuite\Files\FileThreatAnalyzer;
use Vtinnovations\ContaoSecuritySuite\Files\HttpExposureProbe;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class FileSecurityScannerTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/secsuite-files-'.bin2hex(random_bytes(4));
        mkdir($this->dir.'/config', 0o755, true);
        mkdir($this->dir.'/templates', 0o755, true);
        file_put_contents($this->dir.'/composer.json', '{"name":"x/y"}');
        file_put_contents($this->dir.'/config/config.yaml', "a: 1\n");
        file_put_contents($this->dir.'/templates/page.html.twig', '<p>hi</p>');
    }

    protected function tearDown(): void
    {
        $rii = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($rii as $file) {
            $file->isDir() ? @rmdir($file->getPathname()) : @unlink($file->getPathname());
        }
        @rmdir($this->dir);
    }

    public function testIntegrityCheckIsInformationalUntilABaselineExists(): void
    {
        [$scanner, , $settings] = $this->build(SqliteDatabase::create());

        $result = (new FileIntegrityCheck($scanner, $settings))->run();

        self::assertSame(CheckOutcome::Info, $result->outcome);
    }

    public function testBaselineEstablishAndThenDetectAChange(): void
    {
        $connection = SqliteDatabase::create();
        [$scanner, $baseline, $settings] = $this->build($connection);

        $written = $baseline->replaceAll($scanner->scannedFiles(), new FileClassifier());
        self::assertGreaterThan(0, $written);
        self::assertTrue($baseline->isEstablished());

        // Passes right after establishing (fresh scanner, same DB).
        [$fresh, , $freshSettings] = $this->build($connection);
        self::assertSame(CheckOutcome::Passed, (new FileIntegrityCheck($fresh, $freshSettings))->run()->outcome);

        // Modify a baselined file.
        file_put_contents($this->dir.'/templates/page.html.twig', '<p>changed</p>');

        [$afterChange, , $acSettings] = $this->build($connection);
        $result = (new FileIntegrityCheck($afterChange, $acSettings))->run();
        self::assertSame(CheckOutcome::Warning, $result->outcome);

        self::assertNotEmpty($afterChange->scan()->changesOfType(FileChange::CHANGED));
    }

    /**
     * @return array{0: FileSecurityScanner, 1: FileBaselineRepository, 2: \Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings}
     */
    private function build(\Doctrine\DBAL\Connection $connection): array
    {
        $clock = new FrozenClock();
        $scope = new FileScanScope($this->dir);
        $baseline = new FileBaselineRepository($connection, $clock);

        $settings = \Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory::create($connection, $clock);
        $scanner = new FileSecurityScanner(
            new FilesystemScanner($scope),
            new FileThreatAnalyzer($scope),
            new FileClassifier(),
            $baseline,
            new HttpExposureProbe(new SiteRootProvider($connection)),
            new SnapshotRepository($connection, $clock),
            $settings,
            $clock,
        );

        return [$scanner, $baseline, $settings];
    }
}
