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
use Vtinnovations\ContaoSecuritySuite\Files\FileRemediationException;
use Vtinnovations\ContaoSecuritySuite\Files\FileRemediationService;

final class FileRemediationServiceTest extends TestCase
{
    private string $dir;
    private FileRemediationService $service;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/secsuite-fileremediation-'.bin2hex(random_bytes(4));
        mkdir($this->dir.'/public', 0o755, true);
        $this->service = new FileRemediationService($this->dir);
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

    public function testItQuarantinesAnExposedArchiveOutOfTheWebRoot(): void
    {
        file_put_contents($this->dir.'/public/ekweende.zip', 'PK backup payload');

        self::assertTrue($this->service->isRemediable('public/ekweende.zip'));

        $entry = $this->service->quarantine('public/ekweende.zip', 'tester');

        self::assertFileDoesNotExist($this->dir.'/public/ekweende.zip');
        self::assertFileExists($this->service->quarantineDir().'/'.$entry['stored']);
        self::assertFileExists($this->service->quarantineDir().'/'.$entry['stored'].'.json');
        // The quarantine area is under var/, never under a document root.
        self::assertStringContainsString('/var/contao_security_suite/quarantine/', str_replace('\\', '/', $this->service->quarantineDir().'/'.$entry['stored']));
        self::assertSame('public/ekweende.zip', $entry['original']);
        self::assertSame('PK backup payload', file_get_contents($this->service->quarantineDir().'/'.$entry['stored']));
    }

    public function testQuarantineIsReversible(): void
    {
        file_put_contents($this->dir.'/public/dump.sql', 'INSERT ...');
        $entry = $this->service->quarantine('public/dump.sql', 'tester');

        $this->service->restore($entry['stored'], $entry['original'], 'tester');

        self::assertFileExists($this->dir.'/public/dump.sql');
        self::assertSame('INSERT ...', file_get_contents($this->dir.'/public/dump.sql'));
    }

    public function testRestoreNeverOverwritesAFileThatCameBack(): void
    {
        file_put_contents($this->dir.'/public/dump.sql', 'original');
        $entry = $this->service->quarantine('public/dump.sql', 'tester');
        file_put_contents($this->dir.'/public/dump.sql', 'something else now');

        $this->expectException(FileRemediationException::class);
        $this->service->restore($entry['stored'], $entry['original'], 'tester');
    }

    public function testItDeletesAnExposedFile(): void
    {
        file_put_contents($this->dir.'/public/backup.tar.gz', 'gz');

        $this->service->delete('public/backup.tar.gz', 'tester');

        self::assertFileDoesNotExist($this->dir.'/public/backup.tar.gz');
    }

    public function testItRejectsPathTraversal(): void
    {
        file_put_contents($this->dir.'/secret.txt', 'top secret');

        self::assertFalse($this->service->isRemediable('public/../secret.txt'));

        $this->expectException(FileRemediationException::class);
        $this->service->delete('public/../secret.txt', 'tester');
    }

    public function testItRejectsAFileOutsideTheDocumentRoot(): void
    {
        file_put_contents($this->dir.'/.env', 'APP_SECRET=x');

        self::assertFalse($this->service->isRemediable('.env'));
    }

    public function testItRejectsASymlink(): void
    {
        file_put_contents($this->dir.'/real-target.zip', 'x');

        if (!@symlink($this->dir.'/real-target.zip', $this->dir.'/public/link.zip')) {
            self::markTestSkipped('symlink() not available on this platform');
        }

        self::assertFalse($this->service->isRemediable('public/link.zip'));

        $this->expectException(FileRemediationException::class);
        $this->service->quarantine('public/link.zip', 'tester');
    }

    public function testItRefusesToDeleteARequiredApplicationFile(): void
    {
        file_put_contents($this->dir.'/public/index.php', '<?php // front controller');
        file_put_contents($this->dir.'/public/.htaccess', 'RewriteEngine On');

        self::assertFalse($this->service->isRemediable('public/index.php'));
        self::assertFalse($this->service->isRemediable('public/.htaccess'));
    }

    public function testDeletingAMissingFileFails(): void
    {
        $this->expectException(FileRemediationException::class);
        $this->service->delete('public/does-not-exist.zip', 'tester');
    }
}
