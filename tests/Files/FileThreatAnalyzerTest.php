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
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Files\FileFinding;
use Vtinnovations\ContaoSecuritySuite\Files\FileScanScope;
use Vtinnovations\ContaoSecuritySuite\Files\FileThreatAnalyzer;
use Vtinnovations\ContaoSecuritySuite\Files\ScannedFile;

final class FileThreatAnalyzerTest extends TestCase
{
    private FileThreatAnalyzer $analyzer;

    protected function setUp(): void
    {
        $this->analyzer = new FileThreatAnalyzer(new FileScanScope('/tmp/project'));
    }

    public function testPublicEnvFileIsAHighSensitiveFinding(): void
    {
        $findings = $this->analyzer->analyze([$this->file('public/.env', public: true)]);

        self::assertCount(1, $findings);
        self::assertSame(FileFinding::KIND_SENSITIVE, $findings[0]->kind);
        self::assertSame(Severity::High, $findings[0]->severity);
    }

    public function testEnvAtProjectRootIsNotFlagged(): void
    {
        self::assertSame([], $this->analyzer->analyze([$this->file('.env', public: false)]));
    }

    public function testPhpFileInUploadAreaIsSuspicious(): void
    {
        $findings = $this->analyzer->analyze([$this->file('files/uploads/shell.php', uploadArea: true)]);

        self::assertSame(FileFinding::KIND_SUSPICIOUS, $findings[0]->kind);
        self::assertSame(Severity::High, $findings[0]->severity);
    }

    public function testDoubleExtensionInUploadAreaIsSuspicious(): void
    {
        $findings = $this->analyzer->analyze([$this->file('files/invoice.pdf.php', uploadArea: true)]);

        self::assertSame(FileFinding::KIND_SUSPICIOUS, $findings[0]->kind);
    }

    public function testWorldWritablePhpIsHighPermissionFinding(): void
    {
        $findings = $this->analyzer->analyze([$this->file('templates/foo.php', permissions: 0o666)]);

        self::assertSame(FileFinding::KIND_PERMISSION, $findings[0]->kind);
        self::assertSame(Severity::High, $findings[0]->severity);
    }

    public function testNormalFileProducesNoFindings(): void
    {
        self::assertSame([], $this->analyzer->analyze([$this->file('templates/frontend.html.twig', permissions: 0o644)]));
    }

    private function file(string $path, int $permissions = 0o644, bool $public = false, bool $uploadArea = false): ScannedFile
    {
        return new ScannedFile(
            path: $path,
            size: 100,
            modifiedAt: time(),
            permissions: $permissions,
            hash: str_repeat('a', 64),
            executable: 0 !== ($permissions & 0o111),
            readable: true,
            public: $public,
            uploadArea: $uploadArea,
        );
    }
}
