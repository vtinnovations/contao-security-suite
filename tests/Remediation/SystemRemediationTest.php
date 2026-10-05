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
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Vtinnovations\ContaoSecuritySuite\Check\Checks\PhpRuntimeSecurityCheck;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\AppDebugRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\PhpRuntimeRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\SessionCookieRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationVerification;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\System\PhpIniReader;
use Vtinnovations\ContaoSecuritySuite\System\SystemInspector;
use Vtinnovations\ContaoSecuritySuite\System\UserIniFile;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;
use Vtinnovations\ContaoSecuritySuite\Tests\System\FakeIniReader;

/**
 * System / PHP remediation: the project-local .user.ini writer, the three system handlers, the
 * X-Powered-By suppression and the rule that a write is never proof of a fix.
 */
final class SystemRemediationTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/secsuite-sys-'.bin2hex(random_bytes(4));
        mkdir($this->dir.'/public', 0o755, true);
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
        return new FindingRecord(1, $key, 'server_configuration', Severity::High, FindingStatus::Open, 't', 's', [], null, RemediationType::Manual, 12, new \DateTimeImmutable(), new \DateTimeImmutable(), null);
    }

    /**
     * @param array<string, bool|int|string> $ini
     */
    private function ini(array $ini = []): FakeIniReader
    {
        return new FakeIniReader($ini + ['user_ini.filename' => '.user.ini', 'user_ini.cache_ttl' => 300]);
    }

    private function userIni(PhpIniReader $ini, string $sapi = 'fpm-fcgi'): UserIniFile
    {
        return new UserIniFile($this->dir, $ini, $sapi);
    }

    private function inspector(PhpIniReader $ini, bool $prod = true, bool $debug = false, ?bool $https = true): SystemInspector
    {
        $stack = new RequestStack();

        if (null !== $https) {
            $stack->push(Request::create($https ? 'https://example.com/' : 'http://example.com/'));
        }

        return new SystemInspector($stack, SqliteDatabase::create(), $ini, $prod ? 'prod' : 'dev', $debug, $this->dir);
    }

    // ---- the .user.ini writer ------------------------------------------------------------

    public function testMergePreservesUnrelatedLinesAndIsIdempotent(): void
    {
        $existing = "; my own settings\nmemory_limit = 256M\nupload_max_filesize = 20M\n";
        $once = UserIniFile::merge($existing, ['display_errors' => 'Off']);
        $twice = UserIniFile::merge($once, ['display_errors' => 'Off']);

        self::assertStringContainsString("; my own settings\nmemory_limit = 256M\nupload_max_filesize = 20M", $once);
        self::assertStringContainsString('display_errors = Off', $once);
        self::assertSame($once, $twice, 'applying twice must not duplicate the managed block');
        self::assertSame(1, substr_count($twice, 'display_errors'));
    }

    public function testMergeReplacesAnExistingDirectiveInPlace(): void
    {
        $merged = UserIniFile::merge("display_errors = On\nmemory_limit = 256M\n", ['display_errors' => 'Off']);

        self::assertSame("display_errors = Off\nmemory_limit = 256M\n", $merged);
    }

    public function testItNamesExactlyWhyUserIniCannotBeUsed(): void
    {
        self::assertSame('sapi', $this->userIni($this->ini(), 'apache2handler')->unsupportedReason());
        self::assertSame('disabled', $this->userIni(new FakeIniReader(['user_ini.filename' => '']))->unsupportedReason());
        self::assertNull($this->userIni($this->ini())->unsupportedReason());

        $empty = sys_get_temp_dir().'/secsuite-noroot-'.bin2hex(random_bytes(3));
        mkdir($empty);
        self::assertSame('noDocumentRoot', (new UserIniFile($empty, $this->ini(), 'fpm-fcgi'))->unsupportedReason());
        rmdir($empty);
    }

    // ---- PHP runtime ---------------------------------------------------------------------

    private function phpHandler(PhpIniReader $ini, bool $prod = true): PhpRuntimeRemediationHandler
    {
        $settings = SettingsFactory::create(SqliteDatabase::create(), new FrozenClock());

        return new PhpRuntimeRemediationHandler($this->inspector($ini, $prod), $this->userIni($ini), $settings);
    }

    public function testPhpRuntimeWritesUserIniPreservesOtherDirectivesAndIsPendingNotResolved(): void
    {
        file_put_contents($this->dir.'/public/.user.ini', "memory_limit = 256M\n");
        $ini = $this->ini(['display_errors' => true, 'display_startup_errors' => true]);
        $handler = $this->phpHandler($ini);
        $finding = $this->finding('system.php_runtime');

        self::assertSame(RemediationClass::AutoConfirm, $handler->class());
        self::assertTrue($handler->canRun($finding)->eligible);

        $application = $handler->apply($finding, 'admin');
        $written = (string) file_get_contents($this->dir.'/public/.user.ini');

        self::assertStringContainsString('memory_limit = 256M', $written);
        self::assertStringContainsString('display_errors = Off', $written);
        self::assertStringContainsString('display_startup_errors = Off', $written);
        self::assertTrue($application->rollbackAvailable);

        // PHP only re-reads .user.ini after user_ini.cache_ttl — never "verified" from a write alone.
        $verification = $handler->verify($finding);
        self::assertTrue($verification->isPending());
        self::assertFalse($verification->isVerified());

        // Rollback restores the exact previous content.
        $handler->rollback($finding, $application->snapshot, 'admin');
        self::assertSame("memory_limit = 256M\n", file_get_contents($this->dir.'/public/.user.ini'));
    }

    public function testRollbackRemovesAUserIniTheSuiteCreated(): void
    {
        $handler = $this->phpHandler($this->ini(['display_errors' => true]));
        $application = $handler->apply($this->finding('system.php_runtime'), 'admin');

        self::assertFileExists($this->dir.'/public/.user.ini');

        $handler->rollback($this->finding('system.php_runtime'), $application->snapshot, 'admin');

        self::assertFileDoesNotExist($this->dir.'/public/.user.ini');
    }

    public function testExposePhpIsFixedByRemovingTheHeaderAndVerifiedImmediately(): void
    {
        $connection = SqliteDatabase::create();
        $settings = SettingsFactory::create($connection, new FrozenClock());
        $ini = $this->ini(['expose_php' => true]);
        $handler = new PhpRuntimeRemediationHandler($this->inspector($ini), $this->userIni($ini), $settings);
        $finding = $this->finding('system.php_runtime');

        self::assertTrue($handler->canRun($finding)->eligible);
        $application = $handler->apply($finding, 'admin');

        self::assertTrue($settings->hidePhpVersionHeader());
        self::assertTrue($handler->verify($finding)->isVerified());

        // The check treats the header disclosure as mitigated; expose_php=On alone no longer fires.
        $check = new PhpRuntimeSecurityCheck($this->inspector($ini), $settings);
        self::assertSame(CheckOutcome::Passed, $check->run()->outcome);

        $handler->rollback($finding, $application->snapshot, 'admin');
        self::assertFalse($settings->hidePhpVersionHeader());
    }

    public function testAllowUrlIncludeAloneIsNotFixableFromAProjectFile(): void
    {
        $handler = $this->phpHandler($this->ini(['allow_url_include' => true]));
        $eligibility = $handler->canRun($this->finding('system.php_runtime'));

        self::assertFalse($eligibility->eligible);
        self::assertStringContainsString('allow_url_include', (string) $eligibility->reason);
    }

    public function testAnUnsupportedSapiRefusesWithTheExactReason(): void
    {
        $ini = $this->ini(['display_errors' => true]);
        $handler = new PhpRuntimeRemediationHandler(
            $this->inspector($ini),
            $this->userIni($ini, 'apache2handler'),
            SettingsFactory::create(SqliteDatabase::create(), new FrozenClock()),
        );

        $eligibility = $handler->canRun($this->finding('system.php_runtime'));

        self::assertFalse($eligibility->eligible);
        self::assertStringContainsString('.user.ini', (string) $eligibility->reason);
    }

    // ---- session cookies -----------------------------------------------------------------

    public function testSessionHandlerSetsSecureOnlyOnHttpsAndIsPending(): void
    {
        $ini = $this->ini(['session.cookie_httponly' => false, 'session.cookie_secure' => false, 'session.cookie_samesite' => '']);
        $handler = new SessionCookieRemediationHandler($this->inspector($ini, https: true), $this->userIni($ini));
        $finding = $this->finding('system.session_cookies');

        $application = $handler->apply($finding, 'admin');
        $written = (string) file_get_contents($this->dir.'/public/.user.ini');

        self::assertStringContainsString('session.cookie_httponly = 1', $written);
        self::assertStringContainsString('session.cookie_secure = 1', $written);
        self::assertStringContainsString('session.cookie_samesite = Lax', $written);
        self::assertTrue($handler->verify($finding)->isPending());

        $handler->rollback($finding, $application->snapshot, 'admin');
        self::assertFileDoesNotExist($this->dir.'/public/.user.ini');
    }

    public function testSessionHandlerNeverSetsSecureOverPlainHttp(): void
    {
        $ini = $this->ini(['session.cookie_httponly' => true, 'session.cookie_secure' => false, 'session.cookie_samesite' => 'Lax']);
        $handler = new SessionCookieRemediationHandler($this->inspector($ini, https: false), $this->userIni($ini));

        // Nothing to change over http: the secure flag would lock the administrator out.
        self::assertFalse($handler->canRun($this->finding('system.session_cookies'))->eligible);
    }

    // ---- APP_DEBUG ------------------------------------------------------------------------

    public function testAppDebugWritesEnvLocalPreservingOtherLinesAndRollsBack(): void
    {
        file_put_contents($this->dir.'/.env.local', "APP_ENV=prod\nDATABASE_URL=mysql://x\nAPP_DEBUG=1\n");
        $handler = new AppDebugRemediationHandler($this->inspector($this->ini(), debug: true), $this->dir);
        $finding = $this->finding('server.app_debug');

        self::assertTrue($handler->canRun($finding)->eligible);
        $application = $handler->apply($finding, 'admin');

        self::assertSame("APP_ENV=prod\nDATABASE_URL=mysql://x\nAPP_DEBUG=0\n", file_get_contents($this->dir.'/.env.local'));
        self::assertTrue($handler->verify($finding)->isPending(), 'the running kernel was booted with the old value');

        $handler->rollback($finding, $application->snapshot, 'admin');
        self::assertStringContainsString('APP_DEBUG=1', (string) file_get_contents($this->dir.'/.env.local'));
    }

    public function testAppDebugCreatesAndRemovesEnvLocalWhenItDidNotExist(): void
    {
        $handler = new AppDebugRemediationHandler($this->inspector($this->ini(), debug: true), $this->dir);
        $finding = $this->finding('server.app_debug');
        $application = $handler->apply($finding, 'admin');

        self::assertSame("APP_DEBUG=0\n", file_get_contents($this->dir.'/.env.local'));

        $handler->rollback($finding, $application->snapshot, 'admin');
        self::assertFileDoesNotExist($this->dir.'/.env.local');
    }

    public function testAppDebugIsNotOfferedWhenDebugIsAlreadyOff(): void
    {
        $handler = new AppDebugRemediationHandler($this->inspector($this->ini(), debug: false), $this->dir);

        self::assertFalse($handler->canRun($this->finding('server.app_debug'))->eligible);
    }

    public function testVerificationValueObjectNeverReportsPendingAsVerified(): void
    {
        self::assertFalse(RemediationVerification::pending('x')->isVerified());
        self::assertTrue(RemediationVerification::pending('x')->isPending());
        self::assertFalse(RemediationVerification::failed('x')->isVerified());
    }
}
