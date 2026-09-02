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

namespace Vtinnovations\ContaoSecuritySuite\Tests\System;

use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Vtinnovations\ContaoSecuritySuite\Check\Checks\PhpRuntimeSecurityCheck;
use Vtinnovations\ContaoSecuritySuite\Check\Checks\SessionCookieSecurityCheck;
use Vtinnovations\ContaoSecuritySuite\Check\Checks\TrustedProxyCheck;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\System\PhpIniReader;
use Vtinnovations\ContaoSecuritySuite\System\SystemInspector;
use Vtinnovations\ContaoSecuritySuite\System\SystemOverview;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class SystemChecksTest extends TestCase
{
    public function testPhpRuntimeCheckFailsForAllowUrlIncludeAndProductionErrorOutput(): void
    {
        $result = $this->phpCheck(['allow_url_include' => true], prod: true)->run();
        self::assertSame(CheckOutcome::Failed, $result->outcome);
        self::assertSame(Severity::High, $result->severity);

        $result = $this->phpCheck(['display_errors' => true], prod: true)->run();
        self::assertSame(CheckOutcome::Failed, $result->outcome);
    }

    public function testDisplayErrorsInDevelopmentIsNotAFinding(): void
    {
        $result = $this->phpCheck(['display_errors' => true], prod: false)->run();
        self::assertContains($result->outcome, [CheckOutcome::Passed]);
    }

    public function testExposePhpIsOnlyALowWarning(): void
    {
        $result = $this->phpCheck(['expose_php' => true], prod: true)->run();
        self::assertSame(CheckOutcome::Warning, $result->outcome);
        self::assertSame(Severity::Low, $result->severity);
    }

    public function testCleanPhpRuntimePasses(): void
    {
        self::assertSame(CheckOutcome::Passed, $this->phpCheck([], prod: true)->run()->outcome);
    }

    public function testSessionCookieSecureStatesAreClassified(): void
    {
        // httponly off -> warning medium
        $result = $this->sessionCheck(['session.cookie_httponly' => false, 'session.cookie_samesite' => 'Lax'], https: true)->run();
        self::assertSame(CheckOutcome::Warning, $result->outcome);
        self::assertSame(Severity::Medium, $result->severity);

        // fully hardened -> passed
        $result = $this->sessionCheck([
            'session.cookie_secure' => true,
            'session.cookie_httponly' => true,
            'session.cookie_samesite' => 'Strict',
        ], https: true)->run();
        self::assertSame(CheckOutcome::Passed, $result->outcome);

        // secure off but request is http -> not a finding on that count
        $result = $this->sessionCheck([
            'session.cookie_secure' => false,
            'session.cookie_httponly' => true,
            'session.cookie_samesite' => 'Lax',
        ], https: false)->run();
        self::assertSame(CheckOutcome::Passed, $result->outcome);
    }

    public function testTrustedProxyCatchAllIsFlaggedForReview(): void
    {
        Request::setTrustedProxies(['0.0.0.0/0'], Request::HEADER_X_FORWARDED_FOR);
        try {
            $result = $this->trustedProxyCheck()->run();
            self::assertSame(CheckOutcome::Warning, $result->outcome);
            self::assertSame(Severity::Medium, $result->severity);
        } finally {
            Request::setTrustedProxies([], Request::HEADER_X_FORWARDED_FOR);
        }
    }

    public function testTrustedProxyNoneConfiguredPasses(): void
    {
        Request::setTrustedProxies([], Request::HEADER_X_FORWARDED_FOR);
        self::assertSame(CheckOutcome::Passed, $this->trustedProxyCheck()->run()->outcome);
    }

    public function testInspectorNeverReturnsSecretShapedValues(): void
    {
        $connection = SqliteDatabase::create();
        $overview = new SystemOverview(
            $this->inspector($connection, new FakeIniReader([]), https: true),
            new ScanRepository($connection, new FrozenClock()),
            new FindingRepository($connection, new FrozenClock()),
        );

        $report = $overview->build();
        $blob = json_encode($report->groups);

        foreach (['APP_SECRET', 'password', 'secret', 'PRIVATE KEY', 'BEGIN RSA'] as $needle) {
            self::assertStringNotContainsStringIgnoringCase($needle, (string) $blob, $needle.' must never appear in the System report');
        }
    }

    public function testUnknownValuesAreNotShownAsHealthy(): void
    {
        // No request in the stack -> HTTPS / server software are "Not evaluated".
        $connection = SqliteDatabase::create();
        $overview = new SystemOverview(
            $this->inspector($connection, new FakeIniReader([]), https: null),
            new ScanRepository($connection, new FrozenClock()),
            new FindingRepository($connection, new FrozenClock()),
        );

        $facts = $overview->build()->groups['server'];
        $https = array_values(array_filter($facts, static fn ($f): bool => 'HTTPS' === $f->label))[0];
        self::assertSame('unknown', $https->status);
        self::assertSame('Not evaluated', $https->value);
    }

    // ---- helpers ----

    private function phpCheck(array $ini, bool $prod): PhpRuntimeSecurityCheck
    {
        return new PhpRuntimeSecurityCheck($this->inspector(SqliteDatabase::create(), new FakeIniReader($ini), https: true, prod: $prod));
    }

    private function sessionCheck(array $ini, bool $https): SessionCookieSecurityCheck
    {
        return new SessionCookieSecurityCheck($this->inspector(SqliteDatabase::create(), new FakeIniReader($ini), https: $https));
    }

    private function trustedProxyCheck(): TrustedProxyCheck
    {
        return new TrustedProxyCheck($this->inspector(SqliteDatabase::create(), new FakeIniReader([]), https: true));
    }

    private function inspector(\Doctrine\DBAL\Connection $connection, PhpIniReader $ini, ?bool $https, bool $prod = true): SystemInspector
    {
        $stack = new RequestStack();

        if (null !== $https) {
            $request = Request::create($https ? 'https://example.com/' : 'http://example.com/');
            $stack->push($request);
        }

        return new SystemInspector($stack, $connection, $ini, $prod ? 'prod' : 'dev', false, sys_get_temp_dir());
    }
}
