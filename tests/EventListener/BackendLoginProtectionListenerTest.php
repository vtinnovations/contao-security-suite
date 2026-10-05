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

namespace Vtinnovations\ContaoSecuritySuite\Tests\EventListener;

use Contao\CoreBundle\Routing\ScopeMatcher;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestMatcherInterface;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Contracts\Translation\TranslatorInterface;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\EventListener\BackendLoginProtectionListener;
use Vtinnovations\ContaoSecuritySuite\Protection\IpBlockRecord;
use Vtinnovations\ContaoSecuritySuite\Protection\IpBlockRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\IpMatcher;
use Vtinnovations\ContaoSecuritySuite\Protection\ProtectionGate;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SignedRecordFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class BackendLoginProtectionListenerTest extends TestCase
{
    protected function tearDown(): void
    {
        Request::setTrustedProxies([], 0);
    }

    private function scopeMatcher(): ScopeMatcher
    {
        $backend = new class implements RequestMatcherInterface {
            public function matches(Request $request): bool
            {
                return str_starts_with($request->getPathInfo(), '/contao');
            }
        };
        $frontend = new class implements RequestMatcherInterface {
            public function matches(Request $request): bool
            {
                return false;
            }
        };

        return new ScopeMatcher($backend, $frontend, new RequestStack());
    }

    private function translator(): TranslatorInterface
    {
        return new class implements TranslatorInterface {
            public function trans(string $id, array $parameters = [], ?string $domain = null, ?string $locale = null): string
            {
                return $id; // force the listener's built-in fallback message
            }

            public function getLocale(): string
            {
                return 'en';
            }
        };
    }

    private function listener(ProtectionGate $gate): BackendLoginProtectionListener
    {
        return new BackendLoginProtectionListener($gate, $this->scopeMatcher(), $this->translator());
    }

    private function freeGate(): ProtectionGate
    {
        $connection = SqliteDatabase::create();
        $clock = new FrozenClock();

        return new ProtectionGate(
            SettingsFactory::create($connection, $clock),
            new IpBlockRepository($connection, $clock, new IpMatcher()),
            new IpMatcher(),
            new SecurityEventRepository($connection, $clock),
            new EntitlementPolicy(),
            $clock,
        );
    }

    private function event(Request $request): RequestEvent
    {
        return new RequestEvent($this->createStub(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST);
    }

    private function loginRequest(string $ip, array $server = []): Request
    {
        return Request::create('/contao/login', 'POST', ['FORM_SUBMIT' => 'tl_login', 'username' => 'admin'], [], [], ['REMOTE_ADDR' => $ip] + $server);
    }

    public function testANonLoginRequestIsIgnored(): void
    {
        $event = $this->event(Request::create('/contao', 'GET'));
        $this->listener($this->freeGate())->onKernelRequest($event);

        self::assertNull($event->getResponse());
    }

    public function testAPostWithoutTheLoginMarkerIsIgnored(): void
    {
        $event = $this->event(Request::create('/contao/login', 'POST', ['FORM_SUBMIT' => 'tl_something_else']));
        $this->listener($this->freeGate())->onKernelRequest($event);

        self::assertNull($event->getResponse());
    }

    public function testAFreeInstallationNeverGets429(): void
    {
        $event = $this->event($this->loginRequest('198.51.100.5'));
        $this->listener($this->freeGate())->onKernelRequest($event);

        self::assertNull($event->getResponse());
    }

    public function testABlockedSourceIsRejectedWith429AndRetryAfter(): void
    {
        if (!SignedRecordFactory::isSupported()) {
            self::markTestSkipped('sodium not available');
        }

        $connection = SqliteDatabase::create();
        SqliteDatabase::addRoot($connection, SignedRecordFactory::HOST, fallback: true);
        $clock = new FrozenClock(new \DateTimeImmutable('2026-09-03 12:00:00'));

        $settings = SettingsFactory::create($connection, $clock);
        $settings->update(['__group_active_protection' => '1', SettingSchema::PROTECTION_ENABLED => '1'], 'tester');

        $blocks = new IpBlockRepository($connection, $clock, new IpMatcher());
        $blocks->manualBlock('198.51.100.9', 'test', 'tester', 900);

        $factory = new SignedRecordFactory();
        $gate = new ProtectionGate(
            $settings,
            $blocks,
            new IpMatcher(),
            new SecurityEventRepository($connection, $clock),
            new EntitlementPolicy($factory->resolver($connection, $factory->recordBytes())),
            $clock,
        );

        $event = $this->event($this->loginRequest('198.51.100.9'));
        $this->listener($gate)->onKernelRequest($event);

        $response = $event->getResponse();
        self::assertInstanceOf(Response::class, $response);
        self::assertSame(429, $response->getStatusCode());
        self::assertNotNull($response->headers->get('Retry-After'));
        self::assertSame('Access to the backend login is temporarily restricted.', $response->getContent());
        // Generic — no username / admin / threshold detail.
        self::assertStringNotContainsString('admin', (string) $response->getContent());
    }

    public function testASpoofedForwardedHeaderCannotChangeTheSourceThatIsChecked(): void
    {
        if (!SignedRecordFactory::isSupported()) {
            self::markTestSkipped('sodium not available');
        }

        Request::setTrustedProxies([], 0);

        $connection = SqliteDatabase::create();
        SqliteDatabase::addRoot($connection, SignedRecordFactory::HOST, fallback: true);
        $clock = new FrozenClock(new \DateTimeImmutable('2026-09-03 12:00:00'));

        $settings = SettingsFactory::create($connection, $clock);
        $settings->update(['__group_active_protection' => '1', SettingSchema::PROTECTION_ENABLED => '1'], 'tester');

        $blocks = new IpBlockRepository($connection, $clock, new IpMatcher());
        // The REAL socket address is blocked.
        $blocks->manualBlock('198.51.100.9', 'test', 'tester', 900);

        $factory = new SignedRecordFactory();
        $gate = new ProtectionGate($settings, $blocks, new IpMatcher(), new SecurityEventRepository($connection, $clock), new EntitlementPolicy($factory->resolver($connection, $factory->recordBytes())), $clock);

        // Attacker spoofs X-Forwarded-For to pretend to be a different, unblocked address.
        $request = $this->loginRequest('198.51.100.9', ['HTTP_X_FORWARDED_FOR' => '203.0.113.200']);
        $event = $this->event($request);
        $this->listener($gate)->onKernelRequest($event);

        self::assertSame(429, $event->getResponse()?->getStatusCode(), 'the spoofed header must be ignored — the real blocked IP still wins');

        // Ensure this test file references a real enum so a rename is caught.
        self::assertNotNull(FindingStatus::Open);
        self::assertInstanceOf(SecuritySuiteSettings::class, $settings);
    }
}
