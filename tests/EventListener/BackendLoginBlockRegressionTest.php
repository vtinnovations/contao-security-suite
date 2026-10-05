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
use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestMatcherInterface;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Contracts\Translation\TranslatorInterface;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\EventListener\BackendLoginProtectionListener;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\IpBlockRecord;
use Vtinnovations\ContaoSecuritySuite\Protection\IpBlockRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\IpMatcher;
use Vtinnovations\ContaoSecuritySuite\Protection\ProtectionGate;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SignedRecordFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * REGRESSION — "a manually blocked IP can still open the backend login".
 *
 * Root cause: the protection listener only inspected the login *POST* (`tl_login` form submit),
 * so a blocked source still received the ordinary login form on the GET; and standing blocks were
 * only consulted while automatic detection was switched on. A block must stop the whole BACKEND
 * surface for that source — and nothing of the frontend.
 */
final class BackendLoginBlockRegressionTest extends TestCase
{
    private const IP = '42.105.192.210';

    private Connection $connection;
    private FrozenClock $clock;
    private SecuritySuiteSettings $settings;
    private IpBlockRepository $blocks;
    private ProtectionGate $gate;

    protected function setUp(): void
    {
        if (!SignedRecordFactory::isSupported()) {
            self::markTestSkipped('sodium not available');
        }

        $this->connection = SqliteDatabase::create();
        SqliteDatabase::addRoot($this->connection, SignedRecordFactory::HOST, fallback: true);
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-09-03 12:00:00'));
        $this->settings = SettingsFactory::create($this->connection, $this->clock);
        $this->blocks = new IpBlockRepository($this->connection, $this->clock, new IpMatcher());

        $factory = new SignedRecordFactory();
        $this->gate = new ProtectionGate(
            $this->settings,
            $this->blocks,
            new IpMatcher(),
            new SecurityEventRepository($this->connection, $this->clock),
            new EntitlementPolicy($factory->resolver($this->connection, $factory->recordBytes())),
            $this->clock,
        );
    }

    protected function tearDown(): void
    {
        Request::setTrustedProxies([], 0);
    }

    private function listener(): BackendLoginProtectionListener
    {
        $backend = new class() implements RequestMatcherInterface {
            public function matches(Request $request): bool
            {
                return str_starts_with($request->getPathInfo(), '/contao');
            }
        };
        $frontend = new class() implements RequestMatcherInterface {
            public function matches(Request $request): bool
            {
                return !str_starts_with($request->getPathInfo(), '/contao');
            }
        };
        $translator = new class() implements TranslatorInterface {
            public function trans(string $id, array $parameters = [], ?string $domain = null, ?string $locale = null): string
            {
                return $id;
            }

            public function getLocale(): string
            {
                return 'en';
            }
        };

        return new BackendLoginProtectionListener($this->gate, new ScopeMatcher($backend, $frontend, new RequestStack()), $translator);
    }

    private function respondStatus(string $method, string $path, string $ip, array $post = []): ?int
    {
        $request = Request::create($path, $method, $post, [], [], ['REMOTE_ADDR' => $ip]);
        $event = new RequestEvent($this->createStub(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST);
        $this->listener()->onKernelRequest($event);

        return $event->getResponse()?->getStatusCode();
    }

    private function loginGet(string $ip): ?int
    {
        return $this->respondStatus('GET', '/contao/login', $ip);
    }

    private function loginPost(string $ip): ?int
    {
        return $this->respondStatus('POST', '/contao/login', $ip, ['FORM_SUBMIT' => 'tl_login', 'username' => 'admin']);
    }

    // ---- the reported bug ---------------------------------------------------------------------

    public function testAManuallyBlockedIpCannotLoadTheBackendLoginForm(): void
    {
        $this->blocks->manualBlock(self::IP, 'Manually blocked by admin', 'admin', 86400);

        self::assertSame(429, $this->loginGet(self::IP), 'GET /contao/login must not serve the login form');
        self::assertNull($this->loginGet('203.0.113.9'), 'an unrelated source still sees the form');
    }

    public function testAManuallyBlockedIpCannotPostTheLoginEither(): void
    {
        $this->blocks->manualBlock(self::IP, 'Manually blocked by admin', 'admin', 86400);

        self::assertSame(429, $this->loginPost(self::IP));
    }

    public function testEveryBackendEndpointIsClosedToABlockedSource(): void
    {
        $this->blocks->manualBlock(self::IP, 'Manually blocked by admin', 'admin', 0);

        foreach (['/contao', '/contao/login', '/contao/login-link', '/contao/password', '/contao/confirm', '/contao/logout', '/contao/main.php'] as $path) {
            self::assertSame(429, $this->respondStatus('GET', $path, self::IP), $path);
        }
    }

    public function testTheBlockedResponseIsGenericAndCarriesNoInternals(): void
    {
        $this->blocks->manualBlock(self::IP, 'Manually blocked by admin because of reasons', 'admin', 86400);
        $request = Request::create('/contao/login', 'GET', [], [], [], ['REMOTE_ADDR' => self::IP]);
        $event = new RequestEvent($this->createStub(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST);
        $this->listener()->onKernelRequest($event);
        $response = $event->getResponse();

        self::assertSame('Access to the backend login is temporarily restricted.', $response->getContent());
        self::assertNotNull($response->headers->get('Retry-After'));
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        foreach (['admin', 'reasons', 'threshold', self::IP] as $leak) {
            self::assertStringNotContainsString($leak, (string) $response->getContent());
        }
    }

    public function testTheFrontendIsNeverBlocked(): void
    {
        $this->blocks->manualBlock(self::IP, 'x', 'admin', 86400);

        foreach (['/', '/en/home.html', '/files/image.jpg', '/_contao/page'] as $path) {
            self::assertNull($this->respondStatus('GET', $path, self::IP), $path.' is a public / frontend request');
        }
    }

    // ---- the same engine for every kind of block ------------------------------------------------

    public function testAnAutomaticBlockBehavesExactlyLikeAManualOne(): void
    {
        $this->blocks->autoBlock(self::IP, IpBlockRecord::RULE_SOURCE_IP, '30 failed logins', null, 900, 30, 0, false);

        self::assertSame(429, $this->loginGet(self::IP));
        self::assertSame(429, $this->loginPost(self::IP));
    }

    public function testABlockHoldsEvenWhileAutomaticDetectionIsSwitchedOff(): void
    {
        $this->settings->update(['__group_active_protection' => '1', SettingSchema::PROTECTION_ENABLED => '0'], 'admin');
        $this->blocks->manualBlock(self::IP, 'x', 'admin', 86400);

        self::assertFalse($this->gate->isActive(), 'automatic detection is off');
        self::assertSame(429, $this->loginGet(self::IP), 'an explicit block must hold regardless');
    }

    public function testIpv6AndCanonicalForms(): void
    {
        $this->blocks->manualBlock('2001:db8::1', 'x', 'admin', 86400);

        self::assertSame(429, $this->loginGet('2001:db8::1'));
        self::assertSame(429, $this->loginGet('2001:0DB8:0000:0000:0000:0000:0000:0001'), 'the long / upper-case form is the same host');
        self::assertNull($this->loginGet('2001:db8::2'));
    }

    public function testACidrBlockCoversItsRangeOnly(): void
    {
        $this->blocks->manualBlock('42.105.192.0/24', 'x', 'admin', 86400);

        self::assertSame(429, $this->loginGet(self::IP));
        self::assertSame(429, $this->loginGet('42.105.192.1'));
        self::assertNull($this->loginGet('42.105.193.1'));

        $this->blocks->manualBlock('2001:db8:abcd::/48', 'x', 'admin', 86400);
        self::assertSame(429, $this->loginGet('2001:db8:abcd:1::5'));
        self::assertNull($this->loginGet('2001:db8:abce::5'));
    }

    public function testTheExactIpSurvivesPaddingAndTheForwardedHeaderCannotSpoofIt(): void
    {
        $this->blocks->manualBlock('  '.self::IP.'  ', 'x', 'admin', 86400);

        $request = Request::create('/contao/login', 'GET', [], [], [], ['REMOTE_ADDR' => self::IP, 'HTTP_X_FORWARDED_FOR' => '203.0.113.200']);
        $event = new RequestEvent($this->createStub(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST);
        $this->listener()->onKernelRequest($event);

        self::assertSame(429, $event->getResponse()?->getStatusCode());
        self::assertSame(self::IP, (string) $this->connection->fetchOne("SELECT ip FROM tl_secsuite_ip_block WHERE status = 'active'"), 'the persisted representation is the canonical address');
    }

    // ---- lifecycle ----------------------------------------------------------------------------

    public function testAnExpiredBlockLetsTheLoginPageLoadAgain(): void
    {
        $this->blocks->manualBlock(self::IP, 'x', 'admin', 900);
        self::assertSame(429, $this->loginGet(self::IP));

        $this->clock->set('+16 minutes');

        self::assertNull($this->loginGet(self::IP));
    }

    public function testAnUnblockedSourceLoadsTheLoginPageAgain(): void
    {
        $outcome = $this->blocks->manualBlock(self::IP, 'x', 'admin', 0);
        self::assertSame(429, $this->loginGet(self::IP));

        $this->blocks->lift($outcome->record->id, 'admin', 'Unblocked by administrator');

        self::assertNull($this->loginGet(self::IP));
        self::assertNull($this->loginPost(self::IP));
    }

    // ---- trusted precedence -----------------------------------------------------------------------

    public function testTrustedBypassesAnAutomaticBlockButAManualBlockWins(): void
    {
        $this->settings->update(['__group_active_protection' => '1', SettingSchema::PROTECTION_TRUSTED_SOURCES => self::IP], 'admin');

        $this->blocks->autoBlock(self::IP, IpBlockRecord::RULE_SOURCE_IP, 'x', null, 900, 30, 0, false);
        self::assertNull($this->loginGet(self::IP), 'trusted sources bypass AUTOMATIC protection');

        $this->blocks->manualBlock(self::IP, 'x', 'admin', 86400);
        self::assertSame(429, $this->loginGet(self::IP), 'a deliberate manual block always wins over trust');
    }

    // ---- editions ---------------------------------------------------------------------------------

    public function testFreeNeverEnforcesBlocks(): void
    {
        $gate = new ProtectionGate($this->settings, $this->blocks, new IpMatcher(), new SecurityEventRepository($this->connection, $this->clock), new EntitlementPolicy(), $this->clock);
        $this->blocks->manualBlock(self::IP, 'x', 'admin', 86400);

        self::assertTrue($gate->standingBlockDecision(self::IP)->allowed);
    }

    public function testBlockingATrustedSourceNeedsADeliberateConfirmation(): void
    {
        $controller = (string) file_get_contents(__DIR__.'/../../src/Controller/Backend/ProtectionController.php');
        $twig = (string) file_get_contents(__DIR__.'/../../contao/templates/security_suite/_protection.html.twig');

        self::assertStringContainsString("'confirm_trusted'", $controller);
        self::assertStringContainsString('targetIsTrusted($target)', $controller);
        self::assertStringContainsString('name="confirm_trusted"', $twig);
        // the controller's user-facing messages are translated, never hard-coded English
        self::assertStringNotContainsString("Message::addError('", $controller);
        self::assertStringNotContainsString("Message::addConfirmation(\\sprintf('", $controller);
    }
}
