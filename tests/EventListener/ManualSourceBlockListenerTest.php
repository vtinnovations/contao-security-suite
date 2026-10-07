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

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\EventListener\ManualSourceBlockListener;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\ClientIpDiagnostics;
use Vtinnovations\ContaoSecuritySuite\Protection\ClientIpResolver;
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
 * AUTOMATED proof of the global manual-block listener. It exercises the listener the way the kernel
 * does (a RequestEvent per request); it does not prove what a real phone's request resolves to — that
 * needs the live procedure and the Active Protection diagnostic.
 */
final class ManualSourceBlockListenerTest extends TestCase
{
    private const REPORTED = '42.110.161.156';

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
        $this->gate = $this->gate(true);
    }

    protected function tearDown(): void
    {
        Request::setTrustedProxies([], 0);
    }

    /** @param 'pro'|'free'|'none'|bool $edition */
    private function gate(string|bool $edition): ProtectionGate
    {
        $edition = true === $edition ? 'pro' : (false === $edition ? 'none' : $edition);
        $factory = new SignedRecordFactory();
        $resolver = match ($edition) {
            'pro' => $factory->resolver($this->connection, $factory->recordBytes()),
            'free' => $factory->resolver($this->connection, $factory->recordBytes([], 'free')),
            default => $factory->resolver($this->connection, null),
        };

        return new ProtectionGate(
            $this->settings,
            $this->blocks,
            new IpMatcher(),
            new SecurityEventRepository($this->connection, $this->clock),
            new EntitlementPolicy($resolver),
            $this->clock,
        );
    }

    private function httpStatus(string $path, string $ip, string $method = 'GET', bool $main = true, ?ProtectionGate $gate = null, array $server = []): ?int
    {
        $request = Request::create($path, $method, [], [], [], ['REMOTE_ADDR' => $ip] + $server);
        $event = new RequestEvent(
            $this->createStub(HttpKernelInterface::class),
            $request,
            $main ? HttpKernelInterface::MAIN_REQUEST : HttpKernelInterface::SUB_REQUEST,
        );
        (new ManualSourceBlockListener($gate ?? $this->gate, new ClientIpResolver()))->onKernelRequest($event);

        return $event->getResponse()?->getStatusCode();
    }

    private function totalAttempts(string $target): int
    {
        foreach ($this->blocks->activeBlocks(50) as $block) {
            if ($block->target() === $target) {
                return $block->totalAttempts();
            }
        }

        self::fail('block not found: '.$target);
    }

    public function testTheReportedIpv4IsDeniedOnTheFrontend(): void
    {
        $this->blocks->manualBlock(self::REPORTED, 'Manually blocked by admin', 'admin', 0);

        self::assertSame(403, $this->httpStatus('/', self::REPORTED));
        self::assertSame(403, $this->httpStatus('/some/page.html', self::REPORTED));
        self::assertNull($this->httpStatus('/', '42.110.170.7'), 'a different address is not affected');
    }

    public function testBackendLoginAndAuthenticatedBackendAreDenied(): void
    {
        $this->blocks->manualBlock(self::REPORTED, 'Manually blocked by admin', 'admin', 0);

        self::assertSame(403, $this->httpStatus('/contao/login', self::REPORTED));
        self::assertSame(403, $this->httpStatus('/contao/login', self::REPORTED, 'POST'));
        // An authenticated session changes nothing: the listener never looks at it.
        self::assertSame(403, $this->httpStatus('/contao?do=security_suite_dashboard', self::REPORTED));
        self::assertSame(403, $this->httpStatus('/contao-security-suite/protection/unblock', self::REPORTED, 'POST'));
    }

    public function testIpv6ExactAndBothCidrFamiliesAreDenied(): void
    {
        $this->blocks->manualBlock('2409:4081:ab12::1', 'Manually blocked by admin', 'admin', 0);
        $this->blocks->manualBlock('42.110.161.0/24', 'Manually blocked by admin', 'admin', 0);
        $this->blocks->manualBlock('2001:db8:55::/48', 'Manually blocked by admin', 'admin', 0);

        self::assertSame(403, $this->httpStatus('/', '2409:4081:ab12::1'));
        self::assertSame(403, $this->httpStatus('/', '42.110.161.200'));
        self::assertSame(403, $this->httpStatus('/', '2001:db8:55:1::9'));
        self::assertNull($this->httpStatus('/', '2409:4081:ab12::2'));
        self::assertNull($this->httpStatus('/', '42.110.162.1'));
    }

    public function testAnIpv4BlockDoesNotMatchTheSamePhoneOnIpv6(): void
    {
        $this->blocks->manualBlock(self::REPORTED, 'Manually blocked by admin', 'admin', 0);

        self::assertNull($this->httpStatus('/', '2409:4081:ab12:3::77'));
    }

    public function testTheManualBlockHoldsWhileAutomaticProtectionIsOff(): void
    {
        $this->settings->update(['__group_active_protection' => '1', SettingSchema::PROTECTION_ENABLED => '0'], 'admin');
        $this->blocks->manualBlock(self::REPORTED, 'Manually blocked by admin', 'admin', 0);

        self::assertSame(403, $this->httpStatus('/', self::REPORTED));
        self::assertSame(403, $this->httpStatus('/contao/login', self::REPORTED));
    }

    public function testAManualBlockWinsOverTrustAndAdministratorStatus(): void
    {
        $this->settings->update(['__group_active_protection' => '1', SettingSchema::PROTECTION_TRUSTED_SOURCES => self::REPORTED], 'admin');
        $this->blocks->manualBlock(self::REPORTED, 'Manually blocked by admin', 'admin', 0);

        self::assertSame(403, $this->httpStatus('/', self::REPORTED), 'trust is not an exception to a manual block');
    }

    public function testAnAutomaticBlockIsLeftToTheScopedListeners(): void
    {
        $this->blocks->autoBlock('203.0.113.50', \Vtinnovations\ContaoSecuritySuite\Protection\IpBlockRecord::RULE_SOURCE_IP, 'test', null, 3600, 5, 0, false);

        self::assertNull($this->httpStatus('/', '203.0.113.50'), 'the global manual listener only acts on manual blocks');
    }

    public function testSubRequestsAreIgnored(): void
    {
        $this->blocks->manualBlock(self::REPORTED, 'Manually blocked by admin', 'admin', 0);

        self::assertNull($this->httpStatus('/', self::REPORTED, 'GET', false));
    }

    public function testEveryRejectedRequestCountsOnTheBlock(): void
    {
        $this->blocks->manualBlock(self::REPORTED, 'Manually blocked by admin', 'admin', 0);
        self::assertSame(0, $this->totalAttempts(self::REPORTED));

        $this->clock->set('+5 minutes');
        $this->httpStatus('/', self::REPORTED);
        $this->httpStatus('/contao/login', self::REPORTED);
        $this->httpStatus('/', '198.51.100.1');

        self::assertSame(2, $this->totalAttempts(self::REPORTED));
        $active = $this->blocks->activeBlocks(5)[0];
        self::assertNotNull($active->lastActivityAt);
    }

    public function testUnblockWorksOnTheFirstActionAndTheNextRequestPasses(): void
    {
        $outcome = $this->blocks->manualBlock(self::REPORTED, 'Manually blocked by admin', 'admin', 0);
        self::assertSame(403, $this->httpStatus('/', self::REPORTED));

        self::assertNotNull($this->blocks->lift($outcome->record->id, 'admin', 'Unblocked by administrator'));

        self::assertNull($this->httpStatus('/', self::REPORTED));
        self::assertNull($this->httpStatus('/contao/login', self::REPORTED));
    }

    public function testWithoutAProLicenceNothingIsEnforcedAndTheDiagnosticSaysSo(): void
    {
        $this->blocks->manualBlock(self::REPORTED, 'Manually blocked by admin', 'admin', 0);
        $free = $this->gate(false);

        self::assertNull($this->httpStatus('/', self::REPORTED, gate: $free));

        $diagnostic = (new ClientIpDiagnostics($free, $this->blocks))->inspect(Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => self::REPORTED]));
        self::assertFalse($diagnostic->enforcing);
        self::assertTrue($diagnostic->matchesExactManual, 'the block exists and matches');
        self::assertFalse($diagnostic->deny, 'but it is not enforced');
    }

    public function testTheDiagnosticAndEnforcementUseTheSameResolverAndDecision(): void
    {
        $this->blocks->manualBlock(self::REPORTED, 'Manually blocked by admin', 'admin', 0);
        $diagnostics = new ClientIpDiagnostics($this->gate, $this->blocks);

        // Untrusted peer sending a forged header: both ignore it.
        $forged = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '198.51.100.7', 'HTTP_X_FORWARDED_FOR' => self::REPORTED]);
        $d = $diagnostics->inspect($forged);
        self::assertSame('198.51.100.7', $d->enforcementIp);
        self::assertFalse($d->deny);
        self::assertTrue($d->hasForwardedFor);
        self::assertTrue($d->proxyUnreliable, 'forwarding headers that are ignored are evidence of a mis-set trusted-proxy list');
        self::assertNull($this->httpStatus('/', '198.51.100.7', server: ['HTTP_X_FORWARDED_FOR' => self::REPORTED]));

        // Trusted proxy: both use the forwarded visitor.
        Request::setTrustedProxies(['10.0.0.1'], Request::HEADER_X_FORWARDED_FOR);
        $trusted = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => self::REPORTED]);
        $d = $diagnostics->inspect($trusted);
        self::assertSame(self::REPORTED, $d->enforcementIp);
        self::assertTrue($d->viaTrustedProxy);
        self::assertTrue($d->deny);
        self::assertSame($d->enforcementIp, (new ClientIpResolver())->resolve($trusted));
        self::assertSame(403, $this->httpStatus('/', '10.0.0.1', server: ['HTTP_X_FORWARDED_FOR' => self::REPORTED]));
    }

    public function testASeenProxyAddressIsFlaggedAsUnreliable(): void
    {
        $diagnostics = new ClientIpDiagnostics($this->gate, $this->blocks);

        foreach (['10.1.2.3', '127.0.0.1', '192.168.0.5'] as $privatePeer) {
            $d = $diagnostics->inspect(Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => $privatePeer]));
            self::assertTrue($d->proxyUnreliable, $privatePeer);
        }

        $d = $diagnostics->inspect(Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '203.0.113.9']));
        self::assertFalse($d->proxyUnreliable);
        self::assertSame('ipv4', $d->family);
    }

    public function testCidrAndExactMatchesAreReportedSeparately(): void
    {
        $this->blocks->manualBlock('42.110.161.0/24', 'Manually blocked by admin', 'admin', 0);
        $d = (new ClientIpDiagnostics($this->gate, $this->blocks))->inspect(Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => self::REPORTED]));

        self::assertTrue($d->matchesManualNetwork);
        self::assertFalse($d->matchesExactManual);
        self::assertTrue($d->deny);
        self::assertNotNull($d->blockId);
    }

    public function testTheListenerRunsBeforeRoutingAndTheFirewall(): void
    {
        $services = (string) file_get_contents(__DIR__.'/../../src/Resources/config/services.yaml');

        self::assertMatchesRegularExpression(
            '/ManualSourceBlockListener:.*?kernel\.request, method: onKernelRequest, priority: 250/s',
            $services,
        );
    }

    // ---- licence context -------------------------------------------------------------------

    public function testTheEntitlementNeverReadsASessionOrAnAuthenticatedUser(): void
    {
        $forbidden = [\Symfony\Component\HttpFoundation\RequestStack::class, \Symfony\Bundle\SecurityBundle\Security::class, \Symfony\Component\HttpFoundation\Session\SessionInterface::class, \Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface::class, \Contao\CoreBundle\Framework\ContaoFramework::class];

        foreach ([\Vtinnovations\ContaoSecuritySuite\Edition\EditionResolver::class, \Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy::class] as $class) {
            foreach ((new \ReflectionClass($class))->getConstructor()->getParameters() as $parameter) {
                $type = (string) $parameter->getType();
                foreach ($forbidden as $name) {
                    self::assertStringNotContainsString($name, $type, $class.' must not depend on '.$name);
                    self::assertNotSame($name, ltrim($type, '?'));
                }
            }
        }
    }

    public function testProIsResolvedForAnonymousRequestsWithNoSessionAtAll(): void
    {
        $this->blocks->manualBlock(self::REPORTED, 'Manually blocked by admin', 'admin', 0);
        $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => self::REPORTED]);
        self::assertFalse($request->hasSession(), 'the request carries no session and no authenticated backend user');

        // A fresh container-equivalent gate per request, as in production (state is memoised per request).
        foreach (['/', '/contao/login', '/contao?do=security_suite_dashboard'] as $path) {
            self::assertTrue($this->gate('pro')->enforcesBlocks(), $path);
            self::assertSame(403, $this->httpStatus($path, self::REPORTED, gate: $this->gate('pro')), $path);
        }
    }

    public function testTheBackendLoginListenerAlsoEnforcesWithoutASession(): void
    {
        $this->blocks->manualBlock(self::REPORTED, 'Manually blocked by admin', 'admin', 0);
        $backend = new class() implements \Symfony\Component\HttpFoundation\RequestMatcherInterface {
            public function matches(Request $request): bool
            {
                return str_starts_with($request->getPathInfo(), '/contao');
            }
        };
        $frontend = new class() implements \Symfony\Component\HttpFoundation\RequestMatcherInterface {
            public function matches(Request $request): bool
            {
                return !str_starts_with($request->getPathInfo(), '/contao');
            }
        };
        $translator = $this->createStub(\Symfony\Contracts\Translation\TranslatorInterface::class);
        $listener = new \Vtinnovations\ContaoSecuritySuite\EventListener\BackendLoginProtectionListener(
            $this->gate('pro'),
            new \Contao\CoreBundle\Routing\ScopeMatcher($backend, $frontend, new \Symfony\Component\HttpFoundation\RequestStack()),
            $translator,
        );
        $request = Request::create('/contao/login', 'GET', [], [], [], ['REMOTE_ADDR' => self::REPORTED]);
        $event = new RequestEvent($this->createStub(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST);
        $listener->onKernelRequest($event);

        self::assertNotNull($event->getResponse(), 'a blocked source gets no login form, authenticated or not');
    }

    /** @return iterable<string, array{string, bool}> */
    public static function editions(): iterable
    {
        yield 'unlicensed' => ['none', false];
        yield 'free' => ['free', false];
        yield 'pro' => ['pro', true];
    }

    /**
     * @dataProvider editions
     */
    public function testOnlyProEnforcesAndTheDiagnosticAgrees(string $edition, bool $enforces): void
    {
        $this->blocks->manualBlock('42.110.161.0/24', 'Manually blocked by admin', 'admin', 0);
        $gate = $this->gate($edition);

        self::assertSame($enforces ? 403 : null, $this->httpStatus('/', self::REPORTED, gate: $gate));
        self::assertSame($enforces ? 403 : null, $this->httpStatus('/contao/login', self::REPORTED, gate: $gate));

        $d = (new ClientIpDiagnostics($gate, $this->blocks))->inspect(Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => self::REPORTED]));
        self::assertSame($enforces, $d->enforcing);
        self::assertSame('none' === $edition ? 'unlicensed' : $edition, $d->licenceState);
        self::assertSame($enforces, $d->deny);
        self::assertTrue($d->matchesManualNetwork, 'the stored block is reported as matching either way');
        self::assertSame($enforces, null === $d->enforcementReason);
        self::assertSame($enforces ? 'pro' : $d->licenceState, $gate->enforcementStatus()['state']);
    }

    public function testALicenceLossSuspendsEnforcementWithoutDeletingTheBlockAndProRestoresIt(): void
    {
        $this->blocks->manualBlock('42.110.161.0/24', 'Manually blocked by admin', 'admin', 0);
        self::assertSame(403, $this->httpStatus('/', self::REPORTED));

        $free = $this->gate('free');
        self::assertNull($this->httpStatus('/', self::REPORTED, gate: $free));
        self::assertCount(1, $this->blocks->activeBlocks(10), 'the stored block and its history are untouched');

        self::assertSame(403, $this->httpStatus('/', self::REPORTED, gate: $this->gate('pro')));
        self::assertSame(2, $this->totalAttemptsOfFirst(), 'only the two enforced requests counted; the Free one did not');
    }

    public function testWildcardBlocksDenyFrontendAndBackendAndCount(): void
    {
        $targets = (new \Vtinnovations\ContaoSecuritySuite\Protection\ManualBlockInputParser(new IpMatcher()))->parse('42.110.161.*')->targets;
        $this->blocks->manualBlock($targets[0], 'Manually blocked by admin', 'admin', 0);

        self::assertSame(403, $this->httpStatus('/', self::REPORTED));
        self::assertSame(403, $this->httpStatus('/contao/login', self::REPORTED));
        self::assertNull($this->httpStatus('/', '42.110.162.1'));
        self::assertSame(2, $this->totalAttemptsOfFirst());
        self::assertNotNull($this->blocks->activeBlocks(1)[0]->lastActivityAt);
    }

    private function totalAttemptsOfFirst(): int
    {
        return $this->blocks->activeBlocks(1)[0]->totalAttempts();
    }
}
