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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Integration;

use Contao\CoreBundle\Routing\Matcher\BackendMatcher;
use Contao\CoreBundle\Routing\Matcher\FrontendMatcher;
use Contao\CoreBundle\Routing\ScopeMatcher;
use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\EventListener\StageTwoRequestListener;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\DangerousUploadInspector;
use Vtinnovations\ContaoSecuritySuite\Protection\IpBlockRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\IpMatcher;
use Vtinnovations\ContaoSecuritySuite\Protection\ProbeSignatureCatalog;
use Vtinnovations\ContaoSecuritySuite\Protection\ProtectionGate;
use Vtinnovations\ContaoSecuritySuite\Protection\ReputationScorer;
use Vtinnovations\ContaoSecuritySuite\Protection\RequestAbuseRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\SourceReputationRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\StageTwoRequestProtection;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SignedRecordFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * Request-event harness for the real Stage-2 evaluator/listener pair. A full
 * Contao application is not present in this bundle-only checkout, so this uses
 * Contao's real ScopeMatcher and Symfony RequestEvent with real SQLite-backed
 * repositories and a genuinely signed Pro test record.
 */
final class StageTwoRequestLifecycleTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private StageTwoRequestListener $listener;
    private \Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings $settings;
    private IpBlockRepository $blocks;

    protected function setUp(): void
    {
        if (!SignedRecordFactory::isSupported()) {
            self::markTestSkipped('The sodium extension is not available.');
        }

        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-10-05 12:00:00'));
        SqliteDatabase::addRoot($this->connection, SignedRecordFactory::HOST, fallback: true);
        $this->settings = SettingsFactory::create($this->connection, $this->clock);
        $this->settings->update([
            SettingSchema::PROTECTION_ENABLED => '1',
            SettingSchema::PROTECTION_AUTO_BLOCK => '1',
            '__group_active_protection' => '1',
            SettingSchema::ABUSE_ENABLED => '1',
            '__group_request_abuse' => '1',
        ], 'runtime-test');
        self::assertTrue($this->settings->protectionConfig()->enabled);
        self::assertTrue($this->settings->protectionConfig()->autoBlock);

        $events = new SecurityEventRepository($this->connection, $this->clock);
        $matcher = new IpMatcher();
        $this->blocks = new IpBlockRepository($this->connection, $this->clock, $matcher);
        $licenceFactory = new SignedRecordFactory();
        $entitlement = new EntitlementPolicy($licenceFactory->resolver($this->connection, $licenceFactory->recordBytes()));
        self::assertTrue($entitlement->isPro(), 'The runtime harness must exercise the Pro request path.');
        $gate = new ProtectionGate($this->settings, $this->blocks, $matcher, $events, $entitlement, $this->clock);
        $sources = new SourceReputationRepository($this->connection, $this->clock, new ReputationScorer());
        $scope = new ScopeMatcher(new BackendMatcher(), new FrontendMatcher(), new RequestStack());
        $protection = new StageTwoRequestProtection(
            $this->settings,
            $gate,
            $scope,
            new ProbeSignatureCatalog(),
            $sources,
            new RequestAbuseRepository($this->connection, $this->clock),
            new DangerousUploadInspector(),
            $events,
            $entitlement,
        );
        $this->listener = new StageTwoRequestListener($protection);
    }

    public function testHighConfidenceProbeIsRejectedAndItsStandingBlockRejectsTheNextRequest(): void
    {
        $ip = '198.51.100.44';
        $paths = ['/.env', '/.git/config', '/wp-login.php', '/xmlrpc.php', '/backup.zip'];

        foreach ($paths as $path) {
            $event = $this->dispatch(Request::create($path, 'GET', [], [], [], ['REMOTE_ADDR' => $ip]));
            if ('/backup.zip' !== $path) {
                self::assertFalse($event->hasResponse(), $path.' should be observed before confidence is reached');
            }
        }

        $profile = $this->connection->fetchAssociative('SELECT * FROM tl_secsuite_source WHERE ip = ?', [$ip]);
        self::assertIsArray($profile);
        self::assertSame(5, (int) $profile['pathProbes']);
        self::assertSame(1, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_ip_block WHERE ip = ?', [$ip]));
        self::assertSame(429, $this->dispatch(Request::create('/random-public-page', 'GET', [], [], [], ['REMOTE_ADDR' => $ip]))->getResponse()->getStatusCode());
        self::assertSame(1, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_event WHERE eventType = ?', ['malicious_path_probe']));
    }

    public function testOrdinaryNotFoundAndNormalUploadRemainUnaffectedWhileDangerousUploadIsRejected(): void
    {
        $ordinary = $this->dispatch(Request::create('/ordinary-not-found-'.bin2hex(random_bytes(3)), 'GET', [], [], [], ['REMOTE_ADDR' => '198.51.100.45']));
        self::assertFalse($ordinary->hasResponse());
        self::assertSame(0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_source'));

        $dir = sys_get_temp_dir();
        $image = $dir.'/stage2-runtime-image.jpg';
        $phpLike = $dir.'/stage2-runtime-php.txt';
        file_put_contents($image, "\xFF\xD8\xFF\xE0".'normal image bytes');
        file_put_contents($phpLike, '<?php harmless fixture');

        try {
            $normal = Request::create('/', 'POST', [], [], ['upload' => new UploadedFile($image, 'photo.jpg', 'image/jpeg', null, true)], ['REMOTE_ADDR' => '198.51.100.46']);
            self::assertFalse($this->dispatch($normal)->hasResponse());

            $dangerous = Request::create('/', 'POST', [], [], ['upload' => new UploadedFile($phpLike, 'photo.jpg.php', 'image/jpeg', null, true)], ['REMOTE_ADDR' => '198.51.100.47']);
            self::assertSame(400, $this->dispatch($dangerous)->getResponse()->getStatusCode());
            self::assertSame(1, (int) $this->connection->fetchOne('SELECT dangerousUploadAttempts FROM tl_secsuite_source WHERE ip = ?', ['198.51.100.47']));
        } finally {
            @unlink($image);
            @unlink($phpLike);
        }
    }

    public function testManualBlockRejectsNormalFrontendRequestsWithGenericForbiddenResponse(): void
    {
        $blockedIp = '42.110.161.156';
        $this->blocks()->manualBlock($blockedIp, 'administrator test', 'admin', 86400);

        $blocked = $this->dispatch(Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => $blockedIp]));
        self::assertSame(403, $blocked->getResponse()?->getStatusCode());
        self::assertSame('Access denied.', $blocked->getResponse()?->getContent());
        self::assertStringContainsString('no-store', (string) $blocked->getResponse()?->headers->get('Cache-Control'));
        self::assertSame(1, (int) $this->connection->fetchOne('SELECT hitCount FROM tl_secsuite_ip_block WHERE ip = ?', [$blockedIp]));
        self::assertSame(1, (int) $this->connection->fetchOne('SELECT attemptCount + hitCount FROM tl_secsuite_ip_block WHERE ip = ?', [$blockedIp]));
        self::assertSame($this->clock->now()->getTimestamp(), (int) $this->connection->fetchOne('SELECT lastActivityAt FROM tl_secsuite_ip_block WHERE ip = ?', [$blockedIp]));

        self::assertFalse($this->dispatch(Request::create('/about?x=1', 'GET', [], [], [], ['REMOTE_ADDR' => '42.110.161.157']))->hasResponse());
        self::assertFalse($this->dispatch(Request::create('/about', 'GET', [], [], [], ['REMOTE_ADDR' => '2001:db8::156']))->hasResponse());
        self::assertFalse($this->dispatch(Request::create('/about', 'GET', [], [], [], ['REMOTE_ADDR' => '42.110.162.81']))->hasResponse());
    }

    public function testManualIpv6AndBothCidrFamiliesRejectOnlyContainedFrontendSources(): void
    {
        $this->blocks()->manualBlock('2001:db8:1234::/48', 'ipv6 range', 'admin', 86400);
        $this->blocks()->manualBlock('203.0.113.0/24', 'ipv4 range', 'admin', 86400);

        self::assertSame(403, $this->dispatch(Request::create('/de/', 'GET', [], [], [], ['REMOTE_ADDR' => '2001:db8:1234:beef::10']))->getResponse()?->getStatusCode());
        self::assertSame(403, $this->dispatch(Request::create('/en/', 'GET', [], [], [], ['REMOTE_ADDR' => '203.0.113.210']))->getResponse()?->getStatusCode());
        self::assertFalse($this->dispatch(Request::create('/en/', 'GET', [], [], [], ['REMOTE_ADDR' => '2001:db8:1235::10']))->hasResponse());
        self::assertFalse($this->dispatch(Request::create('/en/', 'GET', [], [], [], ['REMOTE_ADDR' => '203.0.114.10']))->hasResponse());
    }

    public function testManualBlockStillAppliesWhenAutomaticProtectionIsOffAndWinsOverTrust(): void
    {
        $ip = '198.51.100.62';
        $this->settings()->update([
            SettingSchema::PROTECTION_ENABLED => '0',
            SettingSchema::PROTECTION_TRUSTED_SOURCES => $ip,
            '__group_active_protection' => '1',
        ], 'runtime-test');
        $this->blocks()->manualBlock($ip, 'manual precedence', 'admin', 86400);

        self::assertSame(403, $this->dispatch(Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => $ip]))->getResponse()?->getStatusCode());
    }

    public function testRemovingOneOverlappingManualBlockDoesNotRestoreFrontendAccess(): void
    {
        $exact = $this->blocks()->manualBlock('198.51.100.63', 'exact', 'admin', 0);
        $network = $this->blocks()->manualBlock('198.51.100.0/24', 'range', 'admin', 0);

        self::assertNotNull($exact);
        self::assertNotNull($network);
        self::assertSame(403, $this->dispatch(Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '198.51.100.63']))->getResponse()?->getStatusCode());

        $this->blocks()->lift($exact->record->id, 'admin', 'test');
        self::assertSame(403, $this->dispatch(Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '198.51.100.63']))->getResponse()?->getStatusCode());

        $this->blocks()->lift($network->record->id, 'admin', 'test');
        self::assertFalse($this->dispatch(Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '198.51.100.63']))->hasResponse());
    }

    public function testFreeEntitlementDoesNotEnforceTheStageTwoListener(): void
    {
        $connection = SqliteDatabase::create();
        $clock = new FrozenClock(new \DateTimeImmutable('2026-10-05 12:00:00'));
        $settings = SettingsFactory::create($connection, $clock);
        $settings->update([SettingSchema::PROTECTION_ENABLED => '1', '__group_active_protection' => '1'], 'runtime-test');
        $events = new SecurityEventRepository($connection, $clock);
        $matcher = new IpMatcher();
        $blocks = new IpBlockRepository($connection, $clock, $matcher);
        $entitlement = EntitlementPolicy::free();
        $gate = new ProtectionGate($settings, $blocks, $matcher, $events, $entitlement, $clock);
        $scope = new ScopeMatcher(new BackendMatcher(), new FrontendMatcher(), new RequestStack());
        $protection = new StageTwoRequestProtection($settings, $gate, $scope, new ProbeSignatureCatalog(), new SourceReputationRepository($connection, $clock, new ReputationScorer()), new RequestAbuseRepository($connection, $clock), new DangerousUploadInspector(), $events, $entitlement);
        $listener = new StageTwoRequestListener($protection);
        $event = new RequestEvent($this->kernel(), Request::create('/.env', 'GET', [], [], [], ['REMOTE_ADDR' => '198.51.100.48']), HttpKernelInterface::MAIN_REQUEST);
        $listener->onKernelRequest($event);

        self::assertFalse($event->hasResponse());
        self::assertSame(0, (int) $connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_source'));
    }

    private function dispatch(Request $request): RequestEvent
    {
        $event = new RequestEvent($this->kernel(), $request, HttpKernelInterface::MAIN_REQUEST);
        $this->listener->onKernelRequest($event);

        return $event;
    }

    private function blocks(): IpBlockRepository
    {
        return $this->blocks;
    }

    private function settings(): \Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings
    {
        return $this->settings;
    }

    private function kernel(): HttpKernelInterface
    {
        return new class implements HttpKernelInterface {
            public function handle(Request $request, int $type = self::MAIN_REQUEST, bool $catch = true): \Symfony\Component\HttpFoundation\Response
            {
                return new \Symfony\Component\HttpFoundation\Response();
            }
        };
    }
}
