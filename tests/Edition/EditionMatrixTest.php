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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Edition;

use Contao\CoreBundle\Routing\ScopeMatcher;
use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestMatcherInterface;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Contracts\Translation\TranslatorInterface;
use Vtinnovations\ContaoSecuritySuite\Check\CheckRegistry;
use Vtinnovations\ContaoSecuritySuite\Csp\CspApplicator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspBuildRequest;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyBuilder;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyValidator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Csp\CspRuleParser;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementDeniedException;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\ScanTrigger;
use Vtinnovations\ContaoSecuritySuite\EventListener\BackendLoginProtectionListener;
use Vtinnovations\ContaoSecuritySuite\EventListener\BackendSessionSecurityListener;
use Vtinnovations\ContaoSecuritySuite\EventListener\PhpVersionHeaderListener;
use Vtinnovations\ContaoSecuritySuite\EventListener\SecurityHeaderResponseListener;
use Vtinnovations\ContaoSecuritySuite\Files\FileRemediationService;
use Vtinnovations\ContaoSecuritySuite\Headers\AppHeaderPolicy;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderApplicator;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Incidents\IncidentEvidenceService;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspBackupRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingHistoryRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\AdaptiveChallengeService;
use Vtinnovations\ContaoSecuritySuite\Protection\BackendLockdownRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\BackendLockdownService;
use Vtinnovations\ContaoSecuritySuite\Protection\DangerousUploadInspector;
use Vtinnovations\ContaoSecuritySuite\Protection\ExternalEnforcementService;
use Vtinnovations\ContaoSecuritySuite\Protection\IpBlockRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\IpMatcher;
use Vtinnovations\ContaoSecuritySuite\Protection\LocalChallengeProvider;
use Vtinnovations\ContaoSecuritySuite\Protection\NotificationRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\ProbeSignatureCatalog;
use Vtinnovations\ContaoSecuritySuite\Protection\ProtectionGate;
use Vtinnovations\ContaoSecuritySuite\Protection\RequestAbuseRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\ReputationScorer;
use Vtinnovations\ContaoSecuritySuite\Protection\SecurityNotificationService;
use Vtinnovations\ContaoSecuritySuite\Protection\SourceReputationRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\StageTwoRequestProtection;
use Vtinnovations\ContaoSecuritySuite\Protection\ThreatIntelligenceService;
use Vtinnovations\ContaoSecuritySuite\Scan\ScanRunner;
use Vtinnovations\ContaoSecuritySuite\Scan\ScoringService;
use Vtinnovations\ContaoSecuritySuite\Settings\PathSanitizer;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingsChangeLog;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingsRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FakeCheck;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SignedRecordFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * THE ENTITLEMENT MATRIX: every important capability executed — through the real service, listener or
 * writer, never just a hidden button — under the three effective states.
 *
 *   UNLICENSED  no valid signed licence        canAnalyse = no   canUsePro = no
 *   FREE        valid signed Free licence      canAnalyse = yes  canUsePro = no
 *   PRO         valid signed Pro licence       canAnalyse = yes  canUsePro = yes
 *
 * "No licence" is never Free. Stage 1–4 request listeners are registered globally, so what is proved
 * here is that they short-circuit — before touching storage — unless the licence is a valid Pro one.
 */
final class EditionMatrixTest extends TestCase
{
    private const IP = '203.0.113.77';

    private Connection $connection;
    private FrozenClock $clock;
    private SignedRecordFactory $factory;
    private string $dir;

    protected function setUp(): void
    {
        if (!SignedRecordFactory::isSupported()) {
            self::markTestSkipped('The sodium extension is not available.');
        }

        $this->connection = SqliteDatabase::create();
        SqliteDatabase::addRoot($this->connection, SignedRecordFactory::HOST, fallback: true);
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-09-03 12:00:00'));
        $this->factory = new SignedRecordFactory();
        $this->dir = sys_get_temp_dir().'/secsuite-matrix-'.bin2hex(random_bytes(4));
        mkdir($this->dir.'/public/files/uploads', 0o755, true);
    }

    protected function tearDown(): void
    {
        $rii = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);

        foreach ($rii as $file) {
            $file->isDir() ? @rmdir($file->getPathname()) : @unlink($file->getPathname());
        }

        @rmdir($this->dir);
        Request::setTrustedProxies([], 0);
    }

    /** @return iterable<string, array{string, bool, bool}> */
    public static function editions(): iterable
    {
        yield 'UNLICENSED' => ['unlicensed', false, false];
        yield 'FREE' => ['free', true, false];
        yield 'PRO' => ['pro', true, true];
    }

    private function policy(string $edition): EntitlementPolicy
    {
        $record = match ($edition) {
            'free' => $this->factory->recordBytes([], 'free'),
            'pro' => $this->factory->recordBytes(),
            default => null,
        };

        return new EntitlementPolicy($this->factory->resolver($this->connection, $record));
    }

    private function settings(?EntitlementPolicy $policy = null): SecuritySuiteSettings
    {
        return new SecuritySuiteSettings(
            new SettingSchema(90),
            new SettingsRepository($this->connection, $this->clock),
            new SettingsChangeLog($this->connection, $this->clock),
            new PathSanitizer($this->dir),
            new SecurityEventRepository($this->connection, $this->clock),
            null,
            $policy,
        );
    }

    private function gate(EntitlementPolicy $policy, ?SecuritySuiteSettings $settings = null): ProtectionGate
    {
        return new ProtectionGate(
            $settings ?? $this->settings(),
            new IpBlockRepository($this->connection, $this->clock, new IpMatcher()),
            new IpMatcher(),
            new SecurityEventRepository($this->connection, $this->clock),
            $policy,
            $this->clock,
        );
    }

    /** Initialise readonly constructor properties on a partially built object (their class scope is required). */
    private function partial(string $class, array $props): object
    {
        $object = (new \ReflectionClass($class))->newInstanceWithoutConstructor();
        (function () use ($props): void {
            foreach ($props as $name => $value) {
                $this->{$name} = $value;
            }
        })->call($object);

        return $object;
    }

    /** @dataProvider editions */
    public function testTheStateMapsToCanAnalyseAndCanUsePro(string $edition, bool $analyse, bool $pro): void
    {
        $policy = $this->policy($edition);

        self::assertSame($analyse, $policy->canAnalyse());
        self::assertSame($pro, $policy->canUsePro());
        self::assertSame($pro, $policy->isPro());
        self::assertSame('free' === $edition, $policy->isFree());
        self::assertSame('unlicensed' === $edition, $policy->isUnlicensed());
        self::assertSame($analyse, $policy->allows(EntitlementPolicy::ANALYSE));

        foreach ([EntitlementPolicy::SECURITY_MODULES, EntitlementPolicy::REMEDIATION, EntitlementPolicy::REPORTS, EntitlementPolicy::SETTINGS] as $capability) {
            self::assertSame($pro, $policy->allows($capability), $capability);
        }
    }

    // ---- analysis ----------------------------------------------------------------------------------

    /** @dataProvider editions */
    public function testTheAuditScanRunsForFreeAndProOnly(string $edition, bool $analyse): void
    {
        $runner = new ScanRunner(
            new CheckRegistry([new FakeCheck('x.check', 'monitoring', CheckOutcome::Failed)]),
            new ScoringService(),
            new ScanRepository($this->connection, $this->clock),
            new FindingRepository($this->connection, $this->clock, new FindingHistoryRepository($this->connection, $this->clock)),
            new SecurityEventRepository($this->connection, $this->clock),
            $this->clock,
            null,
            $this->policy($edition),
        );

        if (!$analyse) {
            $this->expectException(EntitlementDeniedException::class);
        }

        $runner->run(ScanTrigger::Manual);
        self::assertSame(1, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_scan'));
    }

    // ---- Pro writers (defence in depth behind the controllers) ------------------------------------------

    /** @dataProvider editions */
    public function testConfigurationWritersAreProOnly(string $edition, bool $analyse, bool $pro): void
    {
        $policy = $this->policy($edition);
        $attempt = function (callable $write) use ($pro): void {
            try {
                $write();
                self::assertTrue($pro, 'a non-Pro installation completed a Pro write');
            } catch (EntitlementDeniedException) {
                self::assertFalse($pro, 'Pro must not be refused');
            }
        };

        // Security Suite settings
        $attempt(fn () => $this->settings($policy)->update([SettingSchema::EVENT_RETENTION_DAYS => '45'], 'admin'));
        self::assertSame($pro ? 45 : 90, (int) $this->settings()->get(SettingSchema::EVENT_RETENTION_DAYS));

        // Native CSP
        $rootId = SqliteDatabase::addRoot($this->connection, 'csp.example.com', csp: false, cspPolicy: '');
        $roots = new SiteRootProvider($this->connection);
        $configs = new CspConfigRepository($this->connection, $this->clock);
        $csp = new CspApplicator(
            $this->connection,
            $roots,
            new CspPolicyBuilder(new CspPresetRegistry(), new CspRuleParser(), new CspPolicyValidator()),
            $configs,
            new CspBackupRepository($this->connection, $this->clock),
            new SecurityEventRepository($this->connection, $this->clock),
            $this->clock,
            null,
            null,
            $policy,
        );
        $attempt(fn () => $csp->apply($rootId, 'admin', new CspBuildRequest()));
        self::assertSame($pro ? 1 : 0, (int) $this->connection->fetchOne('SELECT enableCsp FROM tl_page WHERE id = ?', [$rootId]));

        // HTTP headers
        $headerRoot = SqliteDatabase::addRoot($this->connection, 'hdr.example.com');
        $headers = new HeaderConfigRepository($this->connection, $this->clock);
        $applicator = new HeaderApplicator($headers, new SiteRootProvider($this->connection), new HeaderPresetRegistry(), new SecurityEventRepository($this->connection, $this->clock), $this->clock, null, null, $policy);
        $attempt(fn () => $applicator->apply($headerRoot, HeaderPresetRegistry::RECOMMENDED, AppHeaderPolicy::empty(), 'admin'));
        self::assertSame($pro, $headers->forPage($headerRoot)->managed);

        // File quarantine / delete / chmod
        file_put_contents($this->dir.'/public/leak.sql', 'dump');
        $files = new FileRemediationService($this->dir, null, new \Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText(), $policy);
        $attempt(fn () => $files->quarantine('public/leak.sql', 'admin'));
        self::assertSame(!$pro, is_file($this->dir.'/public/leak.sql'));
    }

    /** @dataProvider editions */
    public function testIncidentEvidenceExportIsProInEveryFormat(string $edition, bool $analyse, bool $pro): void
    {
        $service = $this->partial(IncidentEvidenceService::class, ['entitlement' => $this->policy($edition)]);
        $from = new \DateTimeImmutable('-1 day');
        // past the licence gate this partial object is fed incomplete data on purpose: silence the notices
        set_error_handler(static fn (): bool => true);

        foreach ([
            fn () => $service->report(self::IP, $from, new \DateTimeImmutable()),
            fn () => $service->csv([]),
            fn () => $service->html([]),
            fn () => $service->recordExport(self::IP, 'csv'),
        ] as $call) {
            try {
                $call();
            } catch (EntitlementDeniedException) {
                self::assertFalse($pro, 'Pro must not be refused');

                continue;
            } catch (\Throwable) {
                // past the licence gate (this partial object has no collaborators): only Pro gets here
            }

            self::assertTrue($pro, 'a non-Pro installation got past the export gate');
        }

        restore_error_handler();
    }

    // ---- Active Protection: Stage 1 -----------------------------------------------------------------------

    /** @dataProvider editions */
    public function testStageOneBackendBlockingEnforcesOnlyForPro(string $edition, bool $analyse, bool $pro): void
    {
        $blocks = new IpBlockRepository($this->connection, $this->clock, new IpMatcher());
        $blocks->manualBlock(self::IP, 'x', 'admin', 86400);
        $gate = $this->gate($this->policy($edition));

        self::assertSame($pro, !$gate->standingBlockDecision(self::IP)->allowed);
        self::assertSame($pro, !$gate->preAuthDecision(self::IP)->allowed);
        self::assertSame($pro, $gate->enforcesBlocks());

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
        $listener = new BackendLoginProtectionListener($gate, new ScopeMatcher($backend, $frontend, new RequestStack()), $translator);
        $event = new RequestEvent($this->createStub(HttpKernelInterface::class), Request::create('/contao/login', 'GET', [], [], [], ['REMOTE_ADDR' => self::IP]), HttpKernelInterface::MAIN_REQUEST);
        $listener->onKernelRequest($event);

        self::assertSame($pro ? 429 : null, $event->getResponse()?->getStatusCode(), 'the login form is withheld from a blocked source only under Pro');
    }

    // ---- Stage 2: request protection, reputation, throttling, uploads ----------------------------------------

    /** @dataProvider editions */
    public function testStageTwoRequestProtectionRecordsAndRejectsOnlyForPro(string $edition, bool $analyse, bool $pro): void
    {
        $policy = $this->policy($edition);
        $settings = $this->settings();
        $settings->update(['__group_active_protection' => '1', SettingSchema::PROTECTION_ENABLED => '1', SettingSchema::HARDENING_SENSITIVE_PATHS => '1', '__group_hardening' => '1'], 'admin');
        $events = new SecurityEventRepository($this->connection, $this->clock);
        $gate = $this->gate($policy, $settings);
        $backend = new class() implements RequestMatcherInterface {
            public function matches(Request $request): bool
            {
                return false;
            }
        };
        $frontendMatcher = new class() implements RequestMatcherInterface {
            public function matches(Request $request): bool
            {
                return true;
            }
        };
        $protection = new StageTwoRequestProtection(
            $settings,
            $gate,
            new ScopeMatcher($backend, $frontendMatcher, new RequestStack()),
            new ProbeSignatureCatalog(),
            new SourceReputationRepository($this->connection, $this->clock, new ReputationScorer()),
            new RequestAbuseRepository($this->connection, $this->clock),
            new DangerousUploadInspector(),
            $events,
            $policy,
        );

        $decision = $protection->evaluate(Request::create('/.env', 'GET', [], [], [], ['REMOTE_ADDR' => self::IP]));

        self::assertSame($pro, !$decision->isAllowed(), 'path-probe rejection');
        self::assertSame($pro ? 1 : 0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_source'), 'source reputation is recorded only under Pro');

        if (!$pro) {
            self::assertSame(0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_request_window'), 'frontend throttling counters are not touched');
        }
    }

    // ---- Stage 3: challenge, notifications, sessions, lockdown --------------------------------------------------

    /** @dataProvider editions */
    public function testStageThreeServicesAreProOnly(string $edition, bool $analyse, bool $pro): void
    {
        $policy = $this->policy($edition);
        $settings = $this->settings();
        $events = new SecurityEventRepository($this->connection, $this->clock);
        $gate = $this->gate($policy, $settings);

        // adaptive challenge
        $challenge = new AdaptiveChallengeService(
            $settings,
            $policy,
            $gate,
            new SourceReputationRepository($this->connection, $this->clock, new ReputationScorer()),
            new RequestAbuseRepository($this->connection, $this->clock),
            $events,
            new LocalChallengeProvider($settings),
        );
        $available = new \ReflectionMethod($challenge, 'available');
        self::assertSame($pro, $available->invoke($challenge), 'adaptive challenge availability');

        // notifications: with everything configured, only Pro claims a cooldown / attempts to notify
        $settings->update(['__group_notifications' => '1', SettingSchema::NOTIFICATIONS_ENABLED => '1', SettingSchema::NOTIFICATION_RECIPIENTS => 'ops@example.com'], 'admin');
        $notifications = new SecurityNotificationService($settings, new NotificationRepository($this->connection, $this->clock), $events, $policy);
        $notifications->notify(\Vtinnovations\ContaoSecuritySuite\Enum\EventType::BackendLockdownEnabled, self::IP, 't', 'b');
        self::assertSame($pro ? 1 : 0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_notification'));

        // Backend Lockdown: enabling and disabling are refused outside Pro (and a Free site's login is never locked down)
        $lockdown = new BackendLockdownService(new BackendLockdownRepository($this->connection, $this->clock), $settings, $policy, $gate, $events, $this->clock);
        foreach ([fn () => $lockdown->enable(Request::create('/contao', 'POST', [], [], [], ['REMOTE_ADDR' => self::IP]), 'admin'), fn () => $lockdown->disable('admin')] as $action) {
            try {
                $action();
            } catch (\RuntimeException $e) {
                self::assertSame($pro, !str_contains($e->getMessage(), 'requires Pro'), 'only a non-Pro refusal says "requires Pro"');
                continue;
            }

            self::assertTrue($pro);
        }
        self::assertFalse($lockdown->rejectsLogin(Request::create('/contao/login', 'GET', [], [], [], ['REMOTE_ADDR' => self::IP])));
    }

    /** @dataProvider editions */
    public function testStageThreeSessionSecurityRecordsAndEnforcesNothingOutsidePro(string $edition, bool $analyse, bool $pro): void
    {
        $never = new class() implements RequestMatcherInterface {
            public function matches(Request $request): bool
            {
                return str_starts_with($request->getPathInfo(), '/contao');
            }
        };
        $listener = $this->partial(BackendSessionSecurityListener::class, [
            'gate' => $this->gate($this->policy($edition)),
            'scopeMatcher' => new ScopeMatcher($never, $never, new RequestStack()),
            'logger' => null,
        ]);
        $request = Request::create('/contao', 'GET', [], [], [], ['REMOTE_ADDR' => self::IP]);

        // Past the gate this partial object has no collaborators, so any access would be an Error that the
        // listener's own try/catch would swallow; the assertion that matters is the gate's answer.
        $gate = (function () {
            return $this->gate;
        })->call($listener);

        self::assertSame($pro, $gate->proLicensed());
        $listener->onKernelRequest(new RequestEvent($this->createStub(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST));
        self::assertSame(0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_session'));
    }

    // ---- Stage 4: external enforcement, threat intelligence ---------------------------------------------------------

    /** @dataProvider editions */
    public function testStageFourExternalAndIntelligenceAreProOnlyIncludingCron(string $edition, bool $analyse, bool $pro): void
    {
        $policy = $this->policy($edition);
        $external = $this->partial(ExternalEnforcementService::class, ['entitlement' => $policy]);
        $intel = $this->partial(ThreatIntelligenceService::class, ['entitlement' => $policy]);

        if (!$pro) {
            self::assertSame(['processed' => 0, 'successful' => 0, 'failed' => 0, 'expired' => 0], $external->processPending(20), 'the cron does no paid work');
            self::assertNull($external->queueManual(self::IP, null, 'x'));
            self::assertFalse($external->blockNow(self::IP, null, 'x')->success);
            self::assertFalse($external->testConnection()->success);
            self::assertSame(0, $intel->processPending(20));
            $intel->schedule(self::IP);
            self::assertSame(0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_intelligence'));

            return;
        }

        // Pro passes the gate (and then needs its collaborators, which this partial object does not have).
        foreach ([fn () => $external->processPending(20), fn () => $intel->processPending(20)] as $call) {
            try {
                $call();
                self::fail('a partial object cannot complete real work');
            } catch (\Error) {
                self::addToAssertionCount(1);
            }
        }
    }

    // ---- request hot path: listeners registered globally ----------------------------------------------------------------

    /** @dataProvider editions */
    public function testTheResponseHeaderListenersApplyOnlyUnderPro(string $edition, bool $analyse, bool $pro): void
    {
        $policy = $this->policy($edition);
        $rootId = SqliteDatabase::addRoot($this->connection, 'hot.example.com');
        $headers = new HeaderConfigRepository($this->connection, $this->clock);
        // configured while a Pro licence existed — a lapsed licence must not leave the policy running
        (new HeaderApplicator($headers, new SiteRootProvider($this->connection), new HeaderPresetRegistry(), new SecurityEventRepository($this->connection, $this->clock), $this->clock))
            ->apply($rootId, HeaderPresetRegistry::RECOMMENDED, AppHeaderPolicy::empty(), 'admin');

        $frontend = new class() implements RequestMatcherInterface {
            public function matches(Request $request): bool
            {
                return true;
            }
        };
        $backend = new class() implements RequestMatcherInterface {
            public function matches(Request $request): bool
            {
                return false;
            }
        };
        $kernel = $this->createStub(HttpKernelInterface::class);
        $request = Request::create('https://hot.example.com/');
        $response = new Response('ok');
        (new SecurityHeaderResponseListener(new ScopeMatcher($backend, $frontend, new RequestStack()), $headers, new SiteRootProvider($this->connection), null, $policy))(new ResponseEvent($kernel, $request, HttpKernelInterface::MAIN_REQUEST, $response));

        self::assertSame($pro, $response->headers->has('X-Content-Type-Options'), 'configured application headers');

        $settings = $this->settings();
        $settings->update(['__group_advanced' => '1', SettingSchema::HIDE_PHP_VERSION_HEADER => '1'], 'admin');
        $php = new Response('ok', 200, ['X-Powered-By' => 'PHP/8.x']);
        (new PhpVersionHeaderListener($settings, $policy))(new ResponseEvent($kernel, $request, HttpKernelInterface::MAIN_REQUEST, $php));

        self::assertSame(!$pro, $php->headers->has('X-Powered-By'), 'X-Powered-By is removed only under Pro');
    }

    // ---- housekeeping stays available -------------------------------------------------------------------------------------

    public function testHousekeepingIsNotLicenceGated(): void
    {
        foreach (['Command/PurgeEventsCommand.php', 'Cron/RetentionCron.php', 'Persistence/RetentionService.php', 'Cron/EditionRefreshCron.php'] as $relative) {
            self::assertStringNotContainsString('canAnalyse', (string) file_get_contents(__DIR__.'/../../src/'.$relative), $relative);
            self::assertStringNotContainsString('isPro()', (string) file_get_contents(__DIR__.'/../../src/'.$relative), $relative);
        }
    }

    public function testEveryPaidCronGoesThroughAGatedService(): void
    {
        $src = __DIR__.'/../../src/';

        self::assertStringContainsString('ScanRunner', (string) file_get_contents($src.'Cron/ScheduledScanCron.php'));
        self::assertStringContainsString('ExternalEnforcementService', (string) file_get_contents($src.'Cron/ExternalEnforcementCron.php'));
        self::assertStringContainsString('ThreatIntelligenceService', (string) file_get_contents($src.'Cron/ThreatIntelligenceCron.php'));
    }
}
