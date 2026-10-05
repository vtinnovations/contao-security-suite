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

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Vtinnovations\ContaoSecuritySuite\Check\CheckRegistry;
use Vtinnovations\ContaoSecuritySuite\Edition\EditionProfile;
use Vtinnovations\ContaoSecuritySuite\Edition\EditionResolver;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementDeniedException;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Edition\SessionEntryNotice;
use Vtinnovations\ContaoSecuritySuite\Edition\SignalTransport;
use Vtinnovations\ContaoSecuritySuite\Edition\UsageSignal;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\ScanTrigger;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingHistoryRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\IpBlockRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\IpMatcher;
use Vtinnovations\ContaoSecuritySuite\Protection\ProtectionGate;
use Vtinnovations\ContaoSecuritySuite\Scan\ScanRunner;
use Vtinnovations\ContaoSecuritySuite\Scan\ScoringService;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FakeCheck;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SignedRecordFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * Tamper resistance of the stored licence state, the state transitions between the three effective
 * editions (with the security history surviving every one of them) and the two server-to-server signals.
 */
final class LicenceIntegrityAndTransitionTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private SignedRecordFactory $factory;

    protected function setUp(): void
    {
        if (!SignedRecordFactory::isSupported()) {
            self::markTestSkipped('The sodium extension is not available.');
        }

        $this->connection = SqliteDatabase::create();
        SqliteDatabase::addRoot($this->connection, SignedRecordFactory::HOST, fallback: true);
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-09-03 12:00:00'));
        $this->factory = new SignedRecordFactory();
    }

    private function recordPath(array $wire): string
    {
        return $wire['dir'].'/var/contao_security_suite/state/record.json';
    }

    private function swap(array $wire, ?string $bytes): void
    {
        null === $bytes ? @unlink($this->recordPath($wire)) : file_put_contents($this->recordPath($wire), $bytes);
        $wire['resolver']->reset();
    }

    // ---- tampering ------------------------------------------------------------------------------------------

    /** @return iterable<string, array{callable(SignedRecordFactory): string}> */
    public static function tamperedRecords(): iterable
    {
        yield 'free edited to pro without re-signing' => [static function (SignedRecordFactory $f): string {
            $r = json_decode($f->recordBytes([], 'free'), true);
            $r['license_package'] = 'pro';

            return (string) json_encode($r, JSON_UNESCAPED_SLASHES);
        }];
        yield 'altered bound domain' => [static function (SignedRecordFactory $f): string {
            $r = json_decode($f->recordBytes(), true);
            $r['license_domain'] = 'attacker.example';
            $r['license_domains'] = ['attacker.example', SignedRecordFactory::HOST];

            return (string) json_encode($r, JSON_UNESCAPED_SLASHES);
        }];
        yield 'extended expiry' => [static function (SignedRecordFactory $f): string {
            $r = json_decode($f->recordBytes(['license_lifetime' => false, 'license_expires_at' => time() + 100], 'trial'), true);
            $r['license_expires_at'] = time() + 99999999;

            return (string) json_encode($r, JSON_UNESCAPED_SLASHES);
        }];
        yield 'added features' => [static function (SignedRecordFactory $f): string {
            $r = json_decode($f->recordBytes([], 'free'), true);
            $r['license_features'] = ['everything'];

            return (string) json_encode($r, JSON_UNESCAPED_SLASHES);
        }];
        yield 'signature removed' => [static function (SignedRecordFactory $f): string {
            $r = json_decode($f->recordBytes(), true);
            unset($r['signature']);

            return (string) json_encode($r, JSON_UNESCAPED_SLASHES);
        }];
        yield 'signature of another record' => [static function (SignedRecordFactory $f): string {
            $r = json_decode($f->recordBytes(['license_version' => 3], 'free'), true);
            $r['signature'] = json_decode($f->recordBytes(), true)['signature'];

            return (string) json_encode($r, JSON_UNESCAPED_SLASHES);
        }];
        yield 'truncated file' => [static fn (SignedRecordFactory $f): string => substr($f->recordBytes(), 0, 90)];
        yield 'empty file' => [static fn (): string => ''];
        yield 'binary garbage' => [static fn (): string => random_bytes(64)];
        yield 'unsigned status flip' => [static function (SignedRecordFactory $f): string {
            $r = json_decode($f->recordBytes(['validation_status' => 'revoked']), true);
            $r['validation_status'] = 'valid';

            return (string) json_encode($r, JSON_UNESCAPED_SLASHES);
        }];
    }

    /** @dataProvider tamperedRecords */
    public function testATamperedOrCorruptedLocalRecordDeniesEveryEntitlementSafely(callable $tamper): void
    {
        $wire = $this->factory->deliveryController($this->connection, $this->factory->recordBytes());
        $policy = new EntitlementPolicy($wire['resolver']);
        self::assertTrue($policy->isPro(), 'precondition: the untouched record is Pro');

        $this->swap($wire, $tamper($this->factory));

        self::assertFalse($policy->isPro());
        self::assertFalse($policy->canAnalyse(), 'a forged record must not even grant Free');
        self::assertFalse($policy->canUsePro());
        // never leak which verification step failed to anyone looking at the status
        self::assertContains($policy->statusKey(), ['invalid', 'unlicensed'], 'a generic status only');
    }

    public function testRemovingTheRecordFileIsUnlicensedNotFree(): void
    {
        $wire = $this->factory->deliveryController($this->connection, $this->factory->recordBytes([], 'free'));
        $policy = new EntitlementPolicy($wire['resolver']);
        self::assertTrue($policy->canAnalyse());

        $this->swap($wire, null);

        self::assertTrue($policy->isUnlicensed());
        self::assertFalse($policy->canAnalyse());
        self::assertSame('unlicensed', $policy->statusKey());
    }

    public function testThereIsNoEditableLocalEntitlementFlag(): void
    {
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(__DIR__.'/../../src', \FilesystemIterator::SKIP_DOTS));
        $settingKeys = implode(' ', array_keys((new \Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema(90))->definitions()));

        self::assertDoesNotMatchRegularExpression('/licen[sc]e|edition|entitle|pro_enabled|is_pro/i', $settingKeys, 'no Security Suite setting can grant an edition');

        foreach ($it as $file) {
            if ('php' === $file->getExtension()) {
                self::assertDoesNotMatchRegularExpression('/localconfig[\'"\]]*\s*\[\s*[\'"]vtone|\$GLOBALS\[\'TL_CONFIG\'\]\[\'[a-z_]*(licen[sc]e|edition|pro)/i', (string) file_get_contents($file->getPathname()), $file->getFilename());
            }
        }
    }

    public function testTheLicenceKeyIsNeverRenderedOrLoggedByTheStatusSurfaces(): void
    {
        $wire = $this->factory->deliveryController($this->connection, $this->factory->recordBytes());
        $policy = new EntitlementPolicy($wire['resolver']);

        self::assertStringNotContainsString('CSS-TEST-0000-0000', json_encode([$policy->statusKey(), $policy->refusal()]) ?: '');
        self::assertStringNotContainsString('signature', json_encode($policy->refusal()) ?: '');
    }

    // ---- transitions ------------------------------------------------------------------------------------------------

    public function testUnlicensedToFreeToProToFreeToInvalidKeepsAllSecurityHistory(): void
    {
        $wire = $this->factory->deliveryController($this->connection, null);
        $policy = new EntitlementPolicy($wire['resolver']);
        $findings = new FindingRepository($this->connection, $this->clock, new FindingHistoryRepository($this->connection, $this->clock));
        $events = new SecurityEventRepository($this->connection, $this->clock);
        $blocks = new IpBlockRepository($this->connection, $this->clock, new IpMatcher());
        $settings = SettingsFactory::create($this->connection, $this->clock);
        $gate = new ProtectionGate($settings, $blocks, new IpMatcher(), $events, $policy, $this->clock);
        $runner = new ScanRunner(new CheckRegistry([new FakeCheck('x.check', 'monitoring', CheckOutcome::Failed)]), new ScoringService(), new ScanRepository($this->connection, $this->clock), $findings, $events, $this->clock, null, $policy);
        $blocks->manualBlock('198.51.100.9', 'x', 'admin', 0);
        $scan = function () use ($runner): bool {
            try {
                $runner->run(ScanTrigger::Manual);

                return true;
            } catch (EntitlementDeniedException) {
                return false;
            }
        };
        $counts = fn (): array => array_map(fn (string $t): int => (int) $this->connection->fetchOne("SELECT COUNT(*) FROM $t"), ['tl_secsuite_scan', 'tl_secsuite_finding', 'tl_secsuite_finding_history', 'tl_secsuite_event', 'tl_secsuite_ip_block']);

        // 1. UNLICENSED
        self::assertFalse($scan());
        self::assertFalse($gate->enforcesBlocks());

        // 2. FREE: analysis works, Pro does not
        $this->swap($wire, $this->factory->recordBytes([], 'free'));
        self::assertTrue($scan());
        self::assertFalse($policy->canUsePro());
        self::assertTrue($gate->standingBlockDecision('198.51.100.9')->allowed, 'a stored block is not enforced under Free');
        $afterFree = $counts();
        self::assertGreaterThan(0, $afterFree[1], 'findings were recorded');

        // 3. PRO: everything, and the stored block is enforced again
        $this->swap($wire, $this->factory->recordBytes());
        self::assertTrue($scan());
        self::assertTrue($policy->canUsePro());
        self::assertFalse($gate->standingBlockDecision('198.51.100.9')->allowed);
        $afterPro = $counts();
        self::assertSame($afterFree[4], $afterPro[4], 'no block disappeared');

        // 4. back to FREE through a lapsed Pro whose signed record keeps the Free set
        $this->swap($wire, $this->factory->recordBytes(['license_lifetime' => false, 'license_expires_at' => time() - 10, 'free_available' => true]));
        self::assertTrue($scan(), 'Free fallback analyses');
        self::assertFalse($policy->canUsePro(), 'no stale Pro capability remains');
        self::assertTrue($gate->standingBlockDecision('198.51.100.9')->allowed);
        self::assertSame('pro_expired_free', $policy->statusKey());

        // 5. INVALID / expired without fallback
        $this->swap($wire, $this->factory->recordBytes(['license_lifetime' => false, 'license_expires_at' => time() - 10, 'free_available' => false]));
        self::assertFalse($scan());
        self::assertFalse($policy->canAnalyse());

        // history is intact after every transition
        $final = $counts();
        foreach ($afterPro as $i => $count) {
            self::assertGreaterThanOrEqual($count, $final[$i], 'table #'.$i.' lost rows when the licence changed');
        }
    }

    public function testLicenceTransitionsLeaveConfigurationAndBackupsInPlace(): void
    {
        $wire = $this->factory->deliveryController($this->connection, $this->factory->recordBytes());
        $settings = new SecuritySuiteSettings(new SettingSchema(90), new \Vtinnovations\ContaoSecuritySuite\Settings\SettingsRepository($this->connection, $this->clock), new \Vtinnovations\ContaoSecuritySuite\Settings\SettingsChangeLog($this->connection, $this->clock), new \Vtinnovations\ContaoSecuritySuite\Settings\PathSanitizer('/tmp'), new SecurityEventRepository($this->connection, $this->clock), null, new EntitlementPolicy($wire['resolver']));
        $settings->update([SettingSchema::EVENT_RETENTION_DAYS => '120'], 'admin');
        $this->connection->insert('tl_secsuite_csp_backup', ['tstamp' => 1, 'pageId' => 1, 'takenAt' => 1, 'takenBy' => 'admin', 'reason' => 'before_apply', 'wasSecuritySuiteManaged' => 0, 'prevEnableCsp' => 0, 'prevReportOnly' => 0, 'prevReportLog' => 0, 'prevCsp' => '']);

        $this->swap($wire, null); // licence removed

        $reader = SettingsFactory::create($this->connection, $this->clock);
        self::assertSame(120, (int) $reader->get(SettingSchema::EVENT_RETENTION_DAYS), 'configuration is kept (and merely cannot be changed)');
        self::assertSame(1, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_csp_backup'));

        $this->expectException(EntitlementDeniedException::class);
        $settings->update([SettingSchema::EVENT_RETENTION_DAYS => '30'], 'admin');
    }

    // ---- the server-to-server signals --------------------------------------------------------------------------------------

    private function transport(): SignalTransport
    {
        return new class() extends SignalTransport {
            /** @var list<array<string, mixed>> */
            public array $sent = [];

            protected function send(string $body): void
            {
                $this->sent[] = json_decode($body, true);
            }
        };
    }

    private function notice(EditionResolver $resolver, SignalTransport $transport, Session $session): SessionEntryNotice
    {
        $stack = new RequestStack();
        $request = Request::create('/contao');
        $request->setSession($session);
        $stack->push($request);

        return new SessionEntryNotice($transport, $resolver, $this->factory->hosts($this->connection), $stack);
    }

    public function testTheSessionEntrySignalCarriesOnlyDomainAndKeyAndFiresOncePerSession(): void
    {
        $resolver = $this->factory->resolver($this->connection, $this->factory->recordBytes());
        $transport = $this->transport();
        $session = new Session(new MockArraySessionStorage());

        foreach ([1, 2, 3] as $reload) {
            $notice = $this->notice($resolver, $transport, $session); // service recreation / reload / parallel tab
            $notice->claim();
            $notice->flush();
        }

        self::assertCount(1, $transport->sent, 'exactly once per authenticated session');
        self::assertSame(['domain', 'key'], array_keys($transport->sent[0]));
        self::assertSame(SignedRecordFactory::HOST, $transport->sent[0]['domain']);
        self::assertSame('CSS-TEST-0000-0000', $transport->sent[0]['key']);
        self::assertStringNotContainsString('CSS-TEST', json_encode($session->all()) ?: '', 'the key never enters the session');

        // a NEW authenticated session signals again
        $second = $this->notice($resolver, $transport, new Session(new MockArraySessionStorage()));
        $second->claim();
        $second->flush();
        self::assertCount(2, $transport->sent);
    }

    public function testNoKeyIsInventedOrSentWithoutAnAuthenticRecord(): void
    {
        $transport = $this->transport();

        // unlicensed
        $notice = $this->notice($this->factory->resolver($this->connection, null), $transport, new Session(new MockArraySessionStorage()));
        $notice->claim();
        $notice->flush();

        // forged record
        $forged = json_decode($this->factory->recordBytes(), true);
        $forged['license_key'] = 'CSS-FORGED-1111';
        $notice = $this->notice($this->factory->resolver($this->connection, (string) json_encode($forged, JSON_UNESCAPED_SLASHES)), $transport, new Session(new MockArraySessionStorage()));
        $notice->claim();
        $notice->flush();

        self::assertSame([], $transport->sent);
    }

    public function testTheUsageSignalSendsProjectAndDomainOnlyAndOnlyOnce(): void
    {
        $resolver = $this->factory->resolver($this->connection, $this->factory->recordBytes());
        $transport = $this->transport();
        $signal = new UsageSignal($transport, $this->factory->hosts($this->connection), $resolver);

        $signal->flush(); // not armed: nothing
        $signal->arm();
        $signal->arm();
        $signal->flush();
        $signal->flush();

        self::assertCount(1, $transport->sent);
        self::assertSame(['project' => EditionProfile::PROJECT, 'domain' => SignedRecordFactory::HOST], $transport->sent[0]);
    }

    public function testNormalRequestsNeverPerformAnyLicenceNetworkCall(): void
    {
        // the hot path only evaluates the locally stored, locally verified record (memoised per request);
        // the vendor is contacted only from the explicit licence operations, the cron refresh and the two signals
        foreach (['Edition/EditionResolver.php', 'Edition/EntitlementPolicy.php', 'Protection/ProtectionGate.php', 'EventListener/StageTwoRequestListener.php', 'EventListener/SecurityHeaderResponseListener.php'] as $relative) {
            $source = (string) file_get_contents(__DIR__.'/../../src/'.$relative);
            self::assertDoesNotMatchRegularExpression('/curl_init|HttpClient|file_get_contents\(\s*[\'"]http|VendorExchange|SignalTransport/', $source, $relative);
        }
    }
}
