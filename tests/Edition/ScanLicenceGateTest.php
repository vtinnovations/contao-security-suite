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

use Contao\CoreBundle\Framework\ContaoFramework;
use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Tester\CommandTester;
use Vtinnovations\ContaoSecuritySuite\Check\CheckRegistry;
use Vtinnovations\ContaoSecuritySuite\Command\ScanCommand;
use Vtinnovations\ContaoSecuritySuite\Cron\ScheduledScanCron;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementDeniedException;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\ScanTrigger;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingHistoryRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Scan\ScanRunner;
use Vtinnovations\ContaoSecuritySuite\Scan\ScoringService;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FakeCheck;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SignedRecordFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * REGRESSION — "the audit scan runs without any licence".
 *
 * Root cause: the scan was deliberately left ungated and "no licence" was treated as "Free". A signed valid
 * licence is required for EVERY edition: unlicensed ≠ Free. The gate lives in the scan service itself, so
 * the dashboard POST, the CLI, the cron and any other caller meet the same wall.
 */
final class ScanLicenceGateTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private SignedRecordFactory $factory;
    private FindingRepository $findings;

    protected function setUp(): void
    {
        if (!SignedRecordFactory::isSupported()) {
            self::markTestSkipped('The sodium extension is not available.');
        }

        $this->connection = SqliteDatabase::create();
        SqliteDatabase::addRoot($this->connection, SignedRecordFactory::HOST, fallback: true);
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-09-01 12:00:00'));
        $this->factory = new SignedRecordFactory();
        $this->findings = new FindingRepository($this->connection, $this->clock, new FindingHistoryRepository($this->connection, $this->clock));
    }

    private function policy(?string $record): EntitlementPolicy
    {
        return new EntitlementPolicy($this->factory->resolver($this->connection, $record));
    }

    private function runner(EntitlementPolicy $policy): ScanRunner
    {
        return new ScanRunner(
            new CheckRegistry([new FakeCheck('x.check', 'monitoring', CheckOutcome::Failed)]),
            new ScoringService(),
            new ScanRepository($this->connection, $this->clock),
            $this->findings,
            new SecurityEventRepository($this->connection, $this->clock),
            $this->clock,
            null,
            $policy,
        );
    }

    private function scans(): int
    {
        return (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_scan');
    }

    /** @return iterable<string, array{?string}> */
    public static function unlicensed(): iterable
    {
        yield 'no licence' => [null];
        yield 'garbage record' => ['{"not":"a licence"}'];
    }

    /** @dataProvider unlicensed */
    public function testNoLicenceOrAnInvalidOneCannotRunAScanThroughAnyTrigger(?string $record): void
    {
        $runner = $this->runner($this->policy($record));

        foreach ([ScanTrigger::Manual, ScanTrigger::Cli, ScanTrigger::Scheduled, ScanTrigger::System] as $trigger) {
            try {
                $runner->run($trigger, 'admin');
                self::fail($trigger->value.' must be refused without a licence');
            } catch (EntitlementDeniedException $e) {
                self::assertSame(EntitlementPolicy::ANALYSE, $e->capability);
            }
        }

        self::assertSame(0, $this->scans(), 'nothing was recorded — the scan never started');
    }

    public function testARevokedOrForeignDomainLicenceIsInvalidToo(): void
    {
        foreach ([
            $this->factory->recordBytes(['validation_status' => 'revoked']),
            $this->factory->recordBytes(['license_domain' => 'other.example', 'license_domains' => ['other.example']]),
            $this->factory->recordBytes(['license_lifetime' => false, 'license_expires_at' => time() - 10], 'trial'),
        ] as $record) {
            $this->expectRefusal($this->policy($record));
        }

        self::assertSame(0, $this->scans());
    }

    public function testAValidFreeLicenceMayScanButNotUseProCapabilities(): void
    {
        $policy = $this->policy($this->factory->recordBytes([], 'free'));

        self::assertSame(1, $this->runner($policy)->run(ScanTrigger::Manual)->scanId > 0 ? 1 : 0);
        self::assertSame(1, $this->scans());
        self::assertFalse($policy->canUsePro());

        foreach ([EntitlementPolicy::SECURITY_MODULES, EntitlementPolicy::REMEDIATION, EntitlementPolicy::REPORTS, EntitlementPolicy::SETTINGS] as $cap) {
            self::assertFalse($policy->allows($cap), $cap.' stays Pro-only');
        }
    }

    public function testAValidProLicenceMayDoEverything(): void
    {
        $policy = $this->policy($this->factory->recordBytes());

        $this->runner($policy)->run(ScanTrigger::Cli);

        self::assertSame(1, $this->scans());
        self::assertTrue($policy->canUsePro());
        self::assertTrue($policy->allows(EntitlementPolicy::REMEDIATION));
    }

    public function testTransitionsUnlicensedFreeProInvalidNeverDeleteSecurityHistory(): void
    {
        $record = null;
        $resolverFor = function () use (&$record): EntitlementPolicy {
            return $this->policy($record);
        };

        // unlicensed: refused
        $this->expectRefusal($resolverFor());
        self::assertSame(0, $this->scans());

        // → Free
        $record = $this->factory->recordBytes([], 'free');
        $this->runner($resolverFor())->run(ScanTrigger::Manual);
        self::assertSame(1, $this->scans());
        $findingsAfterFree = (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_finding');
        self::assertGreaterThan(0, $findingsAfterFree);

        // → Pro
        $record = $this->factory->recordBytes();
        $this->runner($resolverFor())->run(ScanTrigger::Manual);
        self::assertSame(2, $this->scans());

        // → licence removed / invalid: scans stop, everything recorded is kept
        $record = null;
        $this->expectRefusal($resolverFor());
        self::assertSame(2, $this->scans());
        self::assertSame($findingsAfterFree, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_finding'));
        self::assertGreaterThan(0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_finding_history'));
    }

    private function expectRefusal(EntitlementPolicy $policy): void
    {
        try {
            $this->runner($policy)->run(ScanTrigger::Manual);
            self::fail('an unlicensed installation must not scan');
        } catch (EntitlementDeniedException) {
            self::addToAssertionCount(1);
        }
    }

    // ---- entry points -------------------------------------------------------------------------

    public function testTheCliRefusesWithADistinctExitCodeWhenUnlicensed(): void
    {
        $tester = new CommandTester(new ScanCommand($this->runner($this->policy(null)), $this->createStub(ContaoFramework::class)));

        self::assertSame(5, $tester->execute([]));
        self::assertStringContainsString('licence', strtolower($tester->getDisplay()));
        self::assertSame(0, $this->scans());
    }

    public function testTheCliRunsWithAValidFreeLicence(): void
    {
        $tester = new CommandTester(new ScanCommand($this->runner($this->policy($this->factory->recordBytes([], 'free'))), $this->createStub(ContaoFramework::class)));

        self::assertNotSame(5, $tester->execute([]));
        self::assertSame(1, $this->scans());
    }

    public function testTheScheduledScanSilentlySkipsWithoutALicence(): void
    {
        $settings = SettingsFactory::create($this->connection, $this->clock);
        $settings->update(['__group_scans' => '1', SettingSchema::SCHEDULED_SCANS_ENABLED => '1', SettingSchema::SCAN_FREQUENCY => 'daily'], 'admin');

        (new ScheduledScanCron($this->runner($this->policy(null)), $settings))->daily();
        self::assertSame(0, $this->scans());

        (new ScheduledScanCron($this->runner($this->policy($this->factory->recordBytes([], 'free'))), $settings))->daily();
        self::assertSame(1, $this->scans());
    }

    public function testTheLicenceRequiredMessageExistsInBothLanguages(): void
    {
        $backup = $GLOBALS['TL_LANG'] ?? null;

        foreach (['en', 'de'] as $locale) {
            $GLOBALS['TL_LANG'] = [];
            include __DIR__.'/../../contao/languages/'.$locale.'/default.php';
            $lang = $GLOBALS['TL_LANG']['MSC']['securitySuite'];

            self::assertNotEmpty($lang['remediation']['text']['scan.licenceRequired'], $locale);
            self::assertNotEmpty($lang['licence']['scanLocked'], $locale);
            self::assertNotEmpty($lang['licence']['unlicensedBody'], $locale);
        }

        // never leak the last-loaded (German) language into other tests
        null === $backup ? ($GLOBALS['TL_LANG'] = []) : ($GLOBALS['TL_LANG'] = $backup);
    }

    public function testTheDashboardLocksTheScanButtonWithoutALicence(): void
    {
        $twig = (string) file_get_contents(__DIR__.'/../../contao/templates/be_security_suite_dashboard.html.twig');

        self::assertStringContainsString('licenceCanAnalyse', $twig);
        self::assertMatchesRegularExpression('/licenceCanAnalyse is not defined or licenceCanAnalyse.*scan_run/s', $twig);
        self::assertStringContainsString('secsuite-btn--locked', $twig);
    }
}
