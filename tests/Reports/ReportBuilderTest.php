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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Reports;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\ScanTrigger;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingInput;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;
use Vtinnovations\ContaoSecuritySuite\Reports\ComplianceMapper;
use Vtinnovations\ContaoSecuritySuite\Reports\CsvWriter;
use Vtinnovations\ContaoSecuritySuite\Reports\ReportBuilder;
use Vtinnovations\ContaoSecuritySuite\Reports\ReportCsvExporter;
use Vtinnovations\ContaoSecuritySuite\Reports\ReportPeriod;
use Vtinnovations\ContaoSecuritySuite\Reports\ReportRequest;
use Vtinnovations\ContaoSecuritySuite\Reports\ReportType;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserStats;
use Vtinnovations\ContaoSecuritySuite\System\PhpIniReader;
use Vtinnovations\ContaoSecuritySuite\System\SystemInspector;
use Vtinnovations\ContaoSecuritySuite\System\SystemOverview;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class ReportBuilderTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private \DateTimeImmutable $now;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->now = new \DateTimeImmutable('2026-08-31 12:00:00');
        $this->clock = new FrozenClock($this->now);
    }

    public function testCurrentSecurityReportAggregatesScoreAndFindings(): void
    {
        $findings = new FindingRepository($this->connection, $this->clock);
        $findings->syncFromScan([
            new FindingInput('a.crit', 'server_configuration', Severity::Critical, 'Debug on', 'x', ['ev'], 'APP_DEBUG', scoreWeight: 15),
            new FindingInput('b.med', 'file_security', Severity::Medium, 'Perm', 'y', [], null, scoreWeight: 10),
        ], 1);
        (new ScanRepository($this->connection, $this->clock))->open(ScanTrigger::Manual);

        $view = $this->builder()->build(new ReportRequest(ReportType::CurrentSecurity, ReportPeriod::preset('30d', $this->now), 'executive'));

        self::assertSame('Current Security Report', $view->title);
        $keys = array_map(static fn ($s): string => $s->key, $view->sections);
        self::assertContains('score', $keys);
        self::assertContains('priority_findings', $keys);
        self::assertContains('recommendations', $keys);
        self::assertNotEmpty($view->compliance, 'executive current-security report carries the compliance mapping');
    }

    public function testScanReportForASpecificScan(): void
    {
        $scans = new ScanRepository($this->connection, $this->clock);
        $id = $scans->open(ScanTrigger::Cli);
        $scans->complete($id, 82, 20, 18, 1, ['info' => 0, 'low' => 1, 'medium' => 1, 'high' => 0, 'critical' => 0], 1234, ['server_configuration' => 90]);

        $view = $this->builder()->build(new ReportRequest(ReportType::Scan, ReportPeriod::preset('30d', $this->now), 'technical', scanId: $id));

        self::assertStringContainsString('#'.$id, $view->title);
        $metrics = $view->sections[0];
        self::assertContains(['Score', '82 / 100'], $metrics->rows);
    }

    public function testFindingsReportRespectsSeverityFilter(): void
    {
        $findings = new FindingRepository($this->connection, $this->clock);
        $findings->syncFromScan([
            new FindingInput('x.high', 'http_headers', Severity::High, 'H', 's', [], null),
            new FindingInput('y.low', 'http_headers', Severity::Low, 'L', 's', [], null),
        ], 1);

        $view = $this->builder()->build(new ReportRequest(ReportType::Findings, ReportPeriod::preset('30d', $this->now), 'technical', severity: 'high'));

        $table = array_values(array_filter($view->sections, static fn ($s): bool => 'findings' === $s->key))[0];
        self::assertCount(1, $table->rows);
        self::assertSame('High', $table->rows[0][0]);
    }

    public function testEventsReportMasksUsernamesWhenConfigured(): void
    {
        $events = new SecurityEventRepository($this->connection, $this->clock);
        $events->recordEvent(EventType::LoginFailed, Severity::Warning, 'failure', 'backend_firewall', 'Failed login', []);
        $this->connection->executeStatement("UPDATE tl_secsuite_event SET username = 'administrator', ip = '203.0.113.9'");

        $settings = SettingsFactory::create($this->connection, $this->clock);
        $settings->update(['__group_reports' => '1', 'report_mask_usernames' => '1'], 'admin');

        $view = $this->builder($settings)->build(new ReportRequest(ReportType::Events, ReportPeriod::preset('7d', $this->now), 'technical'));
        $table = array_values(array_filter($view->sections, static fn ($s): bool => 'events' === $s->key))[0];

        self::assertNotEmpty($table->rows);
        self::assertStringStartsWith('a', (string) $table->rows[0][4]);
        self::assertStringNotContainsString('administrator', (string) $table->rows[0][4]);
    }

    public function testLoginSecurityReportAggregatesRealCounts(): void
    {
        // Record in the recent past so every event falls inside the report window.
        $events = new SecurityEventRepository($this->connection, new FrozenClock(new \DateTimeImmutable('2026-08-30 09:00:00')));
        for ($n = 0; $n < 12; ++$n) {
            $events->recordFailedBackendLogin('admin', 1, true, true, '203.0.113.'.($n % 3), 'curl', 'contao_backend');
        }

        $view = $this->builder()->build(new ReportRequest(ReportType::LoginSecurity, ReportPeriod::preset('30d', $this->now), 'technical'));
        $summary = $view->sections[0];

        $failed = array_values(array_filter($summary->rows, static fn ($r): bool => 'Failed logins' === $r[0]))[0];
        self::assertSame('12', $failed[1]);
    }

    public function testPeriodValidationClampsCustomRanges(): void
    {
        // reversed + future end
        $period = ReportPeriod::fromRequest(['period' => 'custom', 'from' => '2030-01-01', 'to' => '2020-01-01'], $this->now);
        self::assertLessThanOrEqual($this->now->getTimestamp(), $period->to->getTimestamp());
        self::assertLessThanOrEqual($period->to->getTimestamp(), $period->from->getTimestamp());
        self::assertLessThanOrEqual(367, $period->days());
    }

    public function testCsvExportIsFormulaInjectionSafe(): void
    {
        $writer = new CsvWriter();
        self::assertStringStartsWith("'=", $writer->neutralise('=SUM(A1)'));
        self::assertStringStartsWith("'+", $writer->neutralise('+1'));
        self::assertStringStartsWith("'-", $writer->neutralise('-1'));
        self::assertStringStartsWith("'@", $writer->neutralise('@cmd'));
        self::assertSame('plain', $writer->neutralise('plain'));

        $findings = new FindingRepository($this->connection, $this->clock);
        $findings->syncFromScan([new FindingInput('=evil', 'http_headers', Severity::High, '=cmd|calc', '=danger', ['=x'], '=c')], 1);

        $view = $this->builder()->build(new ReportRequest(ReportType::Findings, ReportPeriod::preset('30d', $this->now), 'technical'));
        $csv = implode('', iterator_to_array((new ReportCsvExporter($writer))->lines($view)));

        self::assertStringNotContainsString('"=cmd|calc"', $csv);
        self::assertStringContainsString('"\'=cmd|calc"', $csv);
    }

    private function builder(?\Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings $settings = null): ReportBuilder
    {
        $settings ??= SettingsFactory::create($this->connection, $this->clock);
        $scans = new ScanRepository($this->connection, $this->clock);
        $findings = new FindingRepository($this->connection, $this->clock);
        $events = new SecurityEventRepository($this->connection, $this->clock);
        $roots = new SiteRootProvider($this->connection);

        $system = new SystemOverview(
            new SystemInspector(new \Symfony\Component\HttpFoundation\RequestStack(), $this->connection, new PhpIniReader(), 'prod', false, sys_get_temp_dir()),
            $scans,
            $findings,
        );

        return new ReportBuilder(
            $scans,
            $findings,
            $events,
            new BackendUserStats($this->connection, $this->clock, false),
            $roots,
            new CspConfigRepository($this->connection, $this->clock),
            new SnapshotRepository($this->connection, $this->clock),
            $system,
            new ComplianceMapper(),
            $settings,
            $this->clock,
        );
    }
}
