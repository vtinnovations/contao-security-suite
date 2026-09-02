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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Csp;

use Contao\CoreBundle\Csp\CspParser;
use Doctrine\DBAL\Connection;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Csp\CspApplicator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspBuildRequest;
use Vtinnovations\ContaoSecuritySuite\Csp\CspException;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyBuilder;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyValidator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Csp\CspRuleParser;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspBackupRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class CspApplicatorTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private CspApplicator $applicator;
    private CspConfigRepository $configs;
    private CspBackupRepository $backups;
    private SecurityEventRepository $events;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));

        $this->configs = new CspConfigRepository($this->connection, $this->clock);
        $this->backups = new CspBackupRepository($this->connection, $this->clock);
        $this->events = new SecurityEventRepository($this->connection, $this->clock);

        $this->applicator = new CspApplicator(
            $this->connection,
            new SiteRootProvider($this->connection),
            new CspPolicyBuilder(new CspPresetRegistry(), new CspRuleParser(), new CspPolicyValidator(new CspParser(new PolicyManager()))),
            $this->configs,
            $this->backups,
            $this->events,
            $this->clock,
        );
    }

    /**
     * @return array<string, mixed>
     */
    private function page(int $id): array
    {
        return $this->connection->fetchAssociative('SELECT * FROM tl_page WHERE id = :id', ['id' => $id]);
    }

    public function testApplyWritesAnEnforcedPolicyAndKeepsReportingDisabled(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'example.com', csp: false, reportOnly: true, reportLog: true, title: 'English Website');
        $this->configs->saveDraft($id, new CspBuildRequest(selectedPresets: [['id' => 'youtube', 'options' => []]]), 'admin');

        $result = $this->applicator->apply($id, 'admin');

        $page = $this->page($id);
        self::assertSame(1, (int) $page['enableCsp']);
        self::assertSame(0, (int) $page['cspReportOnly'], 'Report-Only must be disabled');
        self::assertSame(0, (int) $page['cspReportLog'], 'reporting/logging must be disabled');
        self::assertStringContainsString("default-src 'self'", (string) $page['csp']);
        self::assertStringContainsString('youtube', (string) $page['csp']);
        // unrelated fields preserved
        self::assertSame('English Website', $page['title']);
        self::assertSame('example.com', $page['dns']);
        self::assertTrue($result->wasNewlyEnabled);
    }

    public function testApplyCapturesABackupOfThePreviousNativeState(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'example.com', csp: true, reportOnly: true, cspPolicy: "default-src 'self'; script-src 'self' 'unsafe-inline'");
        $this->configs->saveDraft($id, new CspBuildRequest(), 'admin');

        $this->applicator->apply($id, 'admin');

        $backup = $this->backups->latestFor($id);
        self::assertNotNull($backup);
        self::assertTrue($backup->prevEnableCsp);
        self::assertTrue($backup->prevReportOnly);
        self::assertStringContainsString("'unsafe-inline'", $backup->prevCsp);
    }

    public function testApplyRefusesAnInvalidPolicyAndChangesNothing(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'example.com', csp: false, title: 'Untouched');
        $this->configs->saveDraft($id, new CspBuildRequest(customRules: 'bogus-src https://x.com'), 'admin');

        try {
            $this->applicator->apply($id, 'admin');
            self::fail('expected CspException');
        } catch (CspException $e) {
            self::assertNotEmpty($e->issues);
        }

        $page = $this->page($id);
        self::assertSame(0, (int) $page['enableCsp'], 'nothing must be written');
        self::assertNull($this->backups->latestFor($id));
        self::assertFalse($this->configs->forPage($id)->managed);
    }

    public function testApplyEmitsAnAuditEventWithTheActor(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'example.com', csp: false);
        $this->configs->saveDraft($id, new CspBuildRequest(), 'alice');

        $this->applicator->apply($id, 'alice');

        $event = $this->events->recentEvents(1)[0];
        self::assertSame('csp_enabled', $event->type->value);
        self::assertSame('alice', $event->metadata['actor']);
        self::assertSame($id, $event->metadata['pageId']);
    }

    public function testChangingRootAneverTouchesRootB(): void
    {
        $a = SqliteDatabase::addRoot($this->connection, 'a.example', csp: false, title: 'A');
        $b = SqliteDatabase::addRoot($this->connection, 'b.example', csp: false, title: 'B', cspPolicy: "default-src 'self'");

        $this->configs->saveDraft($a, new CspBuildRequest(selectedPresets: [['id' => 'youtube', 'options' => []]]), 'admin');
        $this->applicator->apply($a, 'admin');

        $pageB = $this->page($b);
        self::assertSame(0, (int) $pageB['enableCsp']);
        self::assertSame("default-src 'self'", $pageB['csp']);
        self::assertFalse($this->configs->forPage($b)->managed);
    }

    public function testDisableTurnsOffCspButKeepsThePolicyText(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'example.com', csp: true, cspPolicy: "default-src 'self'; frame-src https://youtube.com");
        $this->configs->markApplied($id, "default-src 'self'", 'admin');

        $this->applicator->disable($id, 'admin');

        $page = $this->page($id);
        self::assertSame(0, (int) $page['enableCsp']);
        self::assertStringContainsString('youtube.com', (string) $page['csp'], 'policy text is kept for re-enable');
        self::assertFalse($this->configs->forPage($id)->managed);
        self::assertSame('csp_disabled', $this->events->recentEvents(1)[0]->type->value);
    }

    public function testRestoreRevertsToTheOriginalPreSecuritySuiteState(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'example.com', csp: true, reportOnly: false, cspPolicy: "default-src 'self'; img-src 'self' https://legacy-cdn.example.com");
        $this->configs->saveDraft($id, new CspBuildRequest(selectedPresets: [['id' => 'youtube', 'options' => []]]), 'admin');

        $this->applicator->apply($id, 'admin');
        self::assertStringContainsString('youtube', (string) $this->page($id)['csp']);

        $this->applicator->restore($id, 'admin');

        $page = $this->page($id);
        self::assertSame("default-src 'self'; img-src 'self' https://legacy-cdn.example.com", $page['csp']);
        self::assertSame(1, (int) $page['enableCsp']);
        self::assertFalse($this->configs->forPage($id)->managed);
        self::assertSame('csp_restored', $this->events->recentEvents(1)[0]->type->value);
    }

    public function testActionsOnANonRootPageAreRejected(): void
    {
        $pageId = SqliteDatabase::addPage($this->connection);

        $this->expectException(CspException::class);
        $this->applicator->apply($pageId, 'admin');
    }

    public function testSaveDraftDoesNotTouchTlPage(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'example.com', csp: false);

        $build = $this->applicator->saveDraft($id, new CspBuildRequest(selectedPresets: [['id' => 'youtube', 'options' => []]]), 'admin');

        self::assertSame(0, (int) $this->page($id)['enableCsp']);
        self::assertTrue($build->isValid());
        self::assertSame(['youtube'], $this->configs->forPage($id)->selectedPresetIds());
    }
}
