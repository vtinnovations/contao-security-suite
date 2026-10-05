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

use Contao\CoreBundle\Cache\CacheTagManager;
use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Csp\CspApplicator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspBuildRequest;
use Vtinnovations\ContaoSecuritySuite\Csp\CspException;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyBuilder;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyValidator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Csp\CspRuleParser;
use Vtinnovations\ContaoSecuritySuite\Csp\CspStateSnapshot;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspBackupRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * REGRESSION — "Apply to Website Root does not enable / write the CSP".
 *
 * Root cause (client side): the confirmation dialog re-submitted the form with `requestSubmit()`
 * WITHOUT the clicked button as submitter, so the button's `formaction` (…/apply) was dropped and the
 * form posted to its default action (…/save) — the draft was stored, nothing reached `tl_page`.
 * Hardening (server side): apply compiles ONE policy from the previewed request, enables the native
 * CSP, and verifies the native row inside the transaction before any success is reported.
 */
final class CspApplyRegressionTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private CspApplicator $applicator;
    private CspConfigRepository $configs;
    private SiteRootProvider $roots;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-09-01 12:00:00'));
        $this->configs = new CspConfigRepository($this->connection, $this->clock);
        $this->roots = new SiteRootProvider($this->connection);
        $this->applicator = $this->applicator(null);
    }

    private function applicator(?CacheTagManager $cache): CspApplicator
    {
        $validator = new CspPolicyValidator();

        return new CspApplicator(
            $this->connection,
            $this->roots,
            new CspPolicyBuilder(new CspPresetRegistry(), new CspRuleParser(), $validator),
            $this->configs,
            new CspBackupRepository($this->connection, $this->clock),
            new SecurityEventRepository($this->connection, $this->clock),
            $this->clock,
            $cache,
        );
    }

    /** @return array<string, mixed> */
    private function page(int $id): array
    {
        return $this->connection->fetchAssociative('SELECT * FROM tl_page WHERE id = ?', [$id]);
    }

    private function request(): CspBuildRequest
    {
        return new CspBuildRequest(selectedPresets: [['id' => 'youtube', 'options' => []], ['id' => 'inline-style-attributes', 'options' => []]], customRules: 'connect-src https://api.example.com');
    }

    // ---- the reported scenario ---------------------------------------------------------------

    public function testApplyOnARootWithCspDisabledEnablesItAndWritesExactlyTheGeneratedPolicy(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'example.com', csp: false, cspPolicy: '', title: 'English Website');
        $request = $this->request();

        $generated = $this->applicator->saveDraft($id, $request, 'admin')->headerString;
        $result = $this->applicator->apply($id, 'admin', $request);

        $page = $this->page($id);
        self::assertSame(1, (int) $page['enableCsp'], 'applying the policy enables the native CSP');
        self::assertSame($generated, $page['csp'], 'the previewed policy IS the written policy');
        self::assertSame($generated, $result->newPolicy);
        self::assertTrue($result->wasNewlyEnabled);
        self::assertStringContainsString('connect-src', (string) $page['csp']);
        self::assertSame('English Website', $page['title'], 'unrelated tl_page fields are untouched');
        self::assertTrue($this->configs->forPage($id)->managed);

        // the screen's source of truth agrees with Contao's native state
        $this->roots->reset();
        $root = $this->roots->find($id);
        self::assertTrue($root->enableCsp);
        self::assertSame('enforce', $root->modeKey());
    }

    public function testApplyUsesThePreviewedRequestNotAStaleSavedDraft(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'example.com', csp: false);
        $this->applicator->saveDraft($id, new CspBuildRequest(customRules: 'img-src https://old.example.org'), 'admin');

        $this->applicator->apply($id, 'admin', new CspBuildRequest(customRules: 'img-src https://new.example.org'));

        self::assertStringContainsString('https://new.example.org', (string) $this->page($id)['csp']);
        self::assertStringNotContainsString('https://old.example.org', (string) $this->page($id)['csp']);
    }

    public function testAnExistingPolicyIsUpdatedAndReportingAndLoggingAreSwitchedOff(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'example.com', csp: true, reportOnly: true, reportLog: true, cspPolicy: "default-src 'none'");

        $result = $this->applicator->apply($id, 'admin', $this->request());

        $page = $this->page($id);
        self::assertFalse($result->wasNewlyEnabled);
        self::assertSame(0, (int) $page['cspReportOnly']);
        self::assertSame(0, (int) $page['cspReportLog']);
        self::assertStringNotContainsString("default-src 'none'", (string) $page['csp']);
    }

    public function testAPageThatIsNotAWebsiteRootIsRejectedAndUntouched(): void
    {
        $regular = SqliteDatabase::addPage($this->connection, 'regular', 'Plain page');

        try {
            $this->applicator->apply($regular, 'admin', $this->request());
            self::fail('a non-root page must be rejected');
        } catch (CspException $e) {
            self::assertSame('errorNotRoot', $e->key, 'the UI shows the translated message');
        }

        self::assertSame(0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_csp_backup'));
        self::assertFalse((new SiteRootProvider($this->connection))->isWebsiteRoot($regular));
    }

    public function testRootsAreIsolated(): void
    {
        $a = SqliteDatabase::addRoot($this->connection, 'a.example', csp: false);
        $b = SqliteDatabase::addRoot($this->connection, 'b.example', csp: true, cspPolicy: "default-src 'self'; img-src https://b.example");

        $this->applicator->apply($a, 'admin', $this->request());

        self::assertSame("default-src 'self'; img-src https://b.example", $this->page($b)['csp'], 'the other root is not changed');
        self::assertSame(1, (int) $this->page($b)['enableCsp']);
    }

    public function testRollbackRestoresTheExactPreviousEnableAndPolicyState(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'example.com', csp: false, cspPolicy: '');
        $before = CspStateSnapshot::capture($this->roots->find($id), $this->configs->forPage($id));

        $this->applicator->apply($id, 'admin', $this->request());
        self::assertSame(1, (int) $this->page($id)['enableCsp']);

        CspStateSnapshot::revert($this->applicator, $before, 'admin');

        self::assertSame(0, (int) $this->page($id)['enableCsp'], 'it was disabled before — it is disabled again');
        self::assertSame('', (string) $this->page($id)['csp']);
    }

    public function testTheContaoPageCacheIsInvalidatedForTheRoot(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'example.com', csp: false);
        $cache = $this->createMock(CacheTagManager::class);
        $cache->expects(self::once())->method('invalidateTags')->with(self::callback(static fn (array $tags): bool => \in_array('contao.db.tl_page.'.$id, $tags, true)));

        $this->applicator($cache)->apply($id, 'admin', $this->request());
    }

    public function testAFailedVerificationRollsBackAndNeverReportsSuccess(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'example.com', csp: false, cspPolicy: '');
        // Something (a hook, a trigger, a replica lag) undoes the write: the native row does not hold the policy.
        $this->connection->executeStatement("CREATE TRIGGER secsuite_undo AFTER UPDATE ON tl_page BEGIN UPDATE tl_page SET enableCsp = 0 WHERE id = NEW.id; END");

        try {
            $this->applicator->apply($id, 'admin', $this->request());
            self::fail('apply must not report success when the native state does not match');
        } catch (CspException $e) {
            self::assertSame('errorVerification', $e->key);
        }

        $this->connection->executeStatement('DROP TRIGGER secsuite_undo');
        self::assertSame('', (string) $this->page($id)['csp'], 'the transaction was rolled back');
        self::assertSame(0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_csp_backup'), 'the backup rolled back too');
        self::assertFalse($this->configs->forPage($id)->managed);
    }

    // ---- the client-side root cause --------------------------------------------------------------

    public function testTheConfirmationDialogKeepsTheClickedButtonsFormaction(): void
    {
        $js = (string) file_get_contents(__DIR__.'/../../public/js/security-suite.js');

        self::assertStringContainsString('requestSubmit(el)', $js, 'the clicked button must be the submitter, or formaction is lost');
        self::assertStringNotContainsString('el.form.requestSubmit ? el.form.requestSubmit() :', $js);
        self::assertStringContainsString("el.getAttribute('formaction')", $js, 'the no-requestSubmit fallback also honours formaction');
    }

    public function testTheApplyButtonStillCarriesItsOwnActionAndTheControllerPassesThePreviewedRequest(): void
    {
        $twig = (string) file_get_contents(__DIR__.'/../../contao/templates/be_security_suite_csp.html.twig');
        $controller = (string) file_get_contents(__DIR__.'/../../src/Controller/Backend/CspController.php');

        self::assertMatchesRegularExpression("/formaction=\"\{\{ path\('contao_security_suite_csp_action', \{site: root\.id, action: 'apply'\}\) \}\}\"/", $twig);
        self::assertStringContainsString('$this->applicator->apply($site, $actor, $build)', $controller);
    }
}
