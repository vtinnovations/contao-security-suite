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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Remediation;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;
use Vtinnovations\ContaoSecuritySuite\Check\Checks\HstsConfigurationCheck;
use Vtinnovations\ContaoSecuritySuite\Check\Checks\HttpsContextCheck;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\EventListener\SecurityHeaderResponseListener;
use Vtinnovations\ContaoSecuritySuite\Headers\EffectiveHeaderAudit;
use Vtinnovations\ContaoSecuritySuite\Headers\EffectiveHeaderProbe;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderApplicator;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderOverview;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Headers\HstsHeader;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\HeaderRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\HstsRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\HttpsRootRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\Guidance\HeaderGuidance;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderConflictAnalyzer;
use Vtinnovations\ContaoSecuritySuite\Site\HstsState;
use Vtinnovations\ContaoSecuritySuite\Site\RootPageInspector;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * HTTP-header completion: HSTS (moderate, proof-gated, verified against the live response), the
 * Contao "Use SSL" fix, the secure-only listener, and the exact guidance for external conflicts.
 */
final class HeadersCompletionTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private SnapshotRepository $snapshots;
    private HeaderConfigRepository $configs;
    private SiteRootProvider $roots;
    private int $rootId;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-09-01 12:00:00'));
        $this->snapshots = new SnapshotRepository($this->connection, $this->clock);
        $this->configs = new HeaderConfigRepository($this->connection, $this->clock);
        $this->roots = new SiteRootProvider($this->connection);
        $this->rootId = SqliteDatabase::addRoot($this->connection, 'example.com');
    }

    private function finding(string $key): FindingRecord
    {
        return new FindingRecord(1, $key, 'http_headers', Severity::Low, FindingStatus::Open, 't', 's', [], null, RemediationType::Guided, 10, new \DateTimeImmutable(), new \DateTimeImmutable(), null);
    }

    /**
     * @param array<string, list<string>>|null $liveHeaders null = the live fetch fails
     */
    private function audit(?array $liveHeaders): EffectiveHeaderAudit
    {
        $client = $this->createMock(HttpClientInterface::class);

        if (null === $liveHeaders) {
            $client->method('request')->willThrowException(new \RuntimeException('offline'));
        } else {
            $response = $this->createMock(ResponseInterface::class);
            $response->method('getStatusCode')->willReturn(200);
            $response->method('getHeaders')->willReturn($liveHeaders);
            $response->method('getInfo')->willReturn(['url' => 'https://example.com/']);
            $client->method('request')->willReturn($response);
        }

        return new EffectiveHeaderAudit($this->roots, new EffectiveHeaderProbe($client), $this->snapshots, $this->configs, new HstsState(null));
    }

    private function observe(bool $https = true): void
    {
        $this->snapshots->store(HeaderOverview::SNAPSHOT_KIND, (string) $this->rootId, 'observed', 'HTTP 200', [
            'available' => true,
            'url' => 'https://example.com/',
            'statusCode' => 200,
            'headers' => ['server' => ['nginx']],
            'finalUrl' => $https ? 'https://example.com/' : 'http://example.com/',
        ]);
    }

    private function hstsHandler(EffectiveHeaderAudit $audit): HstsRemediationHandler
    {
        $presets = new HeaderPresetRegistry();
        $applicator = new HeaderApplicator($this->configs, $this->roots, $presets, new SecurityEventRepository($this->connection, $this->clock), $this->clock);
        $check = new HstsConfigurationCheck(new HstsState(null), $this->roots, $this->configs, $audit);

        return new HstsRemediationHandler($this->roots, $this->configs, $applicator, $audit, $check);
    }

    // ---- HSTS ---------------------------------------------------------------------------

    public function testHstsRefusesWithoutProofThatHttpsWorks(): void
    {
        $handler = $this->hstsHandler($this->audit(null));
        $eligibility = $handler->canRun($this->finding('headers.hsts'));

        self::assertSame(RemediationClass::AutoConfirm, $handler->class());
        self::assertFalse($eligibility->eligible);
        self::assertStringContainsString('example.com', (string) $eligibility->reason);
    }

    public function testHstsRefusesWhenTheObservedResponseWasNotHttps(): void
    {
        $this->observe(https: false);

        self::assertFalse($this->hstsHandler($this->audit(null))->canRun($this->finding('headers.hsts'))->eligible);
    }

    public function testHstsPreviewIsModerateAndNeverEnablesSubdomainsOrPreload(): void
    {
        $this->observe();
        $preview = $this->hstsHandler($this->audit(null))->preview($this->finding('headers.hsts'));
        $text = implode(' ', [$preview->proposedState, ...$preview->changes]);

        self::assertStringContainsString('max-age=15552000', $text);
        self::assertStringContainsString('includeSubDomains is NOT set', $text);
        self::assertStringContainsString('preload is NOT set', $text);
        self::assertTrue($preview->rollbackAvailable);
        self::assertNotEmpty($preview->verification);
    }

    public function testHstsAppliesVerifiesAgainstTheLiveResponseAndRollsBack(): void
    {
        $this->observe();
        $handler = $this->hstsHandler($this->audit(['strict-transport-security' => ['max-age=15552000']]));
        $finding = $this->finding('headers.hsts');

        self::assertTrue($handler->canRun($finding)->eligible);
        $application = $handler->apply($finding, 'admin');

        $config = $this->configs->forPage($this->rootId);
        self::assertTrue($config->managed);
        self::assertSame('max-age=15552000', HstsHeader::valueIn($config->policy));
        self::assertTrue($handler->verify($finding)->isVerified());

        $handler->rollback($finding, $application->snapshot, 'admin');
        self::assertFalse($this->configs->forPage($this->rootId)->managed);
    }

    public function testHstsIsPendingNotResolvedWhenTheLiveResponseStillLacksTheHeader(): void
    {
        $this->observe();
        $handler = $this->hstsHandler($this->audit(['server' => ['nginx']]));
        $finding = $this->finding('headers.hsts');
        $handler->apply($finding, 'admin');

        $verification = $handler->verify($finding);

        self::assertTrue($verification->isPending());
        self::assertFalse($verification->isVerified());
    }

    public function testHstsPreservesAnAlreadyManagedPolicyWhenAddingTheHeader(): void
    {
        $this->observe();
        $presets = new HeaderPresetRegistry();
        $applicator = new HeaderApplicator($this->configs, $this->roots, $presets, new SecurityEventRepository($this->connection, $this->clock), $this->clock);
        $applicator->apply($this->rootId, HeaderPresetRegistry::RECOMMENDED, \Vtinnovations\ContaoSecuritySuite\Headers\AppHeaderPolicy::empty(), 'admin');

        $handler = $this->hstsHandler($this->audit(null));
        $handler->apply($this->finding('headers.hsts'), 'admin');

        $headers = $this->configs->forPage($this->rootId)->policy->compile();
        self::assertArrayHasKey('X-Content-Type-Options', $headers);
        self::assertArrayHasKey('Referrer-Policy', $headers);
        self::assertArrayHasKey('Strict-Transport-Security', $headers);
    }

    public function testTheCheckIsNotSatisfiedByAConfiguredButUnobservedHeader(): void
    {
        $this->observe();
        $handler = $this->hstsHandler($this->audit(['server' => ['nginx']]));
        $handler->apply($this->finding('headers.hsts'), 'admin');

        $check = new HstsConfigurationCheck(new HstsState(null), $this->roots, $this->configs, $this->audit(['server' => ['nginx']]));

        self::assertSame(CheckOutcome::Warning, $check->run()->outcome);

        $passing = new HstsConfigurationCheck(new HstsState(null), $this->roots, $this->configs, $this->audit(['strict-transport-security' => ['max-age=15552000']]));
        self::assertSame(CheckOutcome::Passed, $passing->run()->outcome);
    }

    // ---- the response listener -----------------------------------------------------------

    private function listener(): SecurityHeaderResponseListener
    {
        $matcher = new class() implements \Symfony\Component\Routing\Matcher\RequestMatcherInterface {
            public function matchRequest(Request $request): array
            {
                return [];
            }
        };

        $frontend = new class() implements \Symfony\Component\HttpFoundation\RequestMatcherInterface {
            public function matches(Request $request): bool
            {
                return true;
            }
        };
        $backend = new class() implements \Symfony\Component\HttpFoundation\RequestMatcherInterface {
            public function matches(Request $request): bool
            {
                return false;
            }
        };

        return new SecurityHeaderResponseListener(
            new \Contao\CoreBundle\Routing\ScopeMatcher($backend, $frontend, new RequestStack()),
            $this->configs,
            $this->roots,
        );
    }

    private function respond(string $url): Response
    {
        $request = Request::create($url);
        $response = new Response('ok');
        $event = new ResponseEvent($this->createMock(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST, $response);
        ($this->listener())($event);

        return $response;
    }

    public function testStrictTransportSecurityIsSentOnHttpsButNeverOverPlainHttp(): void
    {
        $this->observe();
        $this->hstsHandler($this->audit(null))->apply($this->finding('headers.hsts'), 'admin');

        self::assertSame('max-age=15552000', $this->respond('https://example.com/')->headers->get('Strict-Transport-Security'));
        self::assertFalse($this->respond('http://example.com/')->headers->has('Strict-Transport-Security'));
    }

    // ---- Use SSL --------------------------------------------------------------------------

    private function httpsHandler(bool $backendSecure = true): HttpsRootRemediationHandler
    {
        $stack = new RequestStack();
        $stack->push(Request::create($backendSecure ? 'https://example.com/contao' : 'http://example.com/contao'));
        $inspector = new RootPageInspector($this->connection);
        $check = new HttpsContextCheck($stack, $inspector);

        return new HttpsRootRemediationHandler($inspector, $this->roots, $this->audit(null), $stack, $this->connection, $check);
    }

    public function testUseSslIsEnabledOnlyWithProofAndIsVerifiedAndRolledBack(): void
    {
        $this->connection->update('tl_page', ['useSSL' => 0], ['id' => $this->rootId]);
        $finding = $this->finding('headers.https_context');

        // no proof that https:// works -> refuse
        self::assertFalse($this->httpsHandler()->canRun($finding)->eligible);

        $this->observe();
        $handler = $this->httpsHandler();
        self::assertTrue($handler->canRun($finding)->eligible);

        $application = $handler->apply($finding, 'admin');
        self::assertSame('1', (string) $this->connection->fetchOne('SELECT useSSL FROM tl_page WHERE id = ?', [$this->rootId]));
        self::assertTrue($handler->verify($finding)->isVerified());

        $handler->rollback($finding, $application->snapshot, 'admin');
        self::assertContains((string) $this->connection->fetchOne('SELECT useSSL FROM tl_page WHERE id = ?', [$this->rootId]), ['', '0']);
    }

    public function testAPlainHttpBackendIsNeverFixedFromTheApplication(): void
    {
        $this->connection->update('tl_page', ['useSSL' => 0], ['id' => $this->rootId]);
        $this->observe();

        $eligibility = $this->httpsHandler(backendSecure: false)->canRun($this->finding('headers.https_context'));

        self::assertFalse($eligibility->eligible);
        self::assertStringContainsString('certificate', (string) $eligibility->reason);
    }

    // ---- guidance for external conflicts ---------------------------------------------------

    public function testAnExternalHeaderConflictGetsExactHeaderValuesSourceAndAction(): void
    {
        $this->observe();
        $this->snapshots->store(HeaderOverview::SNAPSHOT_KIND, (string) $this->rootId, 'observed', 'HTTP 200', [
            'available' => true,
            'url' => 'https://example.com/',
            'statusCode' => 200,
            'headers' => [
                'server' => ['nginx'],
                'content-security-policy' => ["default-src 'self'", "default-src *"],
            ],
            'finalUrl' => 'https://example.com/',
        ]);

        $guidance = (new HeaderGuidance($this->audit(null), new HeaderConflictAnalyzer(), new RootPageInspector($this->connection)))->guide($this->finding('headers.conflicts'));
        $text = implode("\n", $guidance->instructions);

        self::assertStringContainsString('Content-Security-Policy', $text);
        self::assertStringContainsString('default-src *', $text, 'the observed value is shown');
        self::assertStringContainsString('web server', $text, 'the likely source is named');
        self::assertStringContainsString('nginx', $text, 'the exact action names the layer');
        self::assertNotNull($guidance->reason);
    }

    public function testTheRecommendedHeaderHandlerStillWorksAndIsTranslatable(): void
    {
        $presets = new HeaderPresetRegistry();
        $handler = new HeaderRemediationHandler(
            $this->roots,
            $this->configs,
            new HeaderApplicator($this->configs, $this->roots, $presets, new SecurityEventRepository($this->connection, $this->clock), $this->clock),
            $presets,
        );

        $preview = $handler->preview($this->finding('headers.security_headers'));

        self::assertStringContainsString('example.com', $preview->currentState);
        self::assertNotEmpty($preview->verification);
    }
}
